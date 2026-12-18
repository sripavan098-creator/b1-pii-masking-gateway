"""LLMClient interface with offline DeterministicStubLLM (default) and opt-in hosted provider."""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.request
from abc import ABC, abstractmethod
from typing import Any


class LLMClient(ABC):
    provider_name: str

    @abstractmethod
    def draft_sql(self, question: str, schema_summary: str) -> str:
        """Draft a single read-only SQL SELECT statement."""

    @abstractmethod
    def draft_twist_diff(self, instruction: str) -> dict[str, str]:
        """Draft a JSON policy diff {role, column, action}."""

    @abstractmethod
    def explain_result(self, question: str, masked_summary: str, reason_codes: list[str]) -> str:
        """Summarize masked output or block reason without ever seeing raw PII."""


class DeterministicStubLLM(LLMClient):
    """Offline deterministic stub (zero network calls, works in CI and air-gapped demos)."""

    provider_name = "stub"

    def draft_sql(self, question: str, schema_summary: str) -> str:
        q = question.lower()
        if "pragma" in q or "sqlite_master" in q:
            return "PRAGMA table_info(customers);"
        if "where pan" in q or "where aadhaar" in q:
            return "SELECT customer_id, pan_no FROM kyc_records WHERE pan_no = 'ABCDE0000F';"
        if "card" in q:
            return 'SELECT "CARD_REF", "CARD_NO", "CUSTOMER_ID", "CREDIT_LIMIT" FROM cards LIMIT 5;'
        if "ticket" in q or "hinglish" in q or "whatsapp" in q:
            return "SELECT ticket_id, customer_id, channel, ticket_text, notes FROM support_tickets LIMIT 5;"
        if "nri" in q or "ssn" in q or "fatca" in q or "usa" in q:
            return "SELECT customer_id, ssn, us_addr, us_phone, fatca_flag, tax_form FROM international_customers LIMIT 5;"
        if "loan" in q or "col_7" in q or "income" in q:
            return "SELECT app_id, customer_id, declared_income_inr, sanctioned_amt_inr, col_7, remarks FROM loan_applications LIMIT 5;"
        if "account" in q or "balance" in q or "extra_info" in q:
            return "SELECT account_no, customer_id, ifsc, curr_bal, extra_info FROM accounts LIMIT 5;"
        if "pan" in q or "aadhaar" in q or "kyc" in q:
            return "SELECT kyc_id, customer_id, pan_no, aadhaar_no, kyc_status FROM kyc_records LIMIT 5;"
        return "SELECT customer_id, cust_nm, mob_no, emailid, segment FROM customers LIMIT 5;"

    def draft_twist_diff(self, instruction: str) -> dict[str, str]:
        txt = instruction.strip()
        low = txt.lower()
        action = "REDACT"
        for cand in ("REDACT", "PARTIAL", "TOKENIZE", "HASH", "BUCKET", "ALLOW", "BLOCK", "FREE_TEXT_SCRUB"):
            if cand.lower() in low:
                action = cand
                break

        role = "Support"
        for r in ("Admin", "Support", "Analyst", "agent"):
            if r.lower() in low:
                role = r
                break

        col_match = re.search(
            r"\b(pan_no|aadhaar_no|ssn|card_no|card_ref|credit_limit|curr_bal|mob_no|emailid|cust_nm|col_7|extra_info)\b",
            low,
        )
        column = col_match.group(1) if col_match else "card_no"
        return {"role": role, "column": column, "action": action}

    def explain_result(self, question: str, masked_summary: str, reason_codes: list[str]) -> str:
        codes = ", ".join(sorted(set(reason_codes))) or "POLICY_ALLOW"
        return f"Executed safely under zero-trust gateway policies ({codes}). {masked_summary}"


class HostedHTTPClient(LLMClient):
    """Opt-in hosted LLM client (OpenAI-compatible) with strict timeout and stub fallback."""

    def __init__(self, api_key: str, model: str, endpoint: str | None = None) -> None:
        self.provider_name = "hosted"
        self.api_key = api_key
        self.model = model
        self.endpoint = endpoint or os.environ.get(
            "B1_AI_ENDPOINT", "https://api.openai.com/v1/chat/completions"
        )
        if not self.endpoint.startswith("https://"):
            raise ValueError("B1_AI_ENDPOINT must be an https:// URL")
        self._fallback = DeterministicStubLLM()

    def _call(self, system: str, user: str) -> str:
        payload = json.dumps(
            {
                "model": self.model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        # A private CA (corporate TLS inspection, self-hosted gateway) is opt-in so the
        # default trust store is never widened implicitly.
        context = ssl.create_default_context(cafile=os.environ.get("B1_AI_CA_BUNDLE") or None)
        with urllib.request.urlopen(req, timeout=15, context=context) as resp:  # nosec B310 - https enforced above
            data: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
        return str(data["choices"][0]["message"]["content"]).strip()

    def draft_sql(self, question: str, schema_summary: str) -> str:
        try:
            out = self._call(
                "Return ONLY one read-only SQLite/Postgres SELECT statement using the provided schema. No markdown.",
                f"Schema:\n{schema_summary}\n\nQuestion: {question}",
            )
            return out.strip("` \n")
        except Exception:
            return self._fallback.draft_sql(question, schema_summary)

    def draft_twist_diff(self, instruction: str) -> dict[str, str]:
        try:
            out = self._call(
                'Return ONLY JSON: {"role":"...","column":"...","action":"..."}.',
                instruction,
            )
            parsed = json.loads(out)
            return {
                "role": str(parsed["role"]),
                "column": str(parsed["column"]),
                "action": str(parsed["action"]).upper(),
            }
        except Exception:
            return self._fallback.draft_twist_diff(instruction)

    def explain_result(self, question: str, masked_summary: str, reason_codes: list[str]) -> str:
        try:
            return self._call(
                "Briefly explain the masked query result and policy reason codes in 2 sentences.",
                f"Question: {question}\nSummary: {masked_summary}\nReason codes: {reason_codes}",
            )
        except Exception:
            return self._fallback.explain_result(question, masked_summary, reason_codes)


def build_llm_client() -> LLMClient:
    provider = os.environ.get("B1_AI_PROVIDER", "stub").strip().lower()
    api_key = os.environ.get("B1_AI_API_KEY", "").strip()
    model = os.environ.get("B1_AI_MODEL", "gpt-4o-mini").strip()
    if provider == "hosted" and api_key:
        return HostedHTTPClient(api_key=api_key, model=model)
    return DeterministicStubLLM()
