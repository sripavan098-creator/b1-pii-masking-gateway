"""Pre-inference role-aware PII masking & tokenization gateway + zero-leakage SafeLogger."""

from __future__ import annotations

import csv
import hashlib
import json
import logging
import re
from pathlib import Path
from typing import Any

from db_adapter import DatabaseAdapter
from detector import PIIDetector
from policy_engine import PolicyEngine
from token_vault import EphemeralTokenVault


class SafeLogger:
    """Logger wrapper that scrubs all PII entities before emitting any log record."""

    def __init__(self, detector: PIIDetector, name: str = "b1_gateway"):
        self.detector = detector
        self.logger = logging.getLogger(name)
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)

    def scrub(self, message: str) -> str:
        return self.detector.scrub_text(message, lambda ent: f"[LOG_REDACTED_{ent.entity_type}]")

    def info(self, message: str) -> str:
        safe = self.scrub(message)
        self.logger.info(safe)
        return safe

    def warning(self, message: str) -> str:
        safe = self.scrub(message)
        self.logger.warning(safe)
        return safe


def _mask_value(val: Any, action: str, col_name: str, vault: EphemeralTokenVault) -> Any:
    if val is None or str(val).strip() == "":
        return val
    s = str(val)
    if action == "raw":
        return val
    if action == "redact":
        return "[REDACTED]"
    if action == "tokenize":
        return vault.tokenize(col_name.upper(), s)
    if action == "hash":
        h = hashlib.sha256(s.encode("utf-8")).hexdigest()[:8].upper()
        return f"HASH_{h}"
    if action == "year_only":
        m = re.match(r"(\d{4})", s)
        return f"{m.group(1)}-XX-XX" if m else "[REDACTED]"
    if action == "partial_card":
        d = re.sub(r"\D", "", s)
        return f"{d[:4]}-XXXX-XXXX-{d[-4:]}" if len(d) >= 8 else "XXXX"
    if action == "partial_aadhaar":
        d = re.sub(r"\D", "", s)
        return f"XXXX-XXXX-{d[-4:]}" if len(d) >= 4 else "XXXX"
    if action == "partial_pan":
        return f"XXXXX{s[-5:]}" if len(s) >= 5 else "XXXXX"
    if action == "partial_ssn":
        d = re.sub(r"\D", "", s)
        return f"XXX-XX-{d[-4:]}" if len(d) >= 4 else "XXX-XX-XXXX"
    if action == "partial_account":
        return f"{'X' * max(4, len(s) - 4)}{s[-4:]}"
    if action == "partial_phone":
        d = re.sub(r"\D", "", s)
        return f"XXXXXX{d[-4:]}" if len(d) >= 4 else "XXXX"
    if action == "partial_email":
        if "@" in s:
            local, dom = s.split("@", 1)
            return f"{local[:1]}***@{dom}"
        return "***"
    if action == "bucket":
        try:
            num = float(s)
        except ValueError:
            return "[BUCKETED]"
        if num < 10_000:
            return "<10k"
        if num < 100_000:
            return "10k-100k"
        if num < 1_000_000:
            return "100k-1M"
        return "1M+"
    if action == "partial":
        return f"{s[:2]}***{s[-2:]}" if len(s) > 4 else "***"
    return "[REDACTED]"


class MaskingGateway:
    """Enforces role-based masking before data enters prompts, APIs, or logs."""

    def __init__(
        self,
        policy_path: Path,
        patterns_path: Path,
        users_csv: Path | None = None,
    ):
        self.policy = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        self.policy_engine = PolicyEngine(self.policy)
        self.detector = PIIDetector(patterns_path)
        self.vault = EphemeralTokenVault(ttl_seconds=int(self.policy.get("token_ttl_seconds", 60)))
        self.logger = SafeLogger(self.detector)
        self.users: dict[str, dict[str, str]] = {}
        if users_csv and Path(users_csv).exists():
            with open(users_csv, encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    self.users[row["username"].strip()] = row

    def resolve_role(self, username_or_role: str) -> str:
        key = username_or_role.strip()
        if key in self.users:
            return self.users[key]["role"].strip()
        if key in self.policy.get("roles", {}):
            return key
        raise PermissionError(f"Unknown user or role: {username_or_role!r}")

    def mask_row(self, row: dict[str, Any], role: str, purpose: str = "general") -> dict[str, Any]:
        role_cfg = self.policy["roles"].get(role)
        if role_cfg is None:
            raise PermissionError(f"Role {role!r} has no policy defined.")
        free_text = bool(role_cfg.get("free_text_masking", True))

        masked: dict[str, Any] = {}
        for col, val in row.items():
            tier = self.detector.classify_column_name(col)
            action = self.policy_engine.decide_action(role, col, tier, purpose=purpose)

            if action == "raw" and free_text and isinstance(val, str) and val:
                if role == "Analyst":
                    masked[col] = self.detector.scrub_text(
                        val, lambda ent: self.vault.tokenize(ent.entity_type, ent.text)
                    )
                else:
                    masked[col] = self.detector.scrub_text(
                        val, lambda ent: _mask_value(ent.text, f"partial_{ent.entity_type.lower().split('_')[0]}", col, self.vault)
                        if ent.entity_type in {"AADHAAR", "PAN", "SSN", "EMAIL"}
                        else f"[MASKED_{ent.entity_type}]"
                    )
            else:
                out_val = _mask_value(val, action, col, self.vault)
                if free_text and action == "raw" and isinstance(out_val, str):
                    out_val = self.detector.scrub_text(out_val, lambda ent: f"[MASKED_{ent.entity_type}]")
                masked[col] = out_val
        return masked

    def execute_query(
        self,
        db: DatabaseAdapter,
        username_or_role: str,
        sql: str,
        params: tuple[Any, ...] = (),
        purpose: str = "ticket_support",
    ) -> dict[str, Any]:
        role = self.resolve_role(username_or_role)
        cols, rows = db.query(sql, params)
        eff_role, drift_reasons = self.policy_engine.check_blast_radius_and_drift(
            username_or_role, role, purpose, cols, len(rows)
        )
        if drift_reasons:
            self.logger.warning(
                f"Policy downgrade user={username_or_role} {role}->{eff_role} reasons={drift_reasons}"
            )
        else:
            self.logger.info(f"Gateway query requested by user={username_or_role} role={eff_role}")
        masked_rows = [self.mask_row(r, eff_role, purpose=purpose) for r in rows]
        return {
            "user": username_or_role,
            "role": eff_role,
            "policy_reasons": drift_reasons,
            "columns": cols,
            "row_count": len(masked_rows),
            "rows": masked_rows,
        }

    def build_safe_prompt_context(
        self,
        db: DatabaseAdapter,
        username_or_role: str,
        sql: str,
        user_question: str,
    ) -> dict[str, Any]:
        """Pre-inference boundary: mask both DB rows and user prompt text before LLM sees them."""
        res = self.execute_query(db, username_or_role, sql)
        role = res["role"]
        safe_question = (
            user_question
            if role == "Admin"
            else self.detector.scrub_text(user_question, lambda ent: self.vault.tokenize(ent.entity_type, ent.text))
        )
        return {
            "role": role,
            "safe_question": safe_question,
            "masked_records": res["rows"],
        }
