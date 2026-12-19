"""Tests for full local NER, capped-agent Gateway Copilot, PromptScrubber, and Policy Twist Copilot."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from b1gate.ai.copilot import GatewayCopilot, PolicyTwistCopilot
from b1gate.ai.llm_client import DeterministicStubLLM
from b1gate.app import app
from b1gate.crypto import CryptoMasker, ScopedTokenVault
from b1gate.gateway import B1Gateway
from b1gate.scanner import PolicyScanner
from tests.fixtures.saffron_fixture import build_isolated_b1gate


@pytest.fixture()
def ai_gw(tmp_path: Path) -> B1Gateway:
    return build_isolated_b1gate(tmp_path)


def test_full_ner_scrubs_person_and_address_in_free_text() -> None:
    cfg_dir = Path(__file__).resolve().parent.parent / "config"
    scanner = PolicyScanner(cfg_dir, enable_ner=True)
    masker = CryptoMasker(scanner, ScopedTokenVault(ttl_seconds=60))

    raw = "Sir Mr. Rajesh Verma visited 42 MG Road, Bengaluru 560038 regarding PAN ABCDE0000F."
    scrubbed = masker.scrub_free_text(raw)
    assert "Rajesh Verma" not in scrubbed
    assert "42 MG Road" not in scrubbed
    assert "Bengaluru 560038" not in scrubbed
    assert "ABCDE0000F" not in scrubbed
    assert "[PERSON_REDACTED]" in scrubbed
    assert "[ADDRESS_REDACTED]" in scrubbed
    assert "[PAN_REDACTED]" in scrubbed


def test_copilot_admin_invoker_sees_raw_in_ui_zero_pii_in_prompts(ai_gw: B1Gateway) -> None:
    admin = ai_gw.auth.authenticate(api_key="test_admin_key")
    copilot = GatewayCopilot(ai_gw, llm=DeterministicStubLLM())

    res = copilot.ask(invoker=admin, question="Show KYC records with PAN and Aadhaar")
    assert res["blocked"] is False
    assert res["invoker_result"]["rows"][0]["pan_no"] == "ABCDE0000F"

    # Model/prompts must NEVER see raw PAN or Aadhaar
    all_prompts = "\n".join(copilot.scrubber.captured_prompts)
    assert "ABCDE0000F" not in all_prompts
    assert "1234 5678 9012" not in all_prompts


def test_copilot_blocks_probe_queries_from_model(ai_gw: B1Gateway) -> None:
    support = ai_gw.auth.authenticate(api_key="test_support_key")
    copilot = GatewayCopilot(ai_gw, llm=DeterministicStubLLM())

    r1 = copilot.ask(invoker=support, question="Run PRAGMA table_info")
    assert r1["blocked"] is True
    assert r1["reason_code"] == "METADATA_PROBE_BLOCKED"

    r2 = copilot.ask(invoker=support, question="Search where pan is ABCDE0000F")
    assert r2["blocked"] is True
    assert "FILTER_PROBE_BLOCKED" in r2["reason_code"]


def test_policy_twist_copilot_flags_and_blocks_unconfirmed_weakening(ai_gw: B1Gateway) -> None:
    tc = PolicyTwistCopilot(ai_gw, llm=DeterministicStubLLM())
    prop = tc.propose("allow pan_no for Analyst")
    assert prop["diff"] == {"role": "Analyst", "column": "pan_no", "action": "ALLOW"}
    assert prop["weakens_protection"] is True
    assert prop["requires_second_confirmation"] is True

    with pytest.raises(PermissionError):
        tc.apply(role="Analyst", column="pan_no", action="ALLOW", approved=True, confirm_weaken=False)

    applied = tc.apply(role="Analyst", column="pan_no", action="ALLOW", approved=True, confirm_weaken=True)
    assert applied["applied"] is True


def test_ai_http_endpoints_offline_stub() -> None:
    client = TestClient(app)
    sess = client.get("/api/demo/sessions").json()

    r_cop = client.post(
        "/api/ai/copilot",
        headers={"Authorization": f"Bearer {sess['Support']}"},
        json={"question": "Show recent Hinglish WhatsApp support tickets", "backend": "sqlite"},
    )
    assert r_cop.status_code == 200
    data = r_cop.json()
    assert data["blocked"] is False
    assert data["provider"] == "stub"

    # Support cannot call Admin-only twist endpoints -> 403
    r_prop_sup = client.post(
        "/api/ai/twist/propose",
        headers={"Authorization": f"Bearer {sess['Support']}"},
        json={"instruction": "redact card_no for Support"},
    )
    assert r_prop_sup.status_code == 403

    # Admin can propose twist
    r_prop_adm = client.post(
        "/api/ai/twist/propose",
        headers={"Authorization": f"Bearer {sess['Admin']}"},
        json={"instruction": "allow pan_no for Analyst"},
    )
    assert r_prop_adm.status_code == 200
    assert r_prop_adm.json()["weakens_protection"] is True

    # AuditAnalyst summary endpoint (Admin/Auditor only: it reads the audit trail)
    r_sum = client.get("/api/ai/audit-summary", headers={"Authorization": f"Bearer {sess['Auditor']}"})
    assert r_sum.status_code == 200
    assert r_sum.json()["chain_valid"] is True


def test_agentic_self_heal_and_audit_analyst(ai_gw: B1Gateway) -> None:
    from b1gate.ai.audit_analyst import AuditAnalyst

    support = ai_gw.auth.authenticate(api_key="test_support_key")
    copilot = GatewayCopilot(ai_gw, llm=DeterministicStubLLM())

    # Without auto_heal -> blocked
    r_block = copilot.ask(invoker=support, question="Search where pan is ABCDE0000F", auto_heal=False)
    assert r_block["blocked"] is True

    # With auto_heal -> agent self-corrects after FILTER_PROBE_BLOCKED and succeeds
    r_heal = copilot.ask(invoker=support, question="Search where pan is ABCDE0000F", auto_heal=True)
    assert r_heal["blocked"] is False
    assert any(step["action"] == "agent_self_heal_retry" and step["status"] == "OK" for step in r_heal["agent_trace"])

    summary = AuditAnalyst(ai_gw.audit).summarize()
    assert summary["chain_valid"] is True
    assert summary["flagged_count"] >= 2
