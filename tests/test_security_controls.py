"""Tests for burst guard, purpose-drift, capped agent role, and zero-PII audit chain."""

import json
from pathlib import Path

import pytest

from b1gate.gateway import B1Gateway
from tests.fixtures.saffron_fixture import build_isolated_b1gate


@pytest.fixture()
def sec_gateway(tmp_path: Path) -> B1Gateway:
    gw = build_isolated_b1gate(tmp_path)
    policy_path = gw.config_dir / "masking_policy.json"
    with policy_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["security"]["burst_max_rows_per_role"]["Support"] = 1
    with policy_path.open("w", encoding="utf-8") as f:
        json.dump(cfg, f)
    gw.reload_policies()
    return gw


def test_purpose_mismatch_downgrades_support(sec_gateway: B1Gateway) -> None:
    support = sec_gateway.auth.authenticate(api_key="test_support_key")
    res = sec_gateway.execute_query(
        caller=support,
        sql='SELECT c.mob_no, crd."CARD_NO" FROM customers c JOIN cards crd ON c.customer_id = crd."CUSTOMER_ID";',
        purpose="bulk_export",
    )
    assert res.security_flags["purpose_mismatch"] is True
    assert res.rows[0]["mob_no"] == "[REDACTED]"
    assert res.rows[0]["CARD_NO"] == "[REDACTED]"


def test_burst_guard_downgrades_support(sec_gateway: B1Gateway) -> None:
    support = sec_gateway.auth.authenticate(api_key="test_support_key")
    r1 = sec_gateway.execute_query(
        caller=support,
        sql="SELECT mob_no FROM customers;",
        purpose="ticket_resolution",
    )
    assert r1.security_flags["burst_triggered"] is False
    assert r1.rows[0]["mob_no"].startswith("******")

    r2 = sec_gateway.execute_query(
        caller=support,
        sql="SELECT mob_no FROM customers;",
        purpose="ticket_resolution",
    )
    assert r2.security_flags["burst_triggered"] is True
    assert r2.rows[0]["mob_no"] == "[REDACTED]"


def test_capped_agent_role_never_sees_raw_or_partial(sec_gateway: B1Gateway) -> None:
    agent = sec_gateway.auth.authenticate(api_key="test_agent_key")
    res = sec_gateway.execute_query(
        caller=agent,
        sql='SELECT c.customer_id, c.mob_no, k.pan_no, a.curr_bal FROM customers c JOIN kyc_records k ON c.customer_id = k.customer_id JOIN accounts a ON c.customer_id = a.customer_id;',
    )
    row = res.rows[0]
    assert row["customer_id"].startswith("TOK_")
    assert row["mob_no"] == "[REDACTED]"
    assert row["pan_no"] == "[REDACTED]"
    assert row["curr_bal"] == "[REDACTED]"


def test_audit_trail_tamper_evident_and_zero_raw_pii(sec_gateway: B1Gateway) -> None:
    admin = sec_gateway.auth.authenticate(api_key="test_admin_key")
    sec_gateway.execute_query(
        caller=admin,
        sql="SELECT k.customer_id, k.pan_no, k.aadhaar_no, c.mob_no FROM kyc_records k JOIN customers c ON k.customer_id = c.customer_id;",
    )
    ok, count = sec_gateway.audit.verify_chain()
    assert ok is True
    assert count == 4

    raw_log = sec_gateway.audit.log_path.read_text(encoding="utf-8")
    for sensitive in ["ABCDE0000F", "1234 5678 9012", "9000012345", "Aarav Sharma"]:
        assert sensitive not in raw_log
