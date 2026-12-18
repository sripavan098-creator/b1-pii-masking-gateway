"""Tamper evidence: every way of editing the audit log must be detectable."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from b1gate.audit import HashChainedAuditLog
from b1gate.gateway import B1Gateway
from tests.fixtures.saffron_fixture import build_isolated_b1gate


@pytest.fixture()
def gw(tmp_path: Path) -> B1Gateway:
    gateway = build_isolated_b1gate(tmp_path)
    support = gateway.auth.authenticate(api_key="test_support_key")
    gateway.execute_query(caller=support, sql='SELECT "CARD_NO" FROM cards LIMIT 2;')
    gateway.execute_query(caller=support, sql='SELECT "CUSTOMER_ID" FROM customers LIMIT 1;')
    gateway.execute_query(caller=support, sql='SELECT "BRANCH_CODE" FROM branches LIMIT 1;')
    return gateway


def _log(gw: B1Gateway) -> HashChainedAuditLog:
    return gw.audit


def _records(gw: B1Gateway) -> list[dict]:
    path = Path(_log(gw).log_path)
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _rewrite(gw: B1Gateway, records: list[dict]) -> None:
    path = Path(_log(gw).log_path)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def test_chain_verifies_before_any_tampering(gw: B1Gateway) -> None:
    ok, count = _log(gw).verify_chain()
    assert ok is True
    assert count >= 2


def test_edited_payload_breaks_the_chain(gw: B1Gateway) -> None:
    records = _records(gw)
    records[0]["actor"] = "someone_else"
    _rewrite(gw, records)

    ok, idx = _log(gw).verify_chain()
    assert ok is False
    assert idx == 0


def test_deleted_middle_entry_breaks_the_chain(gw: B1Gateway) -> None:
    records = _records(gw)
    assert len(records) >= 3
    _rewrite(gw, [records[0], *records[2:]])

    ok, idx = _log(gw).verify_chain()
    assert ok is False
    assert idx == 1


def test_reordered_entries_break_the_chain(gw: B1Gateway) -> None:
    records = _records(gw)
    _rewrite(gw, [records[1], records[0], *records[2:]])

    ok, idx = _log(gw).verify_chain()
    assert ok is False
    assert idx == 0


def test_corrupt_line_is_reported_not_raised(gw: B1Gateway) -> None:
    path = Path(_log(gw).log_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = '{"actor": "truncated'
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, idx = _log(gw).verify_chain()
    assert ok is False
    assert idx == 1


def test_forged_entry_with_recomputed_hash_is_still_caught(gw: B1Gateway) -> None:
    """An attacker who edits an entry and recomputes its own hash breaks the next link."""
    records = _records(gw)
    forged = dict(records[0])
    forged["role"] = "Admin"
    forged["entry_hash"] = HashChainedAuditLog._compute_hash(
        {k: v for k, v in forged.items() if k not in {"prev_hash", "entry_hash"}},
        forged["prev_hash"],
    )
    _rewrite(gw, [forged, *records[1:]])

    ok, idx = _log(gw).verify_chain()
    assert ok is False
    assert idx == 1


def test_audit_never_records_raw_pii(gw: B1Gateway) -> None:
    support = gw.auth.authenticate(api_key="test_support_key")
    res = gw.execute_query(caller=support, sql='SELECT "CARD_NO", "CUSTOMER_ID" FROM cards LIMIT 1;')
    raw_card = res.rows[0]["CARD_NO"]
    raw_cif = res.rows[0]["CUSTOMER_ID"]

    blob = Path(_log(gw).log_path).read_text(encoding="utf-8")
    assert raw_card.replace("-", "") not in blob
    assert raw_cif not in blob


def test_verify_endpoint_reports_a_broken_chain(gw: B1Gateway, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from b1gate.app import app

    records = _records(gw)
    records[0]["actor"] = "someone_else"
    _rewrite(gw, records)

    monkeypatch.setattr("b1gate.app.gateway", gw)
    body = TestClient(app).get("/api/audit/verify").json()
    assert body["chain_valid"] is False
