"""Tamper evidence: every way of editing the audit log must be detectable."""

from __future__ import annotations

import json
from typing import Any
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


def _auditor_headers(client: Any) -> dict[str, str]:
    """Audit endpoints are role-gated; tokens come from the patched gateway."""
    token = client.get("/api/demo/sessions").json()["Auditor"]
    return {"Authorization": f"Bearer {token}"}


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
    client = TestClient(app)
    body = client.get("/api/audit/verify", headers=_auditor_headers(client)).json()
    assert body["chain_valid"] is False


# --- truncation: the seal catches what the chain alone cannot -----------------------------


def test_deleting_the_newest_entry_is_detected(gw: B1Gateway) -> None:
    _records(gw)
    log = _log(gw)
    lines = Path(log.log_path).read_text(encoding="utf-8").splitlines(True)
    Path(log.log_path).write_text("".join(lines[:-1]), encoding="utf-8")

    ok, index = log.verify_chain()
    assert ok is False
    assert index == len(lines) - 1


def test_appending_a_forged_entry_is_detected(gw: B1Gateway) -> None:
    records = _records(gw)
    forged = dict(records[-1], actor="attacker")
    with Path(_log(gw).log_path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(forged) + "\n")

    ok, _ = _log(gw).verify_chain()
    assert ok is False


def test_rewriting_the_seal_without_the_key_is_detected(gw: B1Gateway) -> None:
    log = _log(gw)
    seal_path = Path(str(log.log_path) + ".seal")
    seal = json.loads(seal_path.read_text(encoding="utf-8"))
    seal["file_entries"] = 1
    seal_path.write_text(json.dumps(seal), encoding="utf-8")

    ok, _ = log.verify_chain()
    assert ok is False
    assert log.seal_status()["matches"] is False


def test_seal_reports_what_it_covers(gw: B1Gateway) -> None:
    records = _records(gw)
    status = _log(gw).seal_status()
    assert status["protected"] is True
    assert status["matches"] is True
    assert status["entries"] == len(records)


def test_a_log_without_a_seal_still_verifies(gw: B1Gateway) -> None:
    log = _log(gw)
    _records(gw)
    Path(str(log.log_path) + ".seal").unlink()

    ok, count = log.verify_chain()
    assert ok is True and count > 0
    assert log.seal_status()["protected"] is False


def test_verify_endpoint_reports_truncation_protection(gw: B1Gateway, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from b1gate.app import app

    _records(gw)
    monkeypatch.setattr("b1gate.app.gateway", gw)
    client = TestClient(app)
    headers = _auditor_headers(client)
    body = client.get("/api/audit/verify", headers=headers).json()
    assert body["chain_valid"] is True
    assert body["truncation_protected"] is True

    log = _log(gw)
    lines = Path(log.log_path).read_text(encoding="utf-8").splitlines(True)
    Path(log.log_path).write_text("".join(lines[:-1]), encoding="utf-8")
    body = client.get("/api/audit/verify", headers=headers).json()
    assert body["chain_valid"] is False
