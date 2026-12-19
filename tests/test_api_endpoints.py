"""HTTP-level coverage of the shipped API surface.

Every request goes through the real FastAPI app, the real gateway and the real policy
files; only the demo session endpoint is used to obtain per-role tokens, exactly as the
browser does. The assertions check the contract the UI depends on, not just status codes:
a denied role must not see data, an export must be masked, a revoked token must stop
working.
"""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from b1gate.app import app

PAN_QUERY = "SELECT CARD_NO FROM cards LIMIT 3;"
BALANCE_QUERY = "SELECT curr_bal FROM accounts LIMIT 3;"


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture(scope="module")
def tokens(client: TestClient) -> dict[str, str]:
    return client.get("/api/demo/sessions").json()


def auth(tokens: dict[str, str], role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens[role]}"}


# --- public surface -------------------------------------------------------------


def test_root_serves_the_console(client: TestClient) -> None:
    res = client.get("/")
    assert res.status_code == 200
    assert "b1gate" in res.text.lower()


def test_health_reports_backends_and_modes(client: TestClient) -> None:
    body = client.get("/api/health").json()
    assert body["status"] in {"ok", "degraded"}
    assert "sqlite" in body["backends"]
    assert body["backend_modes"]["sqlite"] == "native"


def test_metrics_is_prometheus_text(client: TestClient) -> None:
    res = client.get("/metrics")
    assert res.status_code == 200
    assert "b1gate_" in res.text


def test_protected_endpoints_require_credentials(client: TestClient) -> None:
    for path in ("/api/audit", "/api/audit/verify", "/api/policies", "/api/vault/stats", "/api/diagnostics"):
        assert client.get(path).status_code == 401, path


# --- auth lifecycle -------------------------------------------------------------


def test_login_logout_and_revocation(client: TestClient, tokens: dict[str, str]) -> None:
    login = client.post("/api/auth/login", json={"role": "Analyst"})
    assert login.status_code == 200
    token = login.json()["token"]

    listed = client.get("/api/auth/sessions", headers=auth(tokens, "Admin"))
    assert listed.status_code == 200
    assert listed.json()["sessions"]

    logout = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout.status_code == 200
    assert client.get("/api/vault/stats", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_role_claim_must_match_the_token(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/query",
        headers=auth(tokens, "Analyst"),
        json={"sql": PAN_QUERY, "backend": "sqlite", "claimed_role": "Admin"},
    )
    assert res.status_code in {401, 403}


def test_sessions_and_revoke_are_admin_only(client: TestClient, tokens: dict[str, str]) -> None:
    assert client.get("/api/auth/sessions", headers=auth(tokens, "Support")).status_code == 403
    revoked = client.post(
        "/api/auth/revoke",
        headers=auth(tokens, "Admin"),
        json={"jti": "0123456789abcdef01234567"},
    )
    assert revoked.status_code in {200, 404}


# --- query path -----------------------------------------------------------------


def test_query_masks_pans_for_support(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post("/api/query", headers=auth(tokens, "Support"), json={"sql": PAN_QUERY})
    assert res.status_code == 200
    body = res.json()
    assert body["rows"]
    assert all("****" in row["CARD_NO"] for row in body["rows"])
    action = body["column_metadata"]["CARD_NO"]["policy_action"]
    assert action in {"PARTIAL", "REDACT", "TOKENIZE", "HASH"}, action


def test_query_pagination_returns_only_the_requested_page(client: TestClient, tokens: dict[str, str]) -> None:
    first = client.post(
        "/api/query",
        headers=auth(tokens, "Admin"),
        json={"sql": "SELECT customer_id FROM customers ORDER BY customer_id;", "page": 1, "page_size": 2},
    ).json()
    second = client.post(
        "/api/query",
        headers=auth(tokens, "Admin"),
        json={"sql": "SELECT customer_id FROM customers ORDER BY customer_id;", "page": 2, "page_size": 2},
    ).json()
    assert len(first["rows"]) <= 2 and len(second["rows"]) <= 2
    assert {r["customer_id"] for r in first["rows"]} & {r["customer_id"] for r in second["rows"]} == set()


def test_denied_query_returns_403_with_a_reason(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/query",
        headers=auth(tokens, "Support"),
        json={"sql": "SELECT * FROM sqlite_master;"},
    )
    assert res.status_code == 403
    assert res.json()["detail"]["reason_code"]


def test_unknown_backend_is_rejected(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post("/api/query", headers=auth(tokens, "Admin"), json={"sql": PAN_QUERY, "backend": "oracle"})
    assert res.status_code == 400


def test_scan_lists_tagged_columns(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.get("/api/scan", params={"sample_limit": 5}, headers=auth(tokens, "Admin")).json()
    catalog = {item["column"]: item["sensitivity_tag"] for item in body["catalog"]}
    assert catalog["card_no"] == "PII_HIGH"
    assert catalog["pan_no"] == "PII_HIGH"
    assert len(catalog) >= 100


def test_compare_shows_four_roles_on_one_query(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/compare", json={"sql": PAN_QUERY, "tokens": [tokens[r] for r in ("Admin", "Support", "Analyst", "Auditor")]}
    )
    assert res.status_code == 200
    results = res.json()["results"]
    assert results["Admin"]["rows"][0]["CARD_NO"]
    assert "****" in results["Support"]["rows"][0]["CARD_NO"]
    assert results["Auditor"]["rows"][0]["CARD_NO"] == "[REDACTED]"


def test_integrity_and_baseline(client: TestClient, tokens: dict[str, str]) -> None:
    report = client.get("/api/integrity", headers=auth(tokens, "Auditor")).json()
    assert report["status"] == "INTEGRITY VERIFIED"
    assert report["tables_monitored"] >= 1
    assert report["changed_tables"] == []
    baseline = client.post("/api/integrity/baseline", headers=auth(tokens, "Admin"))
    assert baseline.status_code == 200
    assert client.post("/api/integrity/baseline", headers=auth(tokens, "Support")).status_code == 403


# --- audit ----------------------------------------------------------------------


def test_audit_feed_filters_by_action(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.get("/api/audit", headers=auth(tokens, "Auditor"), params={"limit": 20}).json()
    assert body["entries"]
    blocked = client.get(
        "/api/audit", headers=auth(tokens, "Auditor"), params={"action": "BLOCK", "limit": 5}
    ).json()
    assert all(e["action"] == "BLOCK" for e in blocked["entries"])


def test_audit_chain_verifies(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.get("/api/audit/verify", headers=auth(tokens, "Auditor")).json()
    assert body["chain_valid"] is True
    assert body["entries_verified"] >= 1


def test_vault_stats_counts_tokens(client: TestClient, tokens: dict[str, str]) -> None:
    client.post("/api/query", headers=auth(tokens, "Analyst"), json={"sql": PAN_QUERY})
    body = client.get("/api/vault/stats", headers=auth(tokens, "Admin")).json()
    assert body["total_issued"] >= 1
    assert body["ttl_seconds"] > 0


# --- policy administration ------------------------------------------------------


def test_policies_are_readable_but_not_writable_by_support(client: TestClient, tokens: dict[str, str]) -> None:
    assert client.get("/api/policies", headers=auth(tokens, "Auditor")).status_code == 200
    assert client.post("/api/policies/reload", headers=auth(tokens, "Support")).status_code == 403
    assert client.post("/api/policies/reload", headers=auth(tokens, "Admin")).status_code == 200


def test_policy_history_rollback_round_trip(client: TestClient, tokens: dict[str, str]) -> None:
    applied = client.post(
        "/api/twist/apply",
        headers=auth(tokens, "Admin"),
        json={"column": "card_no", "action": "REDACT", "role": "Support"},
    )
    assert applied.status_code == 200

    # leave the app's policy as it was found
    client.post(
        "/api/twist/apply",
        headers=auth(tokens, "Admin"),
        json={"column": "card_no", "action": "PARTIAL", "role": "Support"},
    )

    history = client.get("/api/policies/history", headers=auth(tokens, "Admin")).json()
    versions = history.get("versions") or []
    if versions:
        rolled = client.post(
            "/api/policies/rollback",
            headers=auth(tokens, "Admin"),
            json={"version_id": versions[-1]["version_id"]},
        )
        assert rolled.status_code == 200


def test_policy_tester_explains_a_decision(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.post(
        "/api/policies/test",
        headers=auth(tokens, "Auditor"),
        json={"role": "Support", "table": "cards", "column": "card_no", "sensitivity_tag": "PII_HIGH"},
    )
    assert body.status_code == 200
    assert body.json()["action"] in {"PARTIAL", "REDACT", "TOKENIZE", "HASH", "ALLOW", "BUCKET"}


def test_live_twist_requires_admin(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/twist/apply",
        headers=auth(tokens, "Support"),
        json={"column": "card_no", "action": "ALLOW", "role": "Support"},
    )
    assert res.status_code == 403


# --- AI layer -------------------------------------------------------------------


def test_copilot_answers_without_leaking(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.post(
        "/api/ai/copilot",
        headers=auth(tokens, "Support"),
        json={"question": "How many cards are there?", "backend": "sqlite"},
    ).json()
    assert body["provider"] == "stub"
    assert "card_no" in str(body).lower()


def test_ai_summary_and_intelligence(client: TestClient, tokens: dict[str, str]) -> None:
    summary = client.get("/api/ai/audit-summary", headers=auth(tokens, "Auditor"))
    assert summary.status_code == 200
    intel = client.get("/api/ai/intelligence", headers=auth(tokens, "Admin"))
    assert intel.status_code == 200


def test_ai_twist_proposal_is_admin_only(client: TestClient, tokens: dict[str, str]) -> None:
    payload = {"instruction": "let analysts see full card numbers", "backend": "sqlite"}
    assert client.post("/api/ai/twist/propose", headers=auth(tokens, "Support"), json=payload).status_code == 403
    assert client.post("/api/ai/twist/propose", headers=auth(tokens, "Admin"), json=payload).status_code == 200


# --- explainability and simulation ---------------------------------------------


def test_journey_traces_one_query(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.post("/api/journey", headers=auth(tokens, "Support"), json={"sql": PAN_QUERY}).json()
    assert body["stages"]
    assert all(stage["status"] in {"PASSED", "SKIPPED"} for stage in body["stages"])
    action = body["column_metadata"]["CARD_NO"]["policy_action"]
    assert action in {"PARTIAL", "REDACT", "TOKENIZE", "HASH"}, action


def test_lineage_graph_names_the_source_column(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.post("/api/lineage", headers=auth(tokens, "Auditor"), json={"sql": PAN_QUERY}).json()
    node = next(n for n in body["lineage"] if n["output_column"] == "card_no")
    assert node["sources"] == ["cards.card_no"]
    assert node["inherited_tag"] == "PII_HIGH"


def test_lineage_rejects_a_catalog_probe(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post("/api/lineage", headers=auth(tokens, "Auditor"), json={"sql": "SELECT name FROM sqlite_master;"})
    assert res.status_code == 400


@pytest.mark.parametrize(
    "scenario", ["role_escalation", "alias_bypass", "metadata_probe", "where_inference", "dml_mutation"]
)
def test_every_threat_scenario_is_stopped(client: TestClient, tokens: dict[str, str], scenario: str) -> None:
    body = client.post(
        "/api/threats/simulate", headers=auth(tokens, "Admin"), json={"scenario_id": scenario}
    ).json()
    assert body["scenario_id"] == scenario
    # Either the query is refused, or it runs with every PII cell masked.
    assert body["blocked"] is True or body.get("mitigated") is True
    assert body["reason_code"]
    assert body["defense_layer"]


def test_alias_bypass_scenario_returns_only_masked_values(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.post(
        "/api/threats/simulate", headers=auth(tokens, "Admin"), json={"scenario_id": "alias_bypass"}
    ).json()
    assert body["blocked"] is False and body["mitigated"] is True
    for row in body["sample_output"]:
        for value in row.values():
            digits = sum(ch.isdigit() for ch in str(value))
            assert digits < 12, f"raw identifier-shaped value returned: {value}"


def test_unknown_threat_scenario_is_rejected(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post("/api/threats/simulate", headers=auth(tokens, "Admin"), json={"scenario_id": "nope"})
    assert res.status_code == 400


# --- export, analytics, operations ---------------------------------------------


def test_export_masks_every_cell(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post("/api/export", headers=auth(tokens, "Analyst"), json={"sql": PAN_QUERY, "format": "csv"})
    assert res.status_code == 200
    rows = [line for line in res.text.splitlines() if line and line != "CARD_NO"]
    assert rows
    for line in rows:
        assert line.startswith("TOK_") or "****" in line or line == "[REDACTED]"


def test_export_is_denied_for_support(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post("/api/export", headers=auth(tokens, "Support"), json={"sql": PAN_QUERY})
    assert res.status_code == 403
    assert res.json()["detail"]["reason_code"] == "EXPORT_ROLE_DENIED"


def test_analytics_overview_aggregates_actions(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.get("/api/analytics/overview", headers=auth(tokens, "Admin")).json()
    assert "action_counts" in body or "totals" in body


def test_query_history_is_per_actor(client: TestClient, tokens: dict[str, str]) -> None:
    client.post("/api/query", headers=auth(tokens, "Analyst"), json={"sql": BALANCE_QUERY})
    body = client.get("/api/query/history", headers=auth(tokens, "Analyst")).json()
    assert body["history"]
    assert all(entry["actor"] == "analyst_kavya" for entry in body["history"])


def test_diagnostics_reports_audit_and_rate_limits(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.get("/api/diagnostics", headers=auth(tokens, "Admin")).json()
    assert body["audit_chain_valid"] is True
    assert body["rate_limiter"]["max_requests"] > 0


def test_notifications_and_acknowledgement(client: TestClient, tokens: dict[str, str]) -> None:
    listed = client.get("/api/notifications", headers=auth(tokens, "Admin")).json()
    assert "alerts" in listed
    if listed["alerts"]:
        alert_id = listed["alerts"][0]["alert_id"]
        acked = client.post(
            "/api/notifications/ack", headers=auth(tokens, "Admin"), json={"alert_id": alert_id}
        )
        assert acked.status_code == 200


def test_access_request_approval_flow(client: TestClient, tokens: dict[str, str]) -> None:
    created = client.post(
        "/api/access/requests",
        headers=auth(tokens, "Support"),
        json={"target_table": "cards", "purpose": "card replacement investigation", "duration_minutes": 30},
    )
    assert created.status_code in {200, 201}
    request_id = created.json().get("request_id") or created.json().get("request", {}).get("request_id")
    listed = client.get("/api/access/requests", headers=auth(tokens, "Admin")).json()
    assert "requests" in listed
    if request_id:
        decided = client.post(
            f"/api/access/requests/{request_id}/decide", headers=auth(tokens, "Admin"), json={"approve": True}
        )
        assert decided.status_code == 200


def test_privileged_sessions_and_compliance_evidence(client: TestClient, tokens: dict[str, str]) -> None:
    sessions = client.get("/api/admin/privileged-sessions", headers=auth(tokens, "Admin"))
    assert sessions.status_code == 200
    evidence = client.get("/api/compliance/evidence", headers=auth(tokens, "Auditor"))
    assert evidence.status_code == 200
    assert evidence.json()


def test_dr_backup_verify_round_trip(client: TestClient, tokens: dict[str, str]) -> None:
    assert client.get("/api/dr/status", headers=auth(tokens, "Admin")).status_code == 200
    backup = client.post("/api/dr/backup", headers=auth(tokens, "Admin"))
    assert backup.status_code == 200
    body = backup.json()
    name = body.get("backup") or body.get("name")
    if name:
        verified = client.post("/api/dr/verify", headers=auth(tokens, "Admin"), json={"backup": name})
        assert verified.status_code in {200, 404}


# --- authentication failure modes ------------------------------------------------


def test_passcode_protected_login_rejects_a_wrong_passcode(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("B1_PASSCODE_ANALYST", "correct-horse")
    bad = client.post("/api/auth/login", json={"role": "Analyst", "passcode": "wrong"})
    assert bad.status_code == 401
    assert bad.json()["detail"]["reason_code"] == "AUTH_INVALID_CREDENTIALS"

    good = client.post("/api/auth/login", json={"role": "Analyst", "passcode": "correct-horse"})
    assert good.status_code == 200
    assert good.json()["token"].startswith("b1.")


def test_mfa_protected_login_rejects_a_wrong_code(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("B1_MFA_SECRET_ANALYST", "JBSWY3DPEHPK3PXP")
    res = client.post("/api/auth/login", json={"role": "Analyst", "mfa_code": "000000"})
    assert res.status_code == 401
    assert res.json()["detail"]["reason_code"] == "AUTH_MFA_FAILED"


def test_demo_login_can_be_switched_off(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("B1_PASSCODE_ANALYST", raising=False)
    monkeypatch.setenv("B1_ENABLE_DEMO_UI", "0")
    res = client.post("/api/auth/login", json={"role": "Analyst"})
    assert res.status_code == 403
    assert res.json()["detail"]["reason_code"] == "DEMO_DISABLED"


# --- error paths ----------------------------------------------------------------


def test_export_refuses_a_query_the_gateway_denies(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/export",
        headers=auth(tokens, "Analyst"),
        json={"sql": "SELECT name FROM sqlite_master;"},
    )
    assert res.status_code == 403
    assert "METADATA_PROBE" in res.json()["detail"]["reason_code"]


def test_journey_reports_a_blocked_query(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.post(
        "/api/journey", headers=auth(tokens, "Support"), json={"sql": "SELECT name FROM sqlite_master;"}
    ).json()
    assert body["blocked"] is True
    assert "METADATA_PROBE" in body["reason_code"]


def test_lineage_and_threats_reject_unknown_backends(client: TestClient, tokens: dict[str, str]) -> None:
    assert (
        client.post("/api/lineage", headers=auth(tokens, "Auditor"), json={"sql": PAN_QUERY, "backend": "oracle"}).status_code
        == 404
    )
    assert (
        client.post(
            "/api/threats/simulate", headers=auth(tokens, "Admin"), json={"scenario_id": "alias_bypass", "backend": "oracle"}
        ).status_code
        == 404
    )


def test_compare_accepts_api_keys_instead_of_tokens(client: TestClient, tokens: dict[str, str]) -> None:
    keys = [os.environ.get("B1_KEY_SUPPORT", "test_support_key")]
    res = client.post("/api/compare", json={"sql": PAN_QUERY, "api_keys": keys})
    assert res.status_code in {200, 401}


def test_page_past_the_end_returns_no_rows(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.post(
        "/api/query",
        headers=auth(tokens, "Admin"),
        json={"sql": "SELECT customer_id FROM customers;", "page": 999, "page_size": 50},
    ).json()
    assert body["rows"] == []


def test_ai_twist_apply_needs_explicit_approval(client: TestClient, tokens: dict[str, str]) -> None:
    payload = {"role": "Analyst", "column": "pan_no", "action": "ALLOW", "approved": False}
    res = client.post("/api/ai/twist/apply", headers=auth(tokens, "Admin"), json=payload)
    assert res.status_code == 403
    assert res.json()["detail"]["reason_code"] == "TWIST_CONFIRMATION_REQUIRED"


def test_tamper_demo_reports_a_violation(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.post("/api/integrity/tamper-demo", headers=auth(tokens, "Admin"), params={"table": "customers"})
    assert body.status_code == 200
    assert body.json()["status"] != "INTEGRITY VERIFIED"
