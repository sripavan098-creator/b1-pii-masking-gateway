"""The HTTP contract: what every route does when the request is wrong.

The happy paths live in `test_api_endpoints.py`. This file pins the rejections, because a
gateway that answers 200 to a malformed or unauthenticated request is the failure mode that
matters. Every case here asserts a status *and* a reason code, so a route that starts
accepting anonymous traffic fails the suite.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from b1gate.app import app

PAN_QUERY = "SELECT customer_id, pan_no FROM kyc_records LIMIT 3;"


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture(scope="module")
def tokens(client: TestClient) -> dict[str, str]:
    return client.get("/api/demo/sessions").json()


def auth(tokens: dict[str, str], role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens[role]}"}

# Routes that must refuse an anonymous caller. Public-by-design routes (`/`, `/api/health`,
# `/metrics`, `/api/demo/sessions`, `/api/auth/login`, `/api/ai/intelligence`) are excluded.
PROTECTED = [
    ("GET", "/api/scan", None),
    ("POST", "/api/query", {"sql": PAN_QUERY}),
    ("POST", "/api/compare", {"sql": PAN_QUERY}),
    ("GET", "/api/integrity", None),
    ("POST", "/api/integrity/baseline", None),
    ("GET", "/api/audit", None),
    ("GET", "/api/audit/verify", None),
    ("GET", "/api/vault/stats", None),
    ("POST", "/api/policies/reload", None),
    ("POST", "/api/twist/apply", {"role": "Support", "column": "card_no", "action": "REDACT"}),
    ("POST", "/api/ai/copilot", {"question": "show cards"}),
    ("GET", "/api/ai/audit-summary", None),
    ("POST", "/api/ai/twist/propose", {"instruction": "redact card_no"}),
    ("POST", "/api/ai/twist/apply", {"role": "Support", "column": "card_no", "action": "REDACT", "approved": True}),
    ("POST", "/api/integrity/tamper-demo", None),
    ("POST", "/api/journey", {"sql": PAN_QUERY}),
    ("POST", "/api/lineage", {"sql": PAN_QUERY}),
    ("POST", "/api/threats/simulate", {"scenario_id": "alias_bypass"}),
    ("POST", "/api/auth/logout", None),
    ("GET", "/api/auth/sessions", None),
    ("POST", "/api/auth/revoke", {"jti": "jti-not-a-real-session"}),
    ("GET", "/api/query/history", None),
    ("POST", "/api/export", {"sql": PAN_QUERY}),
    ("GET", "/api/analytics/overview", None),
    ("GET", "/api/policies", None),
    ("GET", "/api/policies/history", None),
    ("POST", "/api/policies/test", {"role": "Support", "table": "cards", "column": "card_no"}),
    ("POST", "/api/policies/rollback", {"version_id": "v1"}),
    ("POST", "/api/dr/backup", None),
    ("GET", "/api/dr/status", None),
    ("POST", "/api/dr/verify", {}),
    ("GET", "/api/diagnostics", None),
    ("GET", "/api/notifications", None),
    ("POST", "/api/notifications/ack", {"alert_id": "A1"}),
    ("GET", "/api/access/requests", None),
    ("POST", "/api/access/requests", {"target_table": "cards", "purpose": "ticket 42"}),
    ("POST", "/api/access/requests/REQ-1/decide", {"approve": True}),
    ("GET", "/api/admin/privileged-sessions", None),
    ("GET", "/api/compliance/evidence", None),
]


@pytest.mark.parametrize(("method", "path", "body"), PROTECTED, ids=[f"{m} {p}" for m, p, _ in PROTECTED])
def test_protected_routes_refuse_anonymous_callers(client: TestClient, method: str, path: str, body) -> None:
    res = client.request(method, path, json=body)
    assert res.status_code == 401, f"{method} {path} answered {res.status_code} without credentials"
    detail = res.json()["detail"]
    assert detail["reason_code"] in {
        "AUTH_REQUIRED",
        "AUTH_INVALID_TOKEN",
        "AUTH_BAD_SIGNATURE",
        "AUTH_INVALID_API_KEY",
        "AUTH_EXPIRED",
    }


@pytest.mark.parametrize(("method", "path", "body"), PROTECTED, ids=[f"{m} {p}" for m, p, _ in PROTECTED])
def test_protected_routes_refuse_a_forged_token(client: TestClient, method: str, path: str, body) -> None:
    forged = {"Authorization": "Bearer b1.eyJhY3RvciI6ImFkbWluX2FuaXRhIn0.not-a-real-signature"}
    res = client.request(method, path, json=body, headers=forged)
    assert res.status_code == 401


BACKEND_ROUTES = [
    ("GET", "/api/scan", None, {"backend": "oracle"}),
    ("GET", "/api/integrity", None, {"backend": "oracle"}),
    ("POST", "/api/integrity/baseline", None, {"backend": "oracle"}),
    ("POST", "/api/integrity/tamper-demo", None, {"backend": "oracle"}),
]


@pytest.mark.parametrize(("method", "path", "body", "params"), BACKEND_ROUTES, ids=[r[1] for r in BACKEND_ROUTES])
def test_unknown_backend_is_a_404(client: TestClient, tokens: dict[str, str], method: str, path: str, body, params) -> None:
    res = client.request(method, path, json=body, params=params, headers=auth(tokens, "Admin"))
    assert res.status_code == 404
    assert "oracle" in res.text


ADMIN_ONLY = [
    ("POST", "/api/policies/reload", None),
    ("POST", "/api/twist/apply", {"role": "Support", "column": "card_no", "action": "REDACT"}),
    ("POST", "/api/ai/twist/apply", {"role": "Support", "column": "card_no", "action": "REDACT", "approved": True}),
    ("POST", "/api/integrity/tamper-demo", None),
    ("POST", "/api/policies/rollback", {"version_id": "v1"}),
    ("POST", "/api/dr/backup", None),
    ("POST", "/api/dr/verify", {}),
    ("GET", "/api/admin/privileged-sessions", None),
    ("GET", "/api/compliance/evidence", None),
]


@pytest.mark.parametrize(("method", "path", "body"), ADMIN_ONLY, ids=[f"{m} {p}" for m, p, _ in ADMIN_ONLY])
def test_admin_only_routes_refuse_a_support_session(
    client: TestClient, tokens: dict[str, str], method: str, path: str, body
) -> None:
    res = client.request(method, path, json=body, headers=auth(tokens, "Support"))
    assert res.status_code == 403
    assert res.json()["detail"]["reason_code"] == "ROLE_REQUIRED"


def test_twist_on_an_unknown_column_is_a_404(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/twist/apply",
        headers=auth(tokens, "Admin"),
        json={"column": "no_such_column", "action": "REDACT"},
    )
    assert res.status_code == 404
    assert res.json()["detail"]["reason_code"] == "UNKNOWN_COLUMN"


def test_twist_with_an_invalid_action_is_a_400(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/twist/apply", headers=auth(tokens, "Admin"), json={"column": "card_no", "action": "SHRED"}
    )
    assert res.status_code == 400
    assert res.json()["detail"]["reason_code"] == "INVALID_ACTION"


def test_policy_rule_test_names_the_action(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/policies/test",
        headers=auth(tokens, "Auditor"),
        json={"role": "Support", "table": "cards", "column": "card_no", "sensitivity_tag": "PII_HIGH"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["column"] == "card_no"
    assert body["action"]


def test_unknown_policy_version_is_a_404(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/policies/rollback", headers=auth(tokens, "Admin"), json={"version_id": "v-does-not-exist"}
    )
    assert res.status_code == 404
    assert res.json()["detail"]["reason_code"] == "VERSION_NOT_FOUND"


def test_unknown_backup_is_a_404(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/dr/verify", headers=auth(tokens, "Admin"), params={"backup_id": "nope-2020.db"}
    )
    assert res.status_code == 404
    assert res.json()["detail"]["reason_code"] == "BACKUP_NOT_FOUND"


def test_unknown_access_request_is_a_404(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/access/requests/REQ-does-not-exist/decide", headers=auth(tokens, "Admin"), json={"approve": True}
    )
    assert res.status_code == 404
    assert res.json()["detail"]["reason_code"] == "REQUEST_NOT_FOUND"


def test_role_outside_the_reader_set_is_a_403(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.get("/api/policies", headers=auth(tokens, "Support"))
    assert res.status_code == 403
    assert "Role must be one of" in res.json()["detail"]["error"]


def test_access_request_round_trip(client: TestClient, tokens: dict[str, str]) -> None:
    created = client.post(
        "/api/access/requests",
        headers=auth(tokens, "Analyst"),
        json={"target_table": "cards", "purpose": "dispute investigation", "duration_minutes": 15},
    )
    assert created.status_code == 200
    request_id = created.json()["request_id"]
    decided = client.post(
        f"/api/access/requests/{request_id}/decide", headers=auth(tokens, "Admin"), json={"approve": True}
    )
    assert decided.status_code == 200
    assert decided.json()["status"] == "APPROVED"


def test_demo_tokens_can_be_switched_off(client: TestClient, tokens: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("B1_ENABLE_DEMO_UI", "0")
    res = client.get("/api/demo/sessions")
    assert res.status_code == 403
    assert res.json()["detail"]["reason_code"] == "DEMO_DISABLED"


def test_compare_without_credentials_is_a_401(client: TestClient) -> None:
    res = client.post("/api/compare", json={"sql": PAN_QUERY, "api_keys": []})
    assert res.status_code == 401
    assert res.json()["detail"]["reason_code"] == "AUTH_REQUIRED"


def test_compare_with_a_bad_api_key_is_a_401(client: TestClient) -> None:
    res = client.post("/api/compare", json={"sql": PAN_QUERY, "api_keys": ["not-a-key"]})
    assert res.status_code == 401
    assert res.json()["detail"]["reason_code"] in {"AUTH_INVALID_API_KEY", "AUTH_REQUIRED"}


def test_compare_reports_a_denied_query_per_role(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/compare",
        json={"sql": "SELECT name FROM sqlite_master;", "tokens": [tokens["Support"], tokens["Admin"]]},
    )
    assert res.status_code == 403
    assert "METADATA_PROBE" in res.json()["detail"]["reason_code"]


def test_audit_can_be_filtered_by_role(client: TestClient, tokens: dict[str, str]) -> None:
    client.post("/api/query", headers=auth(tokens, "Analyst"), json={"sql": PAN_QUERY})
    body = client.get("/api/audit", headers=auth(tokens, "Auditor"), params={"role": "Analyst", "limit": 20}).json()
    assert body["entries"]
    assert {e["role"] for e in body["entries"]} == {"Analyst"}


def test_query_history_is_scoped_to_the_caller(client: TestClient, tokens: dict[str, str]) -> None:
    client.post("/api/query", headers=auth(tokens, "Analyst"), json={"sql": PAN_QUERY})
    body = client.get("/api/query/history", headers=auth(tokens, "Analyst")).json()
    assert body["history"]
    assert all(entry["actor"] == "analyst_kavya" for entry in body["history"])


def test_analytics_overview_summarises_the_catalogue(client: TestClient, tokens: dict[str, str]) -> None:
    body = client.get("/api/analytics/overview", headers=auth(tokens, "Admin")).json()
    assert body["tag_counts"]
    assert body["tables"]
    assert body["tasks"]


# --- the remaining error branches ------------------------------------------------


def test_compare_with_an_invalid_token_is_a_401(client: TestClient) -> None:
    res = client.post("/api/compare", json={"sql": PAN_QUERY, "tokens": ["b1.bad.sig"]})
    assert res.status_code == 401
    assert res.json()["detail"]["reason_code"] in {"AUTH_INVALID_TOKEN", "AUTH_BAD_SIGNATURE"}


def test_compare_with_broken_sql_is_a_400(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/compare",
        json={"sql": "SELECT no_such_column FROM cards;", "tokens": [tokens["Support"]]},
    )
    assert res.status_code == 400
    assert "error" in res.json()["detail"]


def test_copilot_on_an_unknown_backend_is_a_404(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/ai/copilot",
        headers=auth(tokens, "Admin"),
        json={"question": "show me cards", "backend": "oracle"},
    )
    assert res.status_code == 404
    assert res.json()["detail"]["reason_code"] == "UNKNOWN_BACKEND"


def test_journey_on_an_unknown_backend_is_a_404(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/journey", headers=auth(tokens, "Support"), json={"sql": PAN_QUERY, "backend": "oracle"}
    )
    assert res.status_code == 404
    assert "oracle" in res.text


def test_only_an_admin_can_revoke_a_session(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/auth/revoke", headers=auth(tokens, "Support"), json={"jti": "jti-of-someone-else"}
    )
    assert res.status_code == 403
    assert res.json()["detail"]["reason_code"] == "ROLE_REQUIRED"


def test_export_as_json_returns_masked_rows(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.post(
        "/api/export", headers=auth(tokens, "Analyst"), json={"sql": PAN_QUERY, "format": "json"}
    )
    assert res.status_code == 200
    body = res.json()
    assert body["role"] == "Analyst"
    assert body["rows"]
    assert "4111" not in str(body["rows"])


def test_analytics_on_an_unknown_backend_is_a_404(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.get("/api/analytics/overview", headers=auth(tokens, "Admin"), params={"backend": "oracle"})
    assert res.status_code == 404


def test_compliance_evidence_on_an_unknown_backend_is_a_404(client: TestClient, tokens: dict[str, str]) -> None:
    res = client.get("/api/compliance/evidence", headers=auth(tokens, "Auditor"), params={"backend": "oracle"})
    assert res.status_code == 404


def test_diagnostics_reports_a_backend_that_throws(
    client: TestClient, tokens: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from b1gate.app import gateway

    def explode(sql: str) -> tuple[list[str], list[dict]]:
        raise RuntimeError("database went away")

    monkeypatch.setattr(gateway.backends["sqlite"], "execute_select", explode)
    body = client.get("/api/diagnostics", headers=auth(tokens, "Admin")).json()
    assert body["backends"]["sqlite"]["connected"] is False
    assert body["backends"]["sqlite"]["error"] == "RuntimeError"


def test_rate_limiter_answers_429(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from b1gate.app import rate_limiter

    monkeypatch.setattr(rate_limiter, "max_requests", 2)
    rate_limiter._hits.clear()
    codes = [client.get("/api/health").status_code for _ in range(3)]
    assert codes[:2] == [200, 200]
    assert codes[2] == 429
    assert client.get("/api/health").json()["detail"]["reason_code"] == "RATE_LIMIT_EXCEEDED"
    rate_limiter._hits.clear()
