"""Comprehensive security, reliability, and enterprise control tests for b1gate."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from fastapi.testclient import TestClient

from b1gate.app import app, gateway
from b1gate.security import SlidingWindowRateLimiter

client = TestClient(app)


def _login(role: str, **extra: str) -> dict:
    r = client.post("/api/auth/login", json={"role": role, **extra})
    assert r.status_code == 200, r.text
    return r.json()


def _totp_now(secret_b32: str) -> str:
    padded = secret_b32.strip().upper() + "=" * ((8 - len(secret_b32.strip()) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", int(time.time()) // 30)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    pos = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[pos : pos + 4])[0] & 0x7FFFFFFF
    return f"{truncated % 1000000:06d}"


def test_token_revocation_logout_and_security_headers() -> None:
    sess = _login("Support")
    tok = sess["token"]
    ok = client.post(
        "/api/query",
        headers={"Authorization": f"Bearer {tok}"},
        json={"sql": "SELECT ticket_id FROM support_tickets LIMIT 1;", "backend": "sqlite"},
    )
    assert ok.status_code == 200
    assert ok.headers.get("x-content-type-options") == "nosniff"
    assert ok.headers.get("x-frame-options") == "DENY"
    assert ok.headers.get("cache-control") == "no-store"

    out = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {tok}"})
    assert out.status_code == 200
    assert out.json()["revoked"] is True

    after = client.post(
        "/api/query",
        headers={"Authorization": f"Bearer {tok}"},
        json={"sql": "SELECT ticket_id FROM support_tickets LIMIT 1;", "backend": "sqlite"},
    )
    assert after.status_code == 403
    assert after.json()["detail"]["reason_code"] == "AUTH_REVOKED"


def test_mfa_and_failed_login_lockout(monkeypatch) -> None:
    secret = "JBSWY3DPEHPK3PXP"
    monkeypatch.setenv("B1_MFA_SECRET_ADMIN", secret)
    bad_mfa = client.post("/api/auth/login", json={"role": "Admin", "mfa_code": "000000"})
    assert bad_mfa.status_code == 401
    assert bad_mfa.json()["detail"]["reason_code"] == "AUTH_MFA_FAILED"

    good_mfa = client.post("/api/auth/login", json={"role": "Admin", "mfa_code": _totp_now(secret)})
    assert good_mfa.status_code == 200
    assert good_mfa.json()["mfa_enforced"] is True
    monkeypatch.delenv("B1_MFA_SECRET_ADMIN", raising=False)
    gateway.auth.clear_failed_logins("admin_anita")

    monkeypatch.setenv("B1_PASSCODE_SUPPORT", "correct-horse")
    for _ in range(5):
        r = client.post("/api/auth/login", json={"role": "Support", "passcode": "wrong"})
        assert r.status_code == 401
    locked = client.post("/api/auth/login", json={"role": "Support", "passcode": "correct-horse"})
    assert locked.status_code == 429
    assert locked.json()["detail"]["reason_code"] == "AUTH_LOCKED_OUT"
    gateway.auth.clear_failed_logins("support_ravi")


def test_rate_limiter_unit() -> None:
    rl = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert rl.allow("ip1")[0] is True
    assert rl.allow("ip1")[0] is True
    assert rl.allow("ip1")[0] is False
    assert rl.blocked_count == 1


def test_pagination_history_and_permission_gated_export() -> None:
    analyst = _login("Analyst")
    support = _login("Support")

    q = client.post(
        "/api/query",
        headers={"Authorization": f"Bearer {analyst['token']}"},
        # A literal UNION keeps the expected total independent of how many rows the
        # configured database holds.
        json={
            "sql": "SELECT 1 AS n UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5;",
            "backend": "sqlite",
            "page": 2,
            "page_size": 2,
        },
    )
    assert q.status_code == 200
    body = q.json()
    assert body["total_rows"] == 5
    assert body["row_count"] == 2
    assert body["page"] == 2
    assert body["duration_ms"] >= 0.0

    hist = client.get("/api/query/history", headers={"Authorization": f"Bearer {analyst['token']}"})
    assert hist.status_code == 200
    assert len(hist.json()["history"]) >= 1

    denied_exp = client.post(
        "/api/export",
        headers={"Authorization": f"Bearer {support['token']}"},
        json={"sql": "SELECT ticket_id FROM support_tickets LIMIT 2;", "backend": "sqlite", "format": "csv"},
    )
    assert denied_exp.status_code == 403

    ok_exp = client.post(
        "/api/export",
        headers={"Authorization": f"Bearer {analyst['token']}"},
        json={"sql": "SELECT pan_no FROM kyc_records LIMIT 2;", "backend": "sqlite", "format": "csv"},
    )
    assert ok_exp.status_code == 200
    assert "TOK_" in ok_exp.text


def test_policy_version_test_and_rollback() -> None:
    admin = _login("Admin")
    hdrs = {"Authorization": f"Bearer {admin['token']}"}

    test_rule = client.post(
        "/api/policies/test",
        headers=hdrs,
        json={"role": "Support", "table": "cards", "column": "card_no", "sensitivity_tag": "PII_HIGH"},
    )
    assert test_rule.status_code == 200
    assert test_rule.json()["action"] == "PARTIAL"

    hist_before = client.get("/api/policies/history", headers=hdrs).json()["versions"]
    base_ver = hist_before[-1]["version_id"]

    twist = client.post("/api/twist/apply", headers=hdrs, json={"column": "card_no", "action": "REDACT"})
    assert twist.status_code == 200

    rb = client.post("/api/policies/rollback", headers=hdrs, json={"version_id": base_ver})
    assert rb.status_code == 200
    assert rb.json()["rolled_back_to"] == base_ver


def test_backup_dr_diagnostics_notifications_access_and_compliance() -> None:
    admin = _login("Admin")
    support = _login("Support")
    auditor = _login("Auditor")

    bkp = client.post("/api/dr/backup", headers={"Authorization": f"Bearer {admin['token']}"})
    assert bkp.status_code == 200
    bkp_id = bkp.json()["backup_id"]

    ver = client.post(f"/api/dr/verify?backup_id={bkp_id}", headers={"Authorization": f"Bearer {auditor['token']}"})
    assert ver.status_code == 200
    assert ver.json()["sqlite_integrity_check"] == "ok"
    assert ver.json()["sha256_match"] is True

    diag = client.get("/api/diagnostics", headers={"Authorization": f"Bearer {admin['token']}"})
    assert diag.status_code == 200
    assert diag.json()["backends"]["sqlite"]["connected"] is True

    # Trigger a blocked export to verify real notification derivation & acknowledgement
    client.post(
        "/api/export",
        headers={"Authorization": f"Bearer {support['token']}"},
        json={"sql": "SELECT ticket_id FROM support_tickets LIMIT 1;", "backend": "sqlite", "format": "csv"},
    )
    notifs = client.get("/api/notifications", headers={"Authorization": f"Bearer {auditor['token']}"}).json()
    assert notifs["total"] >= 1
    first_id = notifs["alerts"][0]["alert_id"]
    ack = client.post(
        "/api/notifications/ack",
        headers={"Authorization": f"Bearer {auditor['token']}"},
        json={"alert_id": first_id},
    )
    assert ack.status_code == 200
    assert ack.json()["acknowledged"] is True

    # Access request workflow
    req = client.post(
        "/api/access/requests",
        headers={"Authorization": f"Bearer {support['token']}"},
        json={"target_table": "loan_applications", "purpose": "escalated_kyc_review", "duration_minutes": 15},
    )
    assert req.status_code == 200
    req_id = req.json()["request_id"]
    dec = client.post(
        f"/api/access/requests/{req_id}/decide",
        headers={"Authorization": f"Bearer {admin['token']}"},
        json={"approve": True},
    )
    assert dec.status_code == 200
    assert dec.json()["status"] == "APPROVED"

    priv = client.get("/api/admin/privileged-sessions", headers={"Authorization": f"Bearer {admin['token']}"})
    assert priv.status_code == 200
    assert len(priv.json()["active_sessions"]) >= 1

    ev = client.get("/api/compliance/evidence?backend=sqlite", headers={"Authorization": f"Bearer {auditor['token']}"})
    assert ev.status_code == 200
    assert "does not constitute formal regulatory certification" in ev.json()["disclaimer"]
    assert len(ev.json()["controls"]) == 3
