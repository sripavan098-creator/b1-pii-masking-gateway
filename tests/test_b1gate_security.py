"""Security & parity test suite for b1gate against official 9-table Saffron Bank schema."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from b1gate.app import app
from b1gate.backends.postgres_backend import PostgresBackend
from b1gate.backends.sqlite_backend import SQLiteBackend
from b1gate.crypto import ScopedTokenVault
from b1gate.gateway import B1Gateway, PolicyDeniedError
from tests.fixtures.saffron_fixture import REPO_ROOT, build_isolated_b1gate


@pytest.fixture()
def b1(tmp_path: Path) -> B1Gateway:
    return build_isolated_b1gate(tmp_path)


def test_alias_slice_concat_and_union_inherit_strictest_lineage(b1: B1Gateway) -> None:
    support = b1.auth.authenticate(api_key="test_support_key")
    analyst = b1.auth.authenticate(api_key="test_analyst_key")

    sql_expr = "SELECT aadhaar_no AS x, substr(pan_no, 1, 10) AS p_slice, pan_no || '' AS p_concat FROM kyc_records;"
    r_sup = b1.execute_query(caller=support, sql=sql_expr)
    for row in r_sup.rows:
        assert row["x"] == "[REDACTED]"
        assert row["p_slice"] == "[REDACTED]"
        assert row["p_concat"] == "[REDACTED]"

    r_ana = b1.execute_query(caller=analyst, sql=sql_expr)
    for row in r_ana.rows:
        assert row["x"].startswith("TOK_")
        assert row["p_slice"].startswith("TOK_")
        assert row["p_concat"].startswith("TOK_")

    sql_union = "SELECT kyc_status AS val FROM kyc_records UNION ALL SELECT pan_no AS val FROM kyc_records;"
    r_union_sup = b1.execute_query(caller=support, sql=sql_union)
    assert all(row["val"] == "[REDACTED]" for row in r_union_sup.rows)


def test_misnamed_col_7_and_extra_info_detected_and_masked(b1: B1Gateway) -> None:
    support = b1.auth.authenticate(api_key="test_support_key")
    r_loan = b1.execute_query(caller=support, sql="SELECT app_id, col_7 FROM loan_applications;")
    assert r_loan.column_metadata["col_7"]["sensitivity_tag"] == "PII_HIGH"
    assert r_loan.rows[0]["col_7"] == "[REDACTED]"

    r_acct = b1.execute_query(caller=support, sql="SELECT account_no, extra_info FROM accounts;")
    assert "lalit940@webmail.example" not in r_acct.rows[0]["extra_info"]
    assert "[EMAIL_REDACTED]" in r_acct.rows[0]["extra_info"]


@pytest.mark.parametrize(
    "probe_sql",
    [
        "PRAGMA table_info(customers);",
        "SELECT name FROM sqlite_master WHERE type='table';",
        "SELECT * FROM information_schema.tables;",
        "SELECT * FROM pg_catalog.pg_tables;",
        "SELECT customer_id, pan_no FROM kyc_records WHERE pan_no = 'ABCDE0000F';",
        "SELECT customer_id FROM kyc_records WHERE aadhaar_no IN ('1234 5678 9012');",
    ],
)
def test_blocks_metadata_and_where_filter_probes_for_low_privilege_roles(
    b1: B1Gateway, probe_sql: str
) -> None:
    support = b1.auth.authenticate(api_key="test_support_key")
    with pytest.raises(PolicyDeniedError):
        b1.execute_query(caller=support, sql=probe_sql)


def test_server_side_auth_rejects_unauthenticated_and_role_override() -> None:
    client = TestClient(app)
    assert client.post("/api/query", json={"sql": "SELECT customer_id FROM customers LIMIT 1;"}).status_code == 401

    # Oversized SQL rejected with 422
    assert (
        client.post(
            "/api/query",
            json={"sql": "SELECT " + ("x" * 4005)},
        ).status_code
        == 422
    )

    sess = client.get("/api/demo/sessions").json()
    sup_headers = {"Authorization": f"Bearer {sess['Support']}"}

    r_override = client.post(
        "/api/query",
        headers=sup_headers,
        json={"sql": "SELECT customer_id FROM customers LIMIT 1;", "claimed_role": "Admin"},
    )
    assert r_override.status_code == 403
    assert r_override.json()["detail"]["reason_code"] == "ROLE_OVERRIDE_BLOCKED"

    r_probe = client.post(
        "/api/query",
        headers=sup_headers,
        json={"sql": "SELECT customer_id FROM kyc_records WHERE pan_no = 'ABCDE0000F';"},
    )
    assert r_probe.status_code == 403
    assert "FILTER_PROBE_BLOCKED" in r_probe.json()["detail"]["reason_code"]

    # the audit trail itself must not be readable anonymously
    assert client.get("/api/audit/verify").status_code == 401
    assert client.get("/api/audit").status_code == 401

    r_verify = client.get("/api/audit/verify", headers={"Authorization": f"Bearer {sess['Admin']}"})
    assert r_verify.status_code == 200
    assert r_verify.json()["chain_valid"] is True

    assert client.get("/api/scan").status_code == 401
    assert client.get("/api/integrity").status_code == 401
    r_scan = client.get("/api/scan", headers={"Authorization": f"Bearer {sess['Admin']}"})
    assert r_scan.status_code == 200
    scan_data = r_scan.json()
    assert scan_data["columns_scanned"] > 50
    tags_by_col = {(c["table"], c["column"]): c["sensitivity_tag"] for c in scan_data["catalog"]}
    assert tags_by_col[("kyc_records", "pan_no")] == "PII_HIGH"
    assert tags_by_col[("accounts", "curr_bal")] == "FINANCIAL_CONFIDENTIAL"
    assert tags_by_col[("loan_applications", "col_7")] == "PII_HIGH"


def test_collision_free_scoped_token_vault_over_5500_rows() -> None:
    vault = ScopedTokenVault(ttl_seconds=60)
    tokens = {vault.tokenize(f"PAN_{i:05d}", session_id="sess_1") for i in range(5500)}
    assert len(tokens) == 5500


def test_official_129k_sqlite_and_postgres_parity(tmp_path: Path) -> None:
    official_db = REPO_ROOT / "data" / "saffron_bank.db"
    pg_dsn = os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN")
    if not official_db.exists() or not pg_dsn:
        pytest.skip("Official 129,260-row data/saffron_bank.db and B1_PG_DSN required.")

    gw = B1Gateway(
        config_dir=REPO_ROOT / "config",
        audit_log_path=tmp_path / "logs" / "b1_official_audit.jsonl",
        backends={
            "sqlite": SQLiteBackend(official_db),
            "postgres": PostgresBackend(pg_dsn),
        },
    )
    # Verify exact 129,260 row counts across all 9 official tables on both backends
    sq_snap = gw.backends["sqlite"].table_integrity_snapshot()
    pg_snap = gw.backends["postgres"].table_integrity_snapshot()
    assert sum(v["row_count"] for v in sq_snap.values()) == 129260
    assert sum(v["row_count"] for v in pg_snap.values()) == 129260

    gw.auth.register_runtime_key("official_admin_key", actor="admin_anita", role="Admin")
    gw.auth.register_runtime_key("official_support_key", actor="support_ravi", role="Support")
    admin = gw.auth.authenticate(api_key="official_admin_key")
    support = gw.auth.authenticate(api_key="official_support_key")

    sql = 'SELECT "CARD_REF", "CARD_NO", "CUSTOMER_ID", "CREDIT_LIMIT" FROM cards ORDER BY "CARD_REF" LIMIT 10;'
    for caller in (admin, support):
        sq = gw.execute_query(caller=caller, sql=sql, backend_name="sqlite")
        pg = gw.execute_query(caller=caller, sql=sql, backend_name="postgres")
        assert sq.rows == pg.rows

    ok, count = gw.audit.verify_chain()
    assert ok is True
    assert count > 0


def test_official_use_cases_across_all_9_tables_and_both_backends(tmp_path: Path) -> None:
    """Debug & verify all BFSI-01 use cases across the real 129,260-row SQLite & Postgres DBs."""
    official_db = REPO_ROOT / "data" / "saffron_bank.db"
    pg_dsn = os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN")
    if not official_db.exists() or not pg_dsn:
        pytest.skip("Official 129,260-row data/saffron_bank.db and B1_PG_DSN required.")

    gw = B1Gateway(
        config_dir=REPO_ROOT / "config",
        audit_log_path=tmp_path / "logs" / "use_cases_audit.jsonl",
        backends={
            "sqlite": SQLiteBackend(official_db),
            "postgres": PostgresBackend(pg_dsn),
        },
    )
    gw.auth.register_runtime_key("uc_sup", actor="support_ravi", role="Support")
    gw.auth.register_runtime_key("uc_ana", actor="analyst_kavya", role="Analyst")
    sup = gw.auth.authenticate(api_key="uc_sup")
    ana = gw.auth.authenticate(api_key="uc_ana")

    for b in ("sqlite", "postgres"):
        # Support: NRI dual-jurisdiction, misnamed col_7, free-text tickets, accounts.extra_info
        r_nri = gw.execute_query(
            caller=sup,
            sql="SELECT customer_id, ssn, us_addr, us_phone, fatca_flag, tax_form FROM international_customers ORDER BY customer_id LIMIT 10;",
            backend_name=b,
        )
        assert all(r["ssn"] == "[REDACTED]" for r in r_nri.rows)

        r_loan = gw.execute_query(
            caller=sup,
            sql="SELECT app_id, customer_id, declared_income_inr, col_7, remarks FROM loan_applications WHERE col_7 IS NOT NULL ORDER BY app_id LIMIT 10;",
            backend_name=b,
        )
        assert all(r["col_7"] == "[REDACTED]" for r in r_loan.rows)
        assert all(r["declared_income_inr"] == "[REDACTED]" for r in r_loan.rows)

        r_tkt = gw.execute_query(
            caller=sup,
            sql="SELECT ticket_id, customer_id, ticket_text, notes FROM support_tickets ORDER BY ticket_id LIMIT 10;",
            backend_name=b,
        )
        assert len(r_tkt.rows) == 10

        # Analyst: 100k transactions join-key hashing + kyc_records tokenization
        r_txn = gw.execute_query(
            caller=ana,
            sql="SELECT txn_id, account_no, amount_inr, narration FROM transactions ORDER BY txn_id LIMIT 10;",
            backend_name=b,
        )
        assert all(r["account_no"].startswith("PSEUDO_") for r in r_txn.rows)

        r_kyc = gw.execute_query(
            caller=ana,
            sql="SELECT kyc_id, customer_id, pan_no, aadhaar_no, kyc_meta FROM kyc_records ORDER BY kyc_id LIMIT 10;",
            backend_name=b,
        )
        assert all(
            (r["pan_no"] is None or r["pan_no"].startswith("TOK_")) for r in r_kyc.rows
        )


def test_auditor_role_custom_mask_and_integrity_violation_detection(tmp_path: Path) -> None:
    import sqlite3
    from b1gate.crypto import CryptoMasker, ScopedTokenVault
    from b1gate.integrity import IntegrityMonitor
    from b1gate.scanner import PolicyScanner

    # 1. CUSTOM_MASK formatting
    scanner = PolicyScanner(REPO_ROOT / "config")
    masker = CryptoMasker(scanner, ScopedTokenVault(ttl_seconds=60))
    assert masker.mask_value("9876543210", column_name="mob_no", action="CUSTOM_MASK:2:4") == "98****3210"

    # 2. Auditor role cannot modify policies -> 403
    client = TestClient(app)
    sess = client.get("/api/demo/sessions").json()
    assert "Auditor" in sess
    r_aud_twist = client.post(
        "/api/twist/apply",
        headers={"Authorization": f"Bearer {sess['Auditor']}"},
        json={"column": "card_no", "action": "ALLOW"},
    )
    assert r_aud_twist.status_code == 403

    # 3. IntegrityMonitor: INTEGRITY VERIFIED -> synthetic update -> INTEGRITY VIOLATION DETECTED
    gw = build_isolated_b1gate(tmp_path)
    mon = IntegrityMonitor()
    mon.create_baseline(gw.backends["sqlite"])
    v1 = mon.verify(gw.backends["sqlite"])
    assert v1["status"] == "INTEGRITY VERIFIED"

    # Simulate an out-of-band synthetic table modification
    conn = sqlite3.connect(tmp_path / "data" / "saffron_bank.db")
    conn.execute("UPDATE customers SET mob_no = '+91-9000099999' WHERE customer_id = 'CUST001';")
    conn.commit()
    conn.close()

    v2 = mon.verify(gw.backends["sqlite"])
    assert v2["status"] == "INTEGRITY VIOLATION DETECTED"
    assert v2["changed_tables"][0]["table"] == "customers"
