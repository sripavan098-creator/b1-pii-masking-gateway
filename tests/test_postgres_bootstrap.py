"""PostgreSQL parity: the bootstrap loads every row and the PG audit chain verifies.

These run in CI (the `test` job starts a postgres:16 service) and skip locally
unless B1_PG_DSN is exported.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path
from typing import Iterator

import pytest

from b1gate.audit import HashChainedAuditLog
from b1gate.backends.postgres_backend import PostgresBackend
from b1gate.backends.sqlite_backend import SQLiteBackend
from b1gate.bootstrap import ensure_postgres_db
from b1gate.gateway import B1Gateway
from tests.fixtures.saffron_fixture import REPO_ROOT, build_isolated_b1gate

PG_DSN = os.environ.get("B1_PG_DSN")
pytestmark = pytest.mark.skipif(not PG_DSN, reason="B1_PG_DSN is not configured")

TABLES = (
    "branches",
    "customers",
    "kyc_records",
    "international_customers",
    "accounts",
    "cards",
    "transactions",
    "support_tickets",
    "loan_applications",
)


@pytest.fixture(scope="module")
def bootstrapped() -> str:
    ensure_postgres_db(PG_DSN, REPO_ROOT / "data" / "saffron_bank.db")
    return PG_DSN


def test_bootstrap_loads_every_row_of_the_official_dump(bootstrapped: str) -> None:
    import psycopg2

    src = sqlite3.connect(f"file:{(REPO_ROOT / 'data' / 'saffron_bank.db').as_posix()}?mode=ro", uri=True)
    conn = psycopg2.connect(bootstrapped, connect_timeout=10)
    try:
        with conn.cursor() as cur:
            for table in TABLES:
                expected = int(src.execute(f'SELECT COUNT(*) FROM "{table}";').fetchone()[0])
                cur.execute(f'SELECT COUNT(*) FROM "{table}";')
                assert int(cur.fetchone()[0]) == expected, table
    finally:
        conn.close()
        src.close()


def test_masking_matches_between_sqlite_and_postgres(tmp_path: Path, bootstrapped: str) -> None:
    config_dir = tmp_path / "config"
    shutil.copytree(REPO_ROOT / "config", config_dir)
    gw = B1Gateway(
        config_dir=config_dir,
        audit_log_path=tmp_path / "logs" / "audit.jsonl",
        backends={
            "sqlite": SQLiteBackend(REPO_ROOT / "data" / "saffron_bank.db"),
            "postgres": PostgresBackend(bootstrapped),
        },
    )
    gw.auth.register_runtime_key("pg_test_key", actor="support_ravi", role="Support")
    support = gw.auth.authenticate(api_key="pg_test_key")

    sql = (
        'SELECT "CARD_NO", "CUSTOMER_ID", "CREDIT_LIMIT" FROM cards '
        'WHERE "CREDIT_LIMIT" IS NOT NULL ORDER BY "CARD_REF" LIMIT 3;'
    )
    lite = gw.execute_query(caller=support, sql=sql, backend_name="sqlite")
    pg = gw.execute_query(caller=support, sql=sql, backend_name="postgres")

    assert lite.rows == pg.rows
    assert len(pg.rows) == 3
    for row in pg.rows:
        assert "****" in row["CARD_NO"]
        assert row["CREDIT_LIMIT"] == "[REDACTED]"


@pytest.fixture()
def clean_audit_table(bootstrapped: str) -> Iterator[str]:
    """The audit table is shared with the app, so each case starts and ends empty."""
    import psycopg2

    def drop() -> None:
        conn = psycopg2.connect(bootstrapped, connect_timeout=10)
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute("DROP TABLE IF EXISTS b1gate_audit_events;")
        finally:
            conn.close()

    drop()
    yield bootstrapped
    drop()


def test_pg_audit_chain_is_hash_linked_and_verifies(
    tmp_path: Path, clean_audit_table: str
) -> None:
    log = HashChainedAuditLog(tmp_path / "pg_audit.jsonl", pg_dsn=clean_audit_table)
    assert log._pg_ready is True

    for i in range(3):
        log.log_event(
            actor=f"support_ravi",
            role="Support",
            backend="postgres",
            column="cards.card_no",
            lineage_tags=["PII_HIGH"],
            sensitivity_tag="PII_HIGH",
            action="PARTIAL",
            reason_code=f"parity_check_{i}",
            query_digest=f"digest{i}",
        )

    ok, count = log.verify_chain()
    assert ok is True
    assert count >= 3


def test_pg_audit_chain_detects_an_edited_row(tmp_path: Path, clean_audit_table: str) -> None:
    import psycopg2

    log = HashChainedAuditLog(tmp_path / "pg_tamper.jsonl", pg_dsn=clean_audit_table)
    log.log_event(
        actor="support_ravi",
        role="Support",
        backend="postgres",
        column="cards.card_no",
        lineage_tags=["PII_HIGH"],
        sensitivity_tag="PII_HIGH",
        action="PARTIAL",
        reason_code="tamper_target",
        query_digest="digest-tamper",
    )
    assert log.verify_chain()[0] is True

    conn = psycopg2.connect(clean_audit_table, connect_timeout=10)
    conn.autocommit = True
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE b1gate_audit_events SET payload = jsonb_set(payload, '{actor}', '\"intruder\"') "
                "WHERE payload->>'reason_code' = 'tamper_target';"
            )
    finally:
        conn.close()

    ok, _ = log.verify_chain()
    assert ok is False


def test_gateway_uses_postgres_when_asked(bootstrapped: str, tmp_path: Path) -> None:
    gw: B1Gateway = build_isolated_b1gate(tmp_path, pg_dsn=bootstrapped)
    assert "postgres" in gw.backends
    assert gw.backends["postgres"].dialect == "postgres"
