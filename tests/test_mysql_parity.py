"""MySQL parity: the bootstrap loads every row and masking behaves exactly as on SQLite.

MySQL was the one backend with no server in CI, so it went untested and drifted: the
bootstrap could not even create the schema (TEXT primary keys) and the scanner sampled
rows with ANSI double quotes, which MySQL reads as string literals. These tests run in
CI against the `mysql:8` service and skip locally unless B1_MYSQL_DSN is exported.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from b1gate.backends.mysql_backend import MySQLBackend
from b1gate.backends.sqlite_backend import SQLiteBackend
from b1gate.bootstrap import ensure_mysql_db
from b1gate.gateway import B1Gateway, PolicyDeniedError
from b1gate.ner import LocalNER
from tests.fixtures.saffron_fixture import REPO_ROOT

MYSQL_DSN = os.environ.get("B1_MYSQL_DSN")
pytestmark = pytest.mark.skipif(not MYSQL_DSN, reason="B1_MYSQL_DSN is not configured")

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


def _connect(dsn: str):
    import pymysql

    from urllib.parse import urlparse

    parsed = urlparse(dsn)
    return pymysql.connect(
        host=parsed.hostname or "127.0.0.1",
        port=parsed.port or 3306,
        user=parsed.username or "root",
        password=parsed.password or "",
        database=parsed.path.lstrip("/"),
        charset="utf8mb4",
        autocommit=True,
    )


@pytest.fixture(scope="module")
def bootstrapped() -> str:
    ensure_mysql_db(MYSQL_DSN, REPO_ROOT / "data" / "saffron_bank.db")
    return MYSQL_DSN


@pytest.fixture()
def gw(tmp_path: Path, bootstrapped: str) -> B1Gateway:
    config_dir = tmp_path / "config"
    shutil.copytree(REPO_ROOT / "config", config_dir)
    gateway = B1Gateway(
        config_dir=config_dir,
        audit_log_path=tmp_path / "logs" / "audit.jsonl",
        backends={
            "sqlite": SQLiteBackend(REPO_ROOT / "data" / "saffron_bank.db"),
            "mysql": MySQLBackend(bootstrapped),
        },
    )
    gateway.auth.register_runtime_key("my_test_key", actor="support_ravi", role="Support")
    return gateway


def test_bootstrap_loads_every_row_of_the_official_dump(bootstrapped: str) -> None:
    src = sqlite3.connect(f"file:{(REPO_ROOT / 'data' / 'saffron_bank.db').as_posix()}?mode=ro", uri=True)
    conn = _connect(bootstrapped)
    try:
        with conn.cursor() as cur:
            for table in TABLES:
                expected = int(src.execute(f'SELECT COUNT(*) FROM "{table}";').fetchone()[0])
                cur.execute(f"SELECT COUNT(*) FROM `{table}`;")
                assert int(cur.fetchone()[0]) == expected, table
    finally:
        conn.close()
        src.close()


def test_schema_map_exposes_all_120_columns(bootstrapped: str) -> None:
    backend = MySQLBackend(bootstrapped)
    schema = backend.get_schema_map()
    assert len(schema) == 9
    assert sum(len(cols) for cols in schema.values()) == 120
    assert "card_no" in schema["cards"]


def test_integrity_snapshot_matches_sqlite(bootstrapped: str) -> None:
    lite = SQLiteBackend(REPO_ROOT / "data" / "saffron_bank.db").table_integrity_snapshot()
    mysql = MySQLBackend(bootstrapped).table_integrity_snapshot()
    assert {t: v["row_count"] for t, v in mysql.items()} == {t: v["row_count"] for t, v in lite.items()}


def test_masking_matches_between_sqlite_and_mysql(gw: B1Gateway) -> None:
    support = gw.auth.authenticate(api_key="my_test_key")
    sql = (
        "SELECT CARD_NO, CUSTOMER_ID, CREDIT_LIMIT FROM cards "
        "WHERE CREDIT_LIMIT IS NOT NULL ORDER BY CARD_REF LIMIT 3;"
    )
    lite = gw.execute_query(caller=support, sql=sql, backend_name="sqlite")
    mysql = gw.execute_query(caller=support, sql=sql, backend_name="mysql")

    assert lite.rows == mysql.rows
    assert len(mysql.rows) == 3
    for row in mysql.rows:
        assert "****" in row["CARD_NO"]
        assert row["CREDIT_LIMIT"] == "[REDACTED]"


def test_scanner_tags_mysql_columns_like_sqlite(gw: B1Gateway) -> None:
    lite = {(c["table"], c["column"]): c["sensitivity_tag"] for c in gw.scanner.scan_backend(gw.backends["sqlite"])}
    mysql = {(c["table"], c["column"]): c["sensitivity_tag"] for c in gw.scanner.scan_backend(gw.backends["mysql"])}

    assert len(mysql) == 120
    assert mysql == lite


def test_free_text_scrub_runs_on_mysql(gw: B1Gateway) -> None:
    support = gw.auth.authenticate(api_key="my_test_key")
    res = gw.execute_query(
        caller=support, sql="SELECT kyc_meta FROM kyc_records LIMIT 500;", backend_name="mysql"
    )
    assert any("[PERSON_REDACTED]" in str(r["kyc_meta"]) for r in res.rows)


def test_guard_denies_the_same_probes_on_mysql(gw: B1Gateway) -> None:
    support = gw.auth.authenticate(api_key="my_test_key")
    for sql, reason in (
        ('SELECT * FROM customers WHERE mob_no = "9999900002";', "FILTER_PROBE_BLOCKED"),
        ("DELETE FROM customers;", "NON_SELECT_BLOCKED"),
        ("SELECT table_name FROM information_schema.tables;", "METADATA_PROBE_BLOCKED"),
    ):
        with pytest.raises(PolicyDeniedError) as exc:
            gw.execute_query(caller=support, sql=sql, backend_name="mysql")
        assert exc.value.reason_code.startswith(reason), sql


def test_mysql_session_is_read_only(bootstrapped: str) -> None:
    import pymysql

    backend = MySQLBackend(bootstrapped)
    conn = backend._connect_readonly()
    try:
        with conn.cursor() as cur:
            with pytest.raises(pymysql.err.OperationalError):
                cur.execute("CREATE TABLE b1gate_should_not_exist (id INT);")
    finally:
        conn.close()


def test_identifier_quoting_follows_the_dialect(bootstrapped: str) -> None:
    assert MySQLBackend(bootstrapped).quote_identifier("cards") == "`cards`"
    assert SQLiteBackend(REPO_ROOT / "data" / "saffron_bank.db").quote_identifier("cards") == '"cards"'


def test_all_caps_names_are_detected() -> None:
    entities = LocalNER().detect_entities('{"father_name": "MEHUL PANCHAL"}')
    assert [e.text for e in entities] == ["MEHUL PANCHAL"]
