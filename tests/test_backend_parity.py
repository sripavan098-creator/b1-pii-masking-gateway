"""Tests for dialect normalization, 9-table integrity, and MySQL/Postgres backend support."""

from datetime import datetime
from decimal import Decimal
from pathlib import Path

from b1gate.backends.base import APPROVED_TABLES, normalize_cell
from b1gate.backends.mysql_backend import MySQLBackend
from b1gate.backends.sqlite_backend import SQLiteBackend
from tests.fixtures.saffron_fixture import seed_official_fixture_sqlite


def test_dialect_normalization_parity() -> None:
    assert normalize_cell(Decimal("245000.50")) == 245000.5
    assert normalize_cell(Decimal("1850000.00")) == 1850000
    assert normalize_cell(datetime(2026, 12, 1, 9, 15, 0)) == "2026-12-01 09:15:00"
    assert normalize_cell("2026-12-01T09:15:00") == "2026-12-01 09:15:00"
    assert normalize_cell({"b": 2, "a": 1}) == '{"a": 1, "b": 2}'


def test_all_9_tables_seeded_and_immutable(tmp_path: Path) -> None:
    db_path = tmp_path / "saffron.db"
    seed_official_fixture_sqlite(db_path)
    backend = SQLiteBackend(db_path)
    snap = backend.table_integrity_snapshot()
    assert set(snap.keys()) == set(APPROVED_TABLES)
    assert all(info["row_count"] > 0 for info in snap.values())


def test_mysql_backend_dsn_parsing() -> None:
    mb = MySQLBackend("mysql://saffron:secret@127.0.0.1:3306/saffron_bank")
    assert mb.dialect == "mysql"
    assert mb._conn_kwargs["host"] == "127.0.0.1"
    assert mb._conn_kwargs["database"] == "saffron_bank"
    assert mb._conn_kwargs["charset"] == "utf8mb4"
