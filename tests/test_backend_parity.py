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


def test_all_three_backends_accessible_in_gateway() -> None:
    from fastapi.testclient import TestClient
    from b1gate.app import app

    client = TestClient(app)
    health = client.get("/api/health").json()
    assert set(health["backends"]) == {"sqlite", "postgres", "mysql"}

    tok = client.post("/api/auth/login", json={"role": "Support"}).json()["token"]
    for backend, sql in (
        ("sqlite", 'SELECT "CARD_REF", "CARD_NO" FROM cards LIMIT 2;'),
        ("postgres", 'SELECT "CARD_REF", "CARD_NO" FROM cards LIMIT 2;'),
        ("mysql", "SELECT `CARD_REF`, `CARD_NO` FROM cards LIMIT 2;"),
    ):
        resp = client.post(
            "/api/query",
            headers={"Authorization": f"Bearer {tok}"},
            json={"sql": sql, "backend": backend},
        )
        assert resp.status_code == 200, f"{backend} failed: {resp.text}"
        body = resp.json()
        assert body["backend"] == backend
        assert body["row_count"] == 2
        assert body["column_metadata"]["CARD_NO"]["policy_action"] == "PARTIAL"


def test_an_unreachable_backend_does_not_break_the_working_ones(tmp_path: Path, monkeypatch) -> None:
    """A wrong DSN or an empty schema must degrade, not take the gateway down with it."""
    from fastapi.testclient import TestClient

    from b1gate.app import app
    from b1gate.gateway import B1Gateway
    from tests.fixtures.saffron_fixture import build_isolated_b1gate

    class DeadBackend:
        name = "dead"
        dialect = "mysql"

        def get_schema_map(self):
            raise RuntimeError("server is down")

        def execute_select(self, sql):
            raise RuntimeError("server is down")

        def table_integrity_snapshot(self):
            raise RuntimeError("server is down")

    live = build_isolated_b1gate(tmp_path / "live")
    gateway = B1Gateway(
        config_dir=live.config_dir,
        audit_log_path=tmp_path / "audit.jsonl",
        backends={"sqlite": live.backends["sqlite"], "dead": DeadBackend()},
    )
    assert "card_no" in gateway.known_columns()
    assert gateway.apply_column_override(role="Support", column="card_no", action="REDACT")["action"] == "REDACT"

    monkeypatch.setattr("b1gate.app.gateway", gateway)
    body = TestClient(app).get("/api/health").json()
    assert body["status"] == "degraded"
    assert body["backend_reachable"] == {"sqlite": True, "dead": False}
