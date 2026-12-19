"""MySQL 8.0 read-only backend for b1gate (utf8mb4, READ ONLY session)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from .base import APPROVED_TABLES, DatabaseBackend, normalize_cell

try:
    import pymysql
except ImportError:  # pragma: no cover
    pymysql = None


class MySQLBackend(DatabaseBackend):
    """Read-only MySQL backend supporting DSN URLs like mysql://user:pass@host:3306/saffron_bank."""

    name = "mysql"
    dialect = "mysql"

    def __init__(self, dsn: str) -> None:
        if pymysql is None:
            raise RuntimeError("PyMySQL is not installed.")
        self.dsn = dsn
        parsed = urlparse(dsn)
        self._conn_kwargs: dict[str, Any] = {
            "host": parsed.hostname or "127.0.0.1",
            "port": parsed.port or 3306,
            "user": parsed.username or "root",
            "password": parsed.password or "",
            "database": parsed.path.lstrip("/") or "saffron_bank",
            "charset": "utf8mb4",
            "autocommit": True,
        }

    def _connect_readonly(self):
        conn = pymysql.connect(**self._conn_kwargs)
        with conn.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION READ ONLY;")
        return conn

    @staticmethod
    def quote_identifier(name: str) -> str:
        return f"`{name}`"

    def execute_select(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        conn = self._connect_readonly()
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                columns = [d[0] for d in cur.description] if cur.description else []
                rows = [{c: normalize_cell(t[i]) for i, c in enumerate(columns)} for t in cur.fetchall()]
                return columns, rows
        finally:
            conn.close()

    def get_schema_map(self) -> dict[str, list[str]]:
        conn = self._connect_readonly()
        schema: dict[str, list[str]] = {}
        try:
            with conn.cursor() as cur:
                for tbl in APPROVED_TABLES:
                    cur.execute(f"SELECT * FROM `{tbl}` LIMIT 0;")  # nosec B608
                    schema[tbl] = [d[0].lower() for d in cur.description] if cur.description else []
                return schema
        finally:
            conn.close()

    def table_integrity_snapshot(self) -> dict[str, dict[str, Any]]:
        conn = self._connect_readonly()
        snap: dict[str, dict[str, Any]] = {}
        try:
            with conn.cursor() as cur:
                for tbl in APPROVED_TABLES:
                    cur.execute(f"SELECT * FROM `{tbl}` ORDER BY 1;")  # nosec B608
                    cols = [d[0] for d in cur.description]
                    count, digest = self.stream_hash_cursor(cur, cols)
                    snap[tbl] = {"row_count": count, "sha256": digest}
                return snap
        finally:
            conn.close()
