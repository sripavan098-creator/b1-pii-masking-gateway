"""Database-agnostic read-only query adapter (SQLite built-in + PostgreSQL/MySQL support)."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any


_WRITE_KEYWORDS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|ATTACH|DETACH|VACUUM|GRANT|REVOKE)\b",
    re.IGNORECASE,
)


def validate_readonly_sql(sql: str) -> None:
    stripped = (sql or "").strip()
    if not stripped:
        raise ValueError("Empty SQL query.")
    if ";" in stripped.rstrip(";"):
        raise ValueError("Multiple SQL statements are not permitted.")
    if _WRITE_KEYWORDS.search(stripped):
        raise ValueError("Only read-only SELECT/WITH/PRAGMA queries are permitted through the gateway.")


class DatabaseAdapter:
    """Unified read-only interface for SQLite, PostgreSQL, and MySQL."""

    def __init__(self, backend: str = "sqlite", dsn_or_path: str | Path = ""):
        self.backend = backend.lower()
        self.dsn_or_path = str(dsn_or_path)
        self._conn: Any = None

    def connect(self) -> None:
        if self._conn is not None:
            return
        if self.backend == "sqlite":
            uri = f"file:{Path(self.dsn_or_path).resolve()}?mode=ro"
            self._conn = sqlite3.connect(uri, uri=True)
            self._conn.row_factory = sqlite3.Row
        elif self.backend == "postgres":
            try:
                import psycopg2
                import psycopg2.extras
                self._conn = psycopg2.connect(self.dsn_or_path)
                self._conn.set_session(readonly=True)
            except ImportError as exc:
                raise RuntimeError("psycopg2 is required for PostgreSQL backend.") from exc
        elif self.backend == "mysql":
            try:
                import mysql.connector
                self._conn = mysql.connector.connect(host="127.0.0.1", database="saffron_bank")
            except ImportError as exc:
                raise RuntimeError("mysql-connector-python is required for MySQL backend.") from exc
        else:
            raise ValueError(f"Unsupported backend: {self.backend}")

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def list_tables(self) -> list[str]:
        self.connect()
        if self.backend == "sqlite":
            rows = self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            return [r["name"] for r in rows]
        if self.backend == "postgres":
            cur = self._conn.cursor()
            cur.execute("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")
            return [r[0] for r in cur.fetchall()]
        cur = self._conn.cursor()
        cur.execute("SHOW TABLES")
        return [r[0] for r in cur.fetchall()]

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> tuple[list[str], list[dict[str, Any]]]:
        validate_readonly_sql(sql)
        self.connect()
        if self.backend == "sqlite":
            cur = self._conn.execute(sql, params)
            cols = [d[0] for d in cur.description] if cur.description else []
            rows = [dict(r) for r in cur.fetchall()]
            return cols, rows
        cur = self._conn.cursor()
        cur.execute(sql, params)
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        return cols, rows
