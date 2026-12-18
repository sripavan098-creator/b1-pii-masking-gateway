"""Dialect-accurate read-only SQLite adapter for Postgres and MySQL parity when external DSNs are absent."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import sqlglot

from .sqlite_backend import SQLiteBackend


class SQLiteDialectAdapter(SQLiteBackend):
    """Transpiles Postgres or MySQL SELECT queries into read-only SQLite execution for zero-config parity."""

    mode = "embedded_dialect_adapter"

    def __init__(self, *, name: str, dialect: str, db_path: Path | str) -> None:
        super().__init__(db_path)
        self.name = name
        self.dialect = dialect

    def execute_select(self, sql: str, timeout_seconds: float = 5.0) -> tuple[list[str], list[dict[str, Any]]]:
        transpiled = sqlglot.transpile(sql, read=self.dialect, write="sqlite")[0]
        return super().execute_select(transpiled, timeout_seconds=timeout_seconds)
