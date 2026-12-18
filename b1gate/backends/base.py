"""Abstract backend interface, dialect normalization, and schema inspection."""

from __future__ import annotations

import hashlib
import json
import re
from abc import ABC, abstractmethod
from datetime import date, datetime
from decimal import Decimal
from typing import Any


APPROVED_TABLES = (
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


def normalize_cell(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, Decimal):
        f = float(value)
        return int(f) if f.is_integer() else f
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, str) and re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", value):
        return value.replace("T", " ", 1)
    return value


class DatabaseBackend(ABC):
    name: str
    dialect: str

    @abstractmethod
    def execute_select(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        """Execute a validated read-only SELECT and return (columns, normalized_rows)."""

    @abstractmethod
    def get_schema_map(self) -> dict[str, list[str]]:
        """Return {table_name_lower: [col_name_lower, ...]} for lineage resolution."""

    @abstractmethod
    def table_integrity_snapshot(self) -> dict[str, dict[str, Any]]:
        """Return row_count and SHA-256 checksum for all 9 Saffron Bank tables."""

    @staticmethod
    def quote_identifier(name: str) -> str:
        """Quote a table/column name. MySQL needs backticks; ANSI dialects accept double quotes."""
        return f'"{name}"'

    @staticmethod
    def stream_hash_cursor(cur: Any, cols: list[str]) -> tuple[int, str]:
        """Stream rows from a DB cursor to compute (row_count, sha256) in O(1) memory."""
        h = hashlib.sha256()
        count = 0
        while True:
            batch = cur.fetchmany(2000)
            if not batch:
                break
            for tup in batch:
                count += 1
                row = {c: normalize_cell(tup[i]) for i, c in enumerate(cols)}
                h.update(json.dumps(row, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8"))
        return count, h.hexdigest()[:16]
