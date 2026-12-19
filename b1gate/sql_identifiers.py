"""Rewrite column identifiers to the schema's canonical spelling.

SQLite matches identifiers case-insensitively, PostgreSQL does not: the official dataset
declares the ``cards`` columns in upper case (``"CUSTOMER_ID"``), so ``SELECT customer_id
FROM cards`` is valid on SQLite and fails on PostgreSQL. Rewriting every column to the
declared spelling before execution keeps one query working on every backend.
"""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.optimizer.scope import build_scope

from .schema import TABLE_COLUMNS

Canonical = dict[str, dict[str, str]]


def _canonical_columns() -> Canonical:
    return {
        table.lower(): {column.lower(): column for column in columns}
        for table, columns in TABLE_COLUMNS.items()
    }


def canonicalize_identifiers(sql: str, dialect: str = "", canonical: Canonical | None = None) -> str:
    """Return ``sql`` with every column spelled and quoted as declared in the schema."""
    canonical = canonical or _canonical_columns()
    try:
        tree = sqlglot.parse_one(sql, read=dialect or None)
    except Exception:
        return sql
    if tree is None:
        return sql

    root = build_scope(tree)
    if root is None:
        return sql

    changed = False
    for scope in root.traverse():
        tables = {
            alias.lower(): source.name.lower()
            for alias, source in scope.sources.items()
            if isinstance(source, exp.Table)
        }
        for column in scope.columns:
            if column.table:
                table = tables.get(column.table.lower())
            else:
                owners = [
                    table
                    for table in tables.values()
                    if column.name.lower() in canonical.get(table, {})
                ]
                table = owners[0] if len(owners) == 1 else None
            if table is None:
                # CTE/subquery output: fall back to the schema only when the name is
                # unambiguous, so a renamed alias is never rewritten.
                owners = [t for t, cols in canonical.items() if column.name.lower() in cols]
                table = owners[0] if len(owners) == 1 else None
            if table is None:
                continue
            declared = canonical.get(table, {}).get(column.name.lower())
            if declared is None:
                continue
            if column.this.this == declared and column.this.quoted:
                continue
            column.set("this", exp.to_identifier(declared, quoted=True))
            changed = True

    return tree.sql(dialect=dialect or None) if changed else sql
