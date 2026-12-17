"""Automated schema-wide PII & sensitive field scanner across all bank tables."""

from __future__ import annotations

from collections import Counter
from typing import Any

from db_adapter import DatabaseAdapter
from detector import PIIDetector


def scan_database(db: DatabaseAdapter, detector: PIIDetector, sample_limit: int = 200) -> dict[str, Any]:
    """Scan all tables, columns, and row samples; returns metadata inventory with zero raw PII."""
    tables = db.list_tables()
    inventory: dict[str, Any] = {"backend": db.backend, "tables": {}}

    for tbl in tables:
        cols, rows = db.query(f'SELECT * FROM "{tbl}" LIMIT {int(sample_limit)}')
        col_report: dict[str, Any] = {}
        for col in cols:
            hint_tier = detector.classify_column_name(col)
            entity_counts: Counter[str] = Counter()
            highest_tier = hint_tier
            tier_rank = {"PUBLIC_INTERNAL": 1, "PII_MODERATE": 2, "FINANCIAL_CONFIDENTIAL": 3, "PII_HIGH": 4}

            for r in rows:
                val = r.get(col)
                if val is None:
                    continue
                s = str(val).strip()
                if not s:
                    continue
                for ent in detector.scan_text(s):
                    entity_counts[ent.entity_type] += 1
                    if highest_tier is None or tier_rank.get(ent.sensitivity, 0) > tier_rank.get(highest_tier, 0):
                        highest_tier = ent.sensitivity

            col_report[col] = {
                "sensitivity": highest_tier or "PUBLIC_INTERNAL",
                "detected_entities": dict(entity_counts),
                "sample_rows_checked": len(rows),
            }
        inventory["tables"][tbl] = {
            "num_columns": len(cols),
            "columns": col_report,
        }
    return inventory
