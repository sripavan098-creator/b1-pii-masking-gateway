"""Database integrity baseline & verification engine (SHA-256)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .backends.base import DatabaseBackend


class IntegrityMonitor:
    """Captures baseline SHA-256 table fingerprints and detects any post-masking mutations."""

    def __init__(self) -> None:
        self._baselines: dict[str, dict[str, Any]] = {}

    def create_baseline(self, backend: DatabaseBackend) -> dict[str, Any]:
        snap = backend.table_integrity_snapshot()
        rec = {
            "backend": backend.name,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "tables_monitored": len(snap),
            "records_checked": sum(v["row_count"] for v in snap.values()),
            "snapshot": snap,
        }
        self._baselines[backend.name] = rec
        return rec

    def verify(self, backend: DatabaseBackend) -> dict[str, Any]:
        baseline = self._baselines.get(backend.name)
        if baseline is None:
            baseline = self.create_baseline(backend)

        current = backend.table_integrity_snapshot()
        base_snap = baseline["snapshot"]
        changed_tables: list[dict[str, Any]] = []

        for tbl, base_info in base_snap.items():
            cur_info = current.get(tbl)
            if cur_info is None or cur_info["sha256"] != base_info["sha256"] or cur_info["row_count"] != base_info["row_count"]:
                changed_tables.append(
                    {
                        "table": tbl,
                        "baseline_rows": base_info["row_count"],
                        "current_rows": cur_info["row_count"] if cur_info else 0,
                        "baseline_sha256": base_info["sha256"],
                        "current_sha256": cur_info["sha256"] if cur_info else "MISSING",
                    }
                )

        status = "INTEGRITY VERIFIED" if not changed_tables else "INTEGRITY VIOLATION DETECTED"
        return {
            "status": status,
            "backend": backend.name,
            "baseline_created_at": baseline["created_at"],
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "tables_monitored": len(base_snap),
            "records_checked": sum(v["row_count"] for v in current.values()),
            "changed_tables": changed_tables,
            "snapshot": current,
        }
