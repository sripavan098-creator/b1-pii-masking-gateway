"""Online SQLite backup and non-destructive disaster-recovery verification."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .backends.base import APPROVED_TABLES


class BackupManager:
    """Creates SHA-256-verified SQLite backups and runs isolated restore verification."""

    def __init__(self, db_path: Path | str, backup_dir: Path | str) -> None:
        self.db_path = Path(db_path)
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self._index_path = self.backup_dir / "backups.json"
        self._lock = threading.Lock()

    def _read_index(self) -> list[dict[str, Any]]:
        if not self._index_path.exists():
            return []
        try:
            return json.loads(self._index_path.read_text(encoding="utf-8"))
        except Exception:
            return []

    def _write_index(self, items: list[dict[str, Any]]) -> None:
        self._index_path.write_text(json.dumps(items[:20], indent=2), encoding="utf-8")

    @staticmethod
    def _file_sha256(path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def create_backup(self, *, actor: str) -> dict[str, Any]:
        ts = datetime.now(timezone.utc)
        backup_id = f"bkp_{ts.strftime('%Y%m%d_%H%M%S_%f')}"
        dest = self.backup_dir / f"{backup_id}.db"

        with self._lock:
            src_conn = sqlite3.connect(f"file:{self.db_path.resolve()}?mode=ro", uri=True)
            dst_conn = sqlite3.connect(dest)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()

            sha = self._file_sha256(dest)
            rec = {
                "backup_id": backup_id,
                "created_at": ts.isoformat(),
                "created_by": actor,
                "size_bytes": dest.stat().st_size,
                "sha256": sha,
                "last_verified_at": None,
                "restore_status": "UNVERIFIED",
            }
            items = self._read_index()
            items.insert(0, rec)
            self._write_index(items)
            return rec

    def verify_restore(self, backup_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            items = self._read_index()
            if not items:
                raise FileNotFoundError("No backups available to verify")
            if backup_id:
                target = next((i for i in items if i["backup_id"] == backup_id), None)
                if target is None:
                    raise FileNotFoundError(f"Backup '{backup_id}' not found")
            else:
                target = items[0]
            bkp_path = self.backup_dir / f"{target['backup_id']}.db"
            if not bkp_path.exists():
                raise FileNotFoundError(f"Backup file '{bkp_path.name}' missing")

            actual_sha = self._file_sha256(bkp_path)
            if actual_sha != target["sha256"]:
                raise ValueError("Backup SHA-256 checksum mismatch")

            with tempfile.TemporaryDirectory() as tmpdir:
                restored = Path(tmpdir) / "restored_check.db"
                shutil.copy2(bkp_path, restored)
                conn = sqlite3.connect(f"file:{restored.resolve()}?mode=ro", uri=True)
                try:
                    integrity_res = conn.execute("PRAGMA integrity_check;").fetchone()[0]
                    table_counts = {
                        tbl: conn.execute(f'SELECT COUNT(*) FROM "{tbl}";').fetchone()[0]  # nosec B608
                        for tbl in APPROVED_TABLES
                    }
                finally:
                    conn.close()

            verified_at = datetime.now(timezone.utc).isoformat()
            target["last_verified_at"] = verified_at
            target["restore_status"] = "VERIFIED" if integrity_res == "ok" else "FAILED"
            self._write_index(items)
            return {
                "backup_id": target["backup_id"],
                "sha256_match": True,
                "sqlite_integrity_check": integrity_res,
                "tables_verified": len(table_counts),
                "total_rows_restored": sum(table_counts.values()),
                "verified_at": verified_at,
                "status": target["restore_status"],
            }

    def status(self) -> dict[str, Any]:
        with self._lock:
            items = self._read_index()
            return {
                "readiness": "READY" if items else "NO_BACKUP",
                "backup_count": len(items),
                "latest_backup": items[0] if items else None,
                "backups": items,
            }
