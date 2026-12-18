"""Policy version history, snapshot diffing, and rollback for masking_policy.json."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class PolicyVersionStore:
    """Persists timestamped snapshots of masking_policy.json for auditability and rollback."""

    def __init__(self, policy_path: Path | str, history_dir: Path | str) -> None:
        self.policy_path = Path(policy_path)
        self.history_dir = Path(history_dir)
        self.history_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._index_path = self.history_dir / "index.json"
        if not self._index_path.exists():
            self.snapshot(actor="system", reason="initial_baseline")

    def _read_index(self) -> list[dict[str, Any]]:
        if not self._index_path.exists():
            return []
        try:
            return json.loads(self._index_path.read_text(encoding="utf-8"))
        except Exception:
            return []

    def _write_index(self, items: list[dict[str, Any]]) -> None:
        self._index_path.write_text(json.dumps(items[:50], indent=2), encoding="utf-8")

    def snapshot(self, *, actor: str, reason: str) -> dict[str, Any]:
        with self._lock:
            raw = self.policy_path.read_text(encoding="utf-8")
            sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
            ts = datetime.now(timezone.utc).isoformat()
            items = self._read_index()
            version_id = f"v{len(items) + 1}_{sha[:8]}"
            snap_file = self.history_dir / f"{version_id}.json"
            snap_file.write_text(raw, encoding="utf-8")
            entry = {
                "version_id": version_id,
                "timestamp": ts,
                "actor": actor,
                "reason": reason,
                "sha256": sha,
            }
            items.insert(0, entry)
            self._write_index(items)
            return entry

    def list_versions(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._read_index()

    def rollback(self, version_id: str, *, actor: str) -> dict[str, Any]:
        with self._lock:
            snap_file = self.history_dir / f"{version_id}.json"
            if not snap_file.exists():
                raise FileNotFoundError(f"Policy version '{version_id}' not found")
            raw = snap_file.read_text(encoding="utf-8")
            json.loads(raw)  # Validate JSON integrity before writing
            self.policy_path.write_text(raw, encoding="utf-8")
        new_entry = self.snapshot(actor=actor, reason=f"rollback_to:{version_id}")
        return {"rolled_back_to": version_id, "new_version": new_entry}
