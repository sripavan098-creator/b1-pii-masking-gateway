"""Tamper-evident hash-chained append-only audit log with zero raw PII."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class HashChainedAuditLog:
    """Append-only JSONL audit log with optional PostgreSQL persistence and prev_hash -> entry_hash continuity."""

    def __init__(self, log_path: Path | str, pg_dsn: str | None = None) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.pg_dsn = pg_dsn
        self._lock = threading.Lock()
        self._pg_ready = self._init_pg() if pg_dsn else False
        self._prev_hash = self._load_last_hash()

    def _init_pg(self) -> bool:
        try:
            import psycopg2

            conn = psycopg2.connect(self.pg_dsn, connect_timeout=5)
            conn.autocommit = True
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS b1gate_audit_events (
                            id SERIAL PRIMARY KEY,
                            payload JSONB NOT NULL,
                            prev_hash TEXT NOT NULL,
                            entry_hash TEXT NOT NULL
                        );
                        """
                    )
                return True
            finally:
                conn.close()
        except Exception:
            return False

    def _load_last_hash(self) -> str:
        if self._pg_ready:
            try:
                import psycopg2

                conn = psycopg2.connect(self.pg_dsn, connect_timeout=5)
                try:
                    with conn.cursor() as cur:
                        cur.execute("SELECT entry_hash FROM b1gate_audit_events ORDER BY id DESC LIMIT 1;")
                        row = cur.fetchone()
                        if row and row[0]:
                            return str(row[0])
                finally:
                    conn.close()
            except Exception:
                pass
        if not self.log_path.exists():
            return "GENESIS_0000000000000000"
        last = ""
        with self.log_path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line.strip()
        if not last:
            return "GENESIS_0000000000000000"
        try:
            return json.loads(last).get("entry_hash", "GENESIS_0000000000000000")
        except json.JSONDecodeError:
            return "GENESIS_0000000000000000"

    @staticmethod
    def _compute_hash(payload: dict[str, Any], prev_hash: str) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()

    def log_event(
        self,
        *,
        actor: str,
        role: str,
        backend: str,
        column: str,
        lineage_tags: list[str],
        sensitivity_tag: str,
        action: str,
        reason_code: str,
        query_digest: str,
    ) -> dict[str, Any]:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "role": role,
            "backend": backend,
            "column": column,
            "lineage_tags": sorted(lineage_tags),
            "sensitivity_tag": sensitivity_tag,
            "action": action,
            "reason_code": reason_code,
            "query_digest": query_digest,
        }
        with self._lock:
            if self._pg_ready:
                try:
                    import psycopg2

                    conn = psycopg2.connect(self.pg_dsn, connect_timeout=5)
                    try:
                        with conn:
                            with conn.cursor() as cur:
                                cur.execute("LOCK TABLE b1gate_audit_events IN EXCLUSIVE MODE;")
                                cur.execute("SELECT entry_hash FROM b1gate_audit_events ORDER BY id DESC LIMIT 1;")
                                row = cur.fetchone()
                                prev_h = str(row[0]) if row and row[0] else "GENESIS_0000000000000000"
                                entry_hash = self._compute_hash(payload, prev_h)
                                cur.execute(
                                    "INSERT INTO b1gate_audit_events (payload, prev_hash, entry_hash) VALUES (%s::jsonb, %s, %s);",
                                    (json.dumps(payload, ensure_ascii=False), prev_h, entry_hash),
                                )
                        record = {**payload, "prev_hash": prev_h, "entry_hash": entry_hash}
                        with self.log_path.open("a", encoding="utf-8") as f:
                            f.write(json.dumps(record, ensure_ascii=False) + "\n")
                        self._prev_hash = entry_hash
                        return record
                    finally:
                        conn.close()
                except Exception:
                    pass

            entry_hash = self._compute_hash(payload, self._prev_hash)
            record = {**payload, "prev_hash": self._prev_hash, "entry_hash": entry_hash}
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._prev_hash = entry_hash
            return record

    def read_recent(self, limit: int = 30) -> list[dict[str, Any]]:
        if self._pg_ready:
            try:
                import psycopg2

                conn = psycopg2.connect(self.pg_dsn, connect_timeout=5)
                try:
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT payload, prev_hash, entry_hash FROM b1gate_audit_events ORDER BY id DESC LIMIT %s;",
                            (limit,),
                        )
                        rows = cur.fetchall()
                        if rows:
                            return [{**(r[0] if isinstance(r[0], dict) else json.loads(r[0])), "prev_hash": r[1], "entry_hash": r[2]} for r in rows]
                finally:
                    conn.close()
            except Exception:
                pass
        if not self.log_path.exists():
            return []
        with self._lock:
            with self.log_path.open("r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]
        return [json.loads(ln) for ln in lines[-limit:]][::-1]

    def verify_chain(self) -> tuple[bool, int]:
        if self._pg_ready:
            try:
                import psycopg2

                conn = psycopg2.connect(self.pg_dsn, connect_timeout=5)
                try:
                    with conn.cursor() as cur:
                        cur.execute("SELECT payload, prev_hash, entry_hash FROM b1gate_audit_events ORDER BY id ASC;")
                        rows = cur.fetchall()
                        if rows:
                            expected_prev = "GENESIS_0000000000000000"
                            for idx, (payload, prev_hash, entry_hash) in enumerate(rows):
                                p_obj = payload if isinstance(payload, dict) else json.loads(payload)
                                if prev_hash != expected_prev or self._compute_hash(p_obj, expected_prev) != entry_hash:
                                    return False, idx
                                expected_prev = entry_hash
                            return True, len(rows)
                finally:
                    conn.close()
            except Exception:
                pass
        if not self.log_path.exists():
            return True, 0
        with self._lock:
            with self.log_path.open("r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]
        expected_prev = "GENESIS_0000000000000000"
        for idx, ln in enumerate(lines):
            try:
                rec = json.loads(ln)
            except json.JSONDecodeError:
                return False, idx
            if rec.get("prev_hash") != expected_prev:
                return False, idx
            payload = {k: v for k, v in rec.items() if k not in {"prev_hash", "entry_hash"}}
            if self._compute_hash(payload, expected_prev) != rec.get("entry_hash"):
                return False, idx
            expected_prev = rec["entry_hash"]
        return True, len(lines)
