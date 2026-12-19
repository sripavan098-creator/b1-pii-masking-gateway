"""Tamper-evident hash-chained append-only audit log with zero raw PII."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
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
        self._pg_conn: Any = None
        self._pg_ready = self._init_pg() if pg_dsn else False
        self._prev_hash = self._load_last_hash()
        self.checkpoint_path = self.log_path.with_name(self.log_path.name + ".seal")
        self._seal_key = self._load_seal_key()
        # Counters are kept in memory: re-reading the log to count entries on every append
        # would make appending quadratic.
        self._file_entries = self._file_count()
        self._pg_entries = self._pg_count() if self._pg_ready else 0

    def _load_seal_key(self) -> bytes:
        """Key for the truncation checkpoint. Lives outside the log so editing the log is not enough."""
        env = os.environ.get("B1_AUDIT_SEAL_KEY") or os.environ.get("B1_HMAC_PEPPER")
        if env:
            return env.encode("utf-8")
        key_path = self.log_path.parent / ".audit_seal_key"
        try:
            if key_path.exists():
                return bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
            key = secrets.token_bytes(32)
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(key.hex())
            return key
        except OSError:
            return b""

    def _seal(self, payload: dict[str, Any]) -> str:
        message = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._seal_key, message, hashlib.sha256).hexdigest()

    def _write_checkpoint(self) -> None:
        if not self._seal_key:
            return
        sealed_fields = {
            "file_entries": self._file_entries,
            "pg_entries": self._pg_entries,
            "last_hash": self._prev_hash,
        }
        payload = {**sealed_fields, "sealed": self._seal(sealed_fields)}
        try:
            tmp = self.checkpoint_path.with_suffix(self.checkpoint_path.suffix + ".tmp")
            tmp.write_text(json.dumps(payload), encoding="utf-8")
            tmp.replace(self.checkpoint_path)
        except OSError:
            pass

    def seal_status(self) -> dict[str, Any]:
        """What the checkpoint claims, and whether the log still matches it."""
        if not self.checkpoint_path.exists():
            return {"protected": False, "entries": 0, "matches": False}
        try:
            payload = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"protected": False, "entries": 0, "matches": False}
        sealed_fields = {k: payload.get(k) for k in ("file_entries", "pg_entries", "last_hash")}
        return {
            "protected": True,
            "entries": max(int(payload.get("file_entries", 0)), int(payload.get("pg_entries", 0))),
            "matches": hmac.compare_digest(self._seal(sealed_fields), str(payload.get("sealed", ""))),
        }

    def _check_checkpoint(self, count: int, last_hash: str, medium: str) -> tuple[bool, int]:
        if not self.checkpoint_path.exists():
            return True, count
        try:
            payload = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False, count
        sealed_fields = {k: payload.get(k) for k in ("file_entries", "pg_entries", "last_hash")}
        if not hmac.compare_digest(self._seal(sealed_fields), str(payload.get("sealed", ""))):
            return False, count
        claimed = int(payload.get(f"{medium}_entries", -1))
        if claimed != count or str(payload.get("last_hash", "")) != last_hash:
            return False, min(count, max(claimed, 0))
        return True, count

    def _get_pg_conn(self) -> Any:
        import psycopg2

        if self._pg_conn is not None and not getattr(self._pg_conn, "closed", 1):
            return self._pg_conn
        self._pg_conn = psycopg2.connect(self.pg_dsn, connect_timeout=5)
        return self._pg_conn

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

    def log_events_batch(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Persist multiple audit events in a single locked PG transaction and single JSONL write."""
        if not events:
            return []
        ts = datetime.now(timezone.utc).isoformat()
        payloads = [
            {
                "timestamp": e.get("timestamp", ts),
                "actor": e["actor"],
                "role": e["role"],
                "backend": e["backend"],
                "column": e["column"],
                "lineage_tags": sorted(e.get("lineage_tags", [])),
                "sensitivity_tag": e["sensitivity_tag"],
                "action": e["action"],
                "reason_code": e["reason_code"],
                "query_digest": e["query_digest"],
            }
            for e in events
        ]
        with self._lock:
            if self._pg_ready:
                try:
                    conn = self._get_pg_conn()
                    with conn:
                        with conn.cursor() as cur:
                            cur.execute("LOCK TABLE b1gate_audit_events IN EXCLUSIVE MODE;")
                            cur.execute("SELECT entry_hash FROM b1gate_audit_events ORDER BY id DESC LIMIT 1;")
                            row = cur.fetchone()
                            prev_h = str(row[0]) if row and row[0] else "GENESIS_0000000000000000"
                            records: list[dict[str, Any]] = []
                            pg_rows: list[tuple[str, str, str]] = []
                            for payload in payloads:
                                entry_hash = self._compute_hash(payload, prev_h)
                                records.append({**payload, "prev_hash": prev_h, "entry_hash": entry_hash})
                                pg_rows.append((json.dumps(payload, ensure_ascii=False), prev_h, entry_hash))
                                prev_h = entry_hash
                            cur.executemany(
                                "INSERT INTO b1gate_audit_events (payload, prev_hash, entry_hash) VALUES (%s::jsonb, %s, %s);",
                                pg_rows,
                            )
                    with self.log_path.open("a", encoding="utf-8") as f:
                        f.write("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n")
                    self._prev_hash = prev_h
                    self._pg_entries += len(records)
                    self._file_entries += len(records)
                    self._write_checkpoint()
                    return records
                except Exception:
                    self._pg_conn = None

            records = []
            prev_h = self._prev_hash
            for payload in payloads:
                entry_hash = self._compute_hash(payload, prev_h)
                records.append({**payload, "prev_hash": prev_h, "entry_hash": entry_hash})
                prev_h = entry_hash
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n")
            self._prev_hash = prev_h
            self._file_entries += len(records)
            self._write_checkpoint()
            return records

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
                        self._pg_entries += 1
                        self._file_entries += 1
                        self._write_checkpoint()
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
            self._file_entries += 1
            self._write_checkpoint()
            return record

    def _file_count(self) -> int:
        if not self.log_path.exists():
            return 0
        with self.log_path.open("r", encoding="utf-8") as f:
            return sum(1 for line in f if line.strip())

    def _pg_count(self) -> int:
        try:
            import psycopg2

            conn = psycopg2.connect(self.pg_dsn, connect_timeout=5)
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT count(*) FROM b1gate_audit_events;")
                    row = cur.fetchone()
                    return int(row[0]) if row else 0
            finally:
                conn.close()
        except Exception:
            return 0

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
                            return self._check_checkpoint(len(rows), expected_prev, "pg")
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
        return self._check_checkpoint(len(lines), expected_prev, "file")
