"""Zero-Trust PII Masking Gateway orchestrator (b1gate)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .audit import HashChainedAuditLog
from .auth import AuthenticatedCaller, AuthResolver
from .backends.base import APPROVED_TABLES, DatabaseBackend
from .crypto import CryptoMasker, ScopedTokenVault
from .lineage import analyze_query
from .sql_identifiers import canonicalize_identifiers
from .scanner import PolicyScanner


class PolicyDeniedError(PermissionError):
    """Raised when AST lineage, metadata probe, or WHERE filter probe violates policy."""

    def __init__(self, message: str, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


@dataclass
class GatewayResponse:
    backend: str
    actor: str
    role: str
    tenant_id: str
    purpose: str | None
    query_digest: str
    row_count: int
    columns: list[str]
    rows: list[dict[str, Any]]
    column_metadata: dict[str, dict[str, Any]]
    security_flags: dict[str, Any]
    audit_records: list[dict[str, Any]]
    duration_ms: float = 0.0
    total_rows: int = 0
    page: int = 1
    page_size: int = 100

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class B1Gateway:
    """Zero-trust boundary with AST column-lineage, server-side auth, and crypto masking."""

    def __init__(
        self,
        *,
        config_dir: Path | str,
        audit_log_path: Path | str,
        backends: dict[str, DatabaseBackend],
        audit_pg_dsn: str | None = None,
    ) -> None:
        self.config_dir = Path(config_dir)
        self.auth = AuthResolver(self.config_dir / "users.json")
        self.scanner = PolicyScanner(self.config_dir)
        sec_cfg = self.scanner.get_security_config()
        self.vault = ScopedTokenVault(ttl_seconds=int(sec_cfg.get("token_ttl_seconds", 300)))
        self.masker = CryptoMasker(self.scanner, self.vault)
        self.audit = HashChainedAuditLog(audit_log_path, pg_dsn=audit_pg_dsn)
        self.backends = backends
        self._lock = threading.Lock()
        self._burst_history: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        self._evidence_tags: dict[str, dict[tuple[str, str], str]] = {}
        self._runtime_overrides: dict[str, dict[str, str]] = {}
        self._query_history: deque[dict[str, Any]] = deque(maxlen=100)

    def known_columns(self) -> set[str]:
        """Column names across backends, skipping any backend that cannot answer.

        A configured-but-unreachable server (wrong DSN, empty schema) must not break
        masking for the backends that do work; /api/health reports which ones answered.
        """
        found: set[str] = set()
        for backend in self.backends.values():
            try:
                schema = backend.get_schema_map()
            except Exception:
                continue
            for cols in schema.values():
                found.update(c.lower() for c in cols)
        return found

    def reload_policies(self) -> dict[str, Any]:
        self.auth.reload()
        info = self.scanner.reload()
        self._evidence_tags.clear()
        self._apply_runtime_overrides()
        sec_cfg = self.scanner.get_security_config()
        self.vault.set_ttl(int(sec_cfg.get("token_ttl_seconds", 300)))
        return info

    def _apply_runtime_overrides(self) -> None:
        for role, overrides in self._runtime_overrides.items():
            role_cfg = self.scanner.policy_config.setdefault("roles", {}).setdefault(role, {})
            role_cfg.setdefault("column_overrides", {}).update(overrides)

    def apply_column_override(self, *, role: str, column: str, action: str) -> dict[str, Any]:
        """Apply a live policy twist in memory (the packaged config is read-only on Vercel)."""
        self.scanner.get_role_policy(role)
        normalized_action = action.strip().upper()
        allowed_actions = {
            "ALLOW", "PARTIAL", "REDACT", "HASH", "TOKENIZE", "BUCKET", "BLOCK", "FREE_TEXT_SCRUB",
        }
        if normalized_action not in allowed_actions and not normalized_action.startswith("CUSTOM_MASK"):
            raise ValueError(f"Unknown masking action '{action}'.")

        column_key = column.strip().strip('"').lower()
        known_columns = self.known_columns()
        if column_key not in known_columns:
            raise KeyError(f"Unknown column '{column}'.")

        self._runtime_overrides.setdefault(role, {})[column_key] = normalized_action
        self._apply_runtime_overrides()
        return {
            "role": role,
            "column": column_key,
            "action": normalized_action,
            "runtime_overrides": dict(self._runtime_overrides.get(role, {})),
        }

    def _tags_for_backend(self, backend_name: str, backend: DatabaseBackend) -> dict[tuple[str, str], str]:
        tags = self._evidence_tags.get(backend_name)
        if tags is None:
            tags = {
                (item["table"].lower(), item["column"].lower()): item["sensitivity_tag"]
                for item in self.scanner.scan_backend(backend)
            }
            self._evidence_tags[backend_name] = tags
        return tags

    def _check_burst_and_purpose(
        self, *, caller: AuthenticatedCaller, purpose: str | None, row_count: int
    ) -> tuple[bool, bool]:
        sec_cfg = self.scanner.get_security_config()
        window_sec = int(sec_cfg.get("burst_window_seconds", 60))
        max_rows = int(sec_cfg.get("burst_max_rows_per_role", {}).get(caller.role, 500))
        allowed_purposes = sec_cfg.get("allowed_purposes", {}).get(caller.role, [])

        now = time.monotonic()
        burst_triggered = False
        with self._lock:
            dq = self._burst_history[(caller.actor, caller.role)]
            while dq and (now - dq[0][0]) > window_sec:
                dq.popleft()
            dq.append((now, row_count))
            if caller.role != "Admin" and sum(r for _, r in dq) > max_rows:
                burst_triggered = True

        purpose_mismatch = bool(
            caller.role != "Admin" and purpose and allowed_purposes and purpose not in allowed_purposes
        )
        return burst_triggered, purpose_mismatch

    def recent_query_history(self, *, actor: str | None = None, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._query_history)
        if actor:
            items = [i for i in items if i["actor"] == actor]
        return items[:limit]

    def execute_query(
        self,
        *,
        caller: AuthenticatedCaller,
        sql: str,
        backend_name: str = "sqlite",
        purpose: str | None = None,
        session_id: str | None = None,
        page: int = 1,
        page_size: int = 100,
    ) -> GatewayResponse:
        t_start = time.monotonic()
        if backend_name not in self.backends:
            raise ValueError(f"Unknown backend '{backend_name}'.")
        backend = self.backends[backend_name]
        schema_map = self._get_schema_map(backend)
        blocked_probes = self.scanner.blocked_probe_sources(
            caller.role, schema_map, self._tags_for_backend(backend_name, backend)
        )

        decision = analyze_query(
            sql,
            dialect=backend.dialect,
            approved_tables=APPROVED_TABLES,
            schema_map=schema_map,
            blocked_probe_sources=blocked_probes,
        )
        if not decision.allowed:
            self.audit.log_event(
                actor=caller.actor,
                role=caller.role,
                backend=backend_name,
                column="*",
                lineage_tags=[],
                sensitivity_tag="RESTRICTED",
                action="BLOCK",
                reason_code=decision.reason,
                query_digest=decision.query_digest or "BLOCKED",
            )
            raise PolicyDeniedError(f"Query denied by zero-trust policy: {decision.reason}", decision.reason)

        columns, raw_rows = backend.execute_select(canonicalize_identifiers(sql, backend.dialect))
        burst_triggered, purpose_mismatch = self._check_burst_and_purpose(
            caller=caller, purpose=purpose, row_count=len(raw_rows)
        )

        # Case-insensitive lookup for AST projected_sources
        proj_lower = {k.lower(): v for k, v in decision.projected_sources.items()}
        eff_session = session_id or f"{caller.actor}:{decision.query_digest}"

        col_meta: dict[str, dict[str, Any]] = {}
        col_actions: dict[str, str] = {}
        col_source: dict[str, str | None] = {}
        for col in columns:
            ancestors = decision.projected_sources.get(col) or proj_lower.get(col.lower()) or set()
            samples = [r.get(col) for r in raw_rows[:25]]
            evidence = self.scanner.scan_lineage(col, ancestors, samples)
            action, reason = self.scanner.resolve_action(
                caller.role, ancestors, col, evidence.sensitivity_tag
            )
            # An ancestor that is not a real table means lineage never resolved (a CTE or
            # derived table the parser did not follow). Unknown provenance must fail closed.
            if action != "BLOCK" and any(t not in schema_map for t, _ in ancestors):
                action, reason = "REDACT", "UNRESOLVED_LINEAGE"
            # Partial masks are selected from the source column, so a SELECT alias cannot
            # change how much of the value is revealed.
            ancestor_columns = {c for _, c in ancestors}
            col_source[col] = next(iter(ancestor_columns)) if len(ancestor_columns) == 1 else None

            if (burst_triggered or purpose_mismatch) and evidence.sensitivity_tag != "PUBLIC":
                if action in {"ALLOW", "PARTIAL", "BUCKET"}:
                    action = "REDACT"
                    reason = "BURST_DOWNGRADE" if burst_triggered else "PURPOSE_MISMATCH"

            col_meta[col] = {
                "sensitivity_tag": evidence.sensitivity_tag,
                "policy_action": action,
                "reason_code": reason,
                "lineage": sorted(f"{t}.{c}" for t, c in ancestors),
                "evidence": {
                    "column_hint": evidence.column_hint,
                    "pattern_id": evidence.pattern_id,
                    "checksum_status": evidence.checksum_status,
                    "confidence": evidence.confidence,
                },
            }
            col_actions[col] = action

        total_rows = len(raw_rows)
        eff_page = max(1, page)
        eff_size = max(1, min(500, page_size))
        start_idx = (eff_page - 1) * eff_size
        window = raw_rows[start_idx : start_idx + eff_size]

        # Mask only the rows this page returns: masking the whole result set costs one
        # HMAC per cell per row and bloats the token vault for rows nobody sees.
        masked_rows: list[dict[str, Any]] = []
        for raw_row in window:
            out_row: dict[str, Any] = {}
            for col in columns:
                out_row[col] = self.masker.mask_value(
                    raw_row.get(col),
                    column_name=col,
                    source_column=col_source.get(col),
                    action=col_actions[col],
                    session_id=eff_session,
                    tenant_id=caller.tenant_id,
                )
            masked_rows.append(out_row)

        paged_rows, sweep_hits = self.masker.outbound_leak_sweep(masked_rows, caller.role, col_actions)

        audit_records = self.audit.log_events_batch(
            [
                {
                    "actor": caller.actor,
                    "role": caller.role,
                    "backend": backend_name,
                    "column": col,
                    "lineage_tags": col_meta[col]["lineage"],
                    "sensitivity_tag": col_meta[col]["sensitivity_tag"],
                    "action": col_meta[col]["policy_action"],
                    "reason_code": col_meta[col]["reason_code"],
                    "query_digest": decision.query_digest,
                }
                for col in columns
            ]
        )

        duration_ms = round((time.monotonic() - t_start) * 1000, 2)

        with self._lock:
            self._query_history.appendleft(
                {
                    "timestamp": audit_records[0]["timestamp"] if audit_records else "",
                    "actor": caller.actor,
                    "role": caller.role,
                    "backend": backend_name,
                    "query_digest": decision.query_digest,
                    "row_count": total_rows,
                    "duration_ms": duration_ms,
                    "status": "OK",
                }
            )

        return GatewayResponse(
            backend=backend_name,
            actor=caller.actor,
            role=caller.role,
            tenant_id=caller.tenant_id,
            purpose=purpose,
            query_digest=decision.query_digest,
            row_count=len(paged_rows),
            columns=columns,
            rows=paged_rows,
            column_metadata=col_meta,
            security_flags={
                "burst_triggered": burst_triggered,
                "purpose_mismatch": purpose_mismatch,
                "outbound_sweep_hits": sweep_hits,
            },
            audit_records=audit_records,
            duration_ms=duration_ms,
            total_rows=total_rows,
            page=eff_page,
            page_size=eff_size,
        )

    def compare_roles(
        self,
        *,
        callers: list[AuthenticatedCaller],
        sql: str,
        backend_name: str = "sqlite",
    ) -> dict[str, Any]:
        backend = self.backends[backend_name]
        before_snap = self._cached_snapshot(backend)
        results: dict[str, Any] = {}
        for caller in callers:
            res = self.execute_query(caller=caller, sql=sql, backend_name=backend_name)
            results[caller.role] = res.to_dict()
        after_snap = self._cached_snapshot(backend)
        return {
            "backend": backend_name,
            "integrity_preserved": before_snap == after_snap,
            "before_snapshot": before_snap,
            "after_snapshot": after_snap,
            "results": results,
        }

    def _get_schema_map(self, backend: DatabaseBackend) -> dict[str, list[str]]:
        cache = getattr(self, "_schema_cache", None)
        if cache is None:
            cache = {}
            self._schema_cache = cache
        if backend.name not in cache:
            cache[backend.name] = backend.get_schema_map()
        return cache[backend.name]

    def _cached_snapshot(self, backend: DatabaseBackend, ttl_seconds: float = 300.0) -> dict[str, dict[str, Any]]:
        now = time.monotonic()
        cache = getattr(self, "_snap_cache", None)
        if cache is None:
            cache = {}
            self._snap_cache = cache
        entry = cache.get(backend.name)
        if entry and (now - entry[0]) < ttl_seconds:
            return entry[1]
        snap = backend.table_integrity_snapshot()
        cache[backend.name] = (now, snap)
        return snap
