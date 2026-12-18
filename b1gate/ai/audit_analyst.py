"""Statistical Audit Analyst (no external API keys; summarizes bursts, probes, and overrides)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..audit import HashChainedAuditLog


class AuditAnalyst:
    """Analyzes the tamper-evident audit chain for security anomalies without reading raw PII."""

    def __init__(self, audit_log: HashChainedAuditLog) -> None:
        self.audit_log = audit_log

    def summarize(self, limit: int = 200) -> dict[str, Any]:
        chain_valid, total_entries = self.audit_log.verify_chain()
        entries = self.audit_log.read_recent(limit=limit)

        action_counts = Counter(e.get("action", "UNKNOWN") for e in entries)
        reason_counts = Counter(e.get("reason_code", "UNKNOWN") for e in entries)
        role_counts = Counter(e.get("role", "UNKNOWN") for e in entries)

        flagged: list[dict[str, Any]] = []
        for e in entries:
            rc = str(e.get("reason_code", ""))
            if (
                e.get("action") == "BLOCK"
                or "PROBE_BLOCKED" in rc
                or "BURST" in rc
                or "PURPOSE_MISMATCH" in rc
                or "ROLE_OVERRIDE" in rc
            ):
                flagged.append(
                    {
                        "timestamp": e.get("timestamp"),
                        "actor": e.get("actor"),
                        "role": e.get("role"),
                        "action": e.get("action"),
                        "reason_code": rc,
                        "query_digest": e.get("query_digest"),
                    }
                )

        summary_text = (
            f"Verified {total_entries} audit entries (chain_valid={chain_valid}). "
            f"Recent window: {len(entries)} events, {len(flagged)} security flags "
            f"(BLOCK={action_counts.get('BLOCK', 0)}, REDACT={action_counts.get('REDACT', 0)}, "
            f"TOKENIZE={action_counts.get('TOKENIZE', 0)})."
        )

        return {
            "chain_valid": chain_valid,
            "total_entries": total_entries,
            "window_analyzed": len(entries),
            "action_counts": dict(action_counts),
            "reason_counts": dict(reason_counts),
            "role_counts": dict(role_counts),
            "flagged_count": len(flagged),
            "flagged_events": flagged[:20],
            "summary": summary_text,
        }
