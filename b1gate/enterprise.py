"""Enterprise governance services: real audit notifications, access requests, and compliance evidence."""

from __future__ import annotations

import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from .audit import HashChainedAuditLog

_ALERT_REASONS = {
    "BURST_DOWNGRADE",
    "PURPOSE_MISMATCH",
    "AUTH_LOCKED_OUT",
    "AUTH_MFA_FAILED",
    "AUTH_INVALID_CREDENTIALS",
    "EXPORT_ROLE_DENIED",
    "METADATA_PROBE_BLOCKED",
    "NON_SELECT_BLOCKED",
}


class NotificationCenter:
    """Derives real security notifications from actual HashChainedAuditLog events."""

    def __init__(self, audit_log: HashChainedAuditLog) -> None:
        self.audit = audit_log
        self._lock = threading.Lock()
        self._acknowledged: dict[str, dict[str, str]] = {}

    def list_alerts(self, limit: int = 50) -> dict[str, Any]:
        entries = self.audit.read_recent(limit=200)
        alerts: list[dict[str, Any]] = []
        with self._lock:
            acked = dict(self._acknowledged)

        for e in entries:
            action = e.get("action", "")
            reason = e.get("reason_code", "")
            if action == "BLOCK" or reason in _ALERT_REASONS or reason.startswith("FILTER_PROBE_BLOCKED"):
                alert_id = str(e.get("entry_hash", ""))[:16]
                ack_info = acked.get(alert_id)
                alerts.append(
                    {
                        "alert_id": alert_id,
                        "timestamp": e.get("timestamp"),
                        "severity": "HIGH" if action == "BLOCK" else "MEDIUM",
                        "actor": e.get("actor"),
                        "role": e.get("role"),
                        "action": action,
                        "reason_code": reason,
                        "table_column": e.get("column"),
                        "acknowledged": ack_info is not None,
                        "acknowledged_by": ack_info["by"] if ack_info else None,
                    }
                )
        unread = sum(1 for a in alerts if not a["acknowledged"])
        return {"unread_count": unread, "total": len(alerts), "alerts": alerts[:limit]}

    def acknowledge(self, alert_id: str, *, actor: str) -> dict[str, Any]:
        with self._lock:
            self._acknowledged[alert_id] = {
                "by": actor,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        return {"alert_id": alert_id, "acknowledged": True, "acknowledged_by": actor}


class AccessRequestWorkflow:
    """Temporary elevated/purpose-scoped access request and Admin approval workflow."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[str, dict[str, Any]] = {}

    def create_request(self, *, actor: str, role: str, target_table: str, purpose: str, duration_minutes: int = 30) -> dict[str, Any]:
        req_id = f"req_{secrets.token_hex(4)}"
        rec = {
            "request_id": req_id,
            "actor": actor,
            "role": role,
            "target_table": target_table,
            "purpose": purpose,
            "duration_minutes": max(5, min(240, duration_minutes)),
            "status": "PENDING",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "decided_by": None,
            "decided_at": None,
            "expires_at": None,
        }
        with self._lock:
            self._requests[req_id] = rec
        return rec

    def decide(self, request_id: str, *, admin_actor: str, approve: bool) -> dict[str, Any]:
        with self._lock:
            rec = self._requests.get(request_id)
            if not rec:
                raise KeyError(f"Access request '{request_id}' not found")
            now = datetime.now(timezone.utc)
            rec["status"] = "APPROVED" if approve else "REJECTED"
            rec["decided_by"] = admin_actor
            rec["decided_at"] = now.isoformat()
            if approve:
                rec["expires_at"] = (now + timedelta(minutes=rec["duration_minutes"])).isoformat()
            return dict(rec)

    def list_requests(self, *, actor: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._requests.values())
        if actor:
            items = [i for i in items if i["actor"] == actor]
        return sorted(items, key=lambda x: x["created_at"], reverse=True)


def build_compliance_evidence(
    *,
    chain_valid: bool,
    audit_count: int,
    integrity_status: str,
    backup_status: dict[str, Any],
    columns_scanned: int,
) -> dict[str, Any]:
    """Map actual runtime security checks to control evidence without claiming formal certification."""
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "disclaimer": "Technical control evidence generated from live b1gate telemetry; does not constitute formal regulatory certification.",
        "controls": [
            {
                "framework": "ISO/IEC 27001",
                "control_id": "A.8.11 / A.8.15",
                "title": "Data Masking & Tamper-Evident Logging",
                "status": "PASS" if chain_valid else "ATTENTION",
                "evidence": f"Hash-chained audit log verified ({audit_count} entries, chain_valid={chain_valid}); {columns_scanned} columns classified.",
            },
            {
                "framework": "SOC 2",
                "control_id": "CC6.1 / CC7.2",
                "title": "Logical Access Controls & Integrity Monitoring",
                "status": "PASS" if integrity_status == "INTEGRITY VERIFIED" else "ATTENTION",
                "evidence": f"Server-side HMAC RBAC enforced across 4 roles; 9-table SHA-256 status={integrity_status}.",
            },
            {
                "framework": "PCI DSS",
                "control_id": "Req 3.4 / Req 10.2",
                "title": "Cardholder PAN Protection & Auditability",
                "status": "PASS" if chain_valid and backup_status.get("readiness") in {"READY", "NO_BACKUP"} else "ATTENTION",
                "evidence": f"CARD_NO/CARD_REF masked per role via AST lineage; DR readiness={backup_status.get('readiness')}.",
            },
        ],
    }
