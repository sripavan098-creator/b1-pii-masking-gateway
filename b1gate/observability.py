"""Prometheus /metrics exporter and non-blocking webhook alerting."""

from __future__ import annotations

import json
import os
import threading
import urllib.request
from typing import Any


class WebhookNotifier:
    """Fires JSON security alerts in a daemon thread only when B1_ALERT_WEBHOOK_URL is configured."""

    def __init__(self, env_var: str = "B1_ALERT_WEBHOOK_URL") -> None:
        self.env_var = env_var
        self.sent_count = 0

    def notify(self, event_type: str, payload: dict[str, Any]) -> bool:
        url = os.environ.get(self.env_var, "").strip()
        if url and not url.startswith("https://"):
            url = ""
        if not url:
            return False

        body = json.dumps({"event_type": event_type, **payload}, default=str).encode("utf-8")

        def _send() -> None:
            try:
                req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=3):  # nosec B310 - https enforced above
                    pass
            except Exception:
                pass

        self.sent_count += 1
        t = threading.Thread(target=_send, daemon=True)
        t.start()
        return True


def render_prometheus_metrics(
    *,
    audit_total: int,
    chain_valid: bool,
    vault_stats: dict[str, int],
    rate_limit_blocked: int,
    backends_count: int,
) -> str:
    lines = [
        "# HELP b1gate_audit_events_total Total entries recorded in the tamper-evident audit chain.",
        "# TYPE b1gate_audit_events_total counter",
        f"b1gate_audit_events_total {audit_total}",
        "# HELP b1gate_audit_chain_valid Whether the audit SHA-256 hash chain is intact (1=valid, 0=broken).",
        "# TYPE b1gate_audit_chain_valid gauge",
        f"b1gate_audit_chain_valid {1 if chain_valid else 0}",
        "# HELP b1gate_vault_active_tokens Number of active ephemeral tokens in RAM ScopedTokenVault.",
        "# TYPE b1gate_vault_active_tokens gauge",
        f"b1gate_vault_active_tokens {vault_stats.get('active_tokens', 0)}",
        "# HELP b1gate_rate_limit_blocked_total Total requests blocked by the API sliding-window rate limiter.",
        "# TYPE b1gate_rate_limit_blocked_total counter",
        f"b1gate_rate_limit_blocked_total {rate_limit_blocked}",
        "# HELP b1gate_backends_active Number of active database backends.",
        "# TYPE b1gate_backends_active gauge",
        f"b1gate_backends_active {backends_count}",
    ]
    return "\n".join(lines) + "\n"
