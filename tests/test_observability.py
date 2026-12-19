"""Observability: the webhook must never leave over plain http, and /metrics must expose the chain state."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from b1gate.observability import WebhookNotifier, render_prometheus_metrics


@pytest.fixture()
def webhook_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("B1_ALERT_WEBHOOK_URL", "")


def test_no_webhook_configured_is_a_no_op(webhook_env: None) -> None:
    notifier = WebhookNotifier()
    assert notifier.notify("policy_violation", {"reason_code": "ROLE_OVERRIDE_BLOCKED"}) is False
    assert notifier.sent_count == 0


def test_plain_http_webhook_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("B1_ALERT_WEBHOOK_URL", "http://alerts.example.invalid/hook")
    notifier = WebhookNotifier()
    assert notifier.notify("policy_violation", {"reason_code": "ROLE_OVERRIDE_BLOCKED"}) is False
    assert notifier.sent_count == 0


def test_https_webhook_is_dispatched(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("B1_ALERT_WEBHOOK_URL", "https://127.0.0.1:9/hook")
    notifier = WebhookNotifier()
    assert notifier.notify("policy_violation", {"reason_code": "ROLE_OVERRIDE_BLOCKED"}) is True
    assert notifier.sent_count == 1
    time.sleep(0.05)  # let the daemon thread fail on the dead port; it must not raise


def test_metrics_render_every_gauge() -> None:
    text = render_prometheus_metrics(
        audit_total=12,
        chain_valid=True,
        vault_stats={"active_tokens": 3},
        rate_limit_blocked=2,
        backends_count=2,
    )
    assert "b1gate_audit_events_total 12" in text
    assert "b1gate_audit_chain_valid 1" in text
    assert "b1gate_vault_active_tokens 3" in text
    assert "b1gate_rate_limit_blocked_total 2" in text
    assert "b1gate_backends_active 2" in text
    assert text.count("# TYPE") == 5


def test_broken_chain_renders_zero() -> None:
    text = render_prometheus_metrics(
        audit_total=1, chain_valid=False, vault_stats={}, rate_limit_blocked=0, backends_count=1
    )
    assert "b1gate_audit_chain_valid 0" in text


def test_metrics_endpoint_is_plain_text_and_counts_the_chain() -> None:
    from b1gate.app import app

    response = TestClient(app).get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "b1gate_audit_chain_valid" in response.text
