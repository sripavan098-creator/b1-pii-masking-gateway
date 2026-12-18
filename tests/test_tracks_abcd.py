"""Tests for Tracks A-D: PG audit/baseline persistence, expanded PII/NER, /metrics, webhook, and UI smoke checks."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from b1gate.app import app
from b1gate.ner import LocalNER
from b1gate.observability import WebhookNotifier
from b1gate.scanner import PolicyScanner

client = TestClient(app)


def test_expanded_indian_pii_patterns_and_ner() -> None:
    scanner = PolicyScanner(Path(__file__).resolve().parent.parent / "config")
    samples_gstin = ["29ABCDE1234F1Z5", "27AAPCS1234E1Z9"]
    ev_gst = scanner.scan_lineage("col_a", set(), samples_gstin)
    assert ev_gst.pattern_id == "GSTIN"
    assert ev_gst.sensitivity_tag == "FINANCIAL_CONFIDENTIAL"

    ev_voter = scanner.scan_lineage("col_b", set(), ["ABC1234567"])
    assert ev_voter.pattern_id == "VOTER_ID"
    assert ev_voter.sensitivity_tag == "PII_HIGH"

    ev_dl = scanner.scan_lineage("col_c", set(), ["KA01 20200012345"])
    assert ev_dl.pattern_id == "DRIVING_LICENCE"
    assert ev_dl.sensitivity_tag == "PII_HIGH"

    ner = LocalNER()
    scrubbed = ner.scrub_entities("Grahak Ramesh Kumar ka pata: 14 MG Road, Bengaluru 560001")
    assert "[PERSON_REDACTED]" in scrubbed
    assert "[ADDRESS_REDACTED]" in scrubbed


def test_prometheus_metrics_and_webhook_noop() -> None:
    r = client.get("/metrics")
    assert r.status_code == 200
    assert "b1gate_audit_events_total" in r.text
    assert "b1gate_audit_chain_valid" in r.text
    assert "b1gate_backends_active" in r.text

    wh = WebhookNotifier("B1_ALERT_WEBHOOK_URL_UNSET_TEST")
    assert wh.notify("POLICY_DENIED", {"actor": "test"}) is False


def test_ui_serves_tracks_abcd_elements() -> None:
    html = client.get("/").text
    for marker in ("demo-tour-bar", "diff-admin-btn", "shortcuts-modal", "cmd-palette", "session-splash", "mobile-drawer"):
        assert marker in html
