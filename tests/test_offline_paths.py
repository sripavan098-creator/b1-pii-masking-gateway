"""Behaviour of the pieces the HTTP tests reach only indirectly.

Masking actions, the token vault, the integrity baseline, the hosted LLM client and the
self-test reporter are exercised directly here. The hosted client is tested against a real
TLS server started in-process, so the request path is the production one rather than a mock.
"""

from __future__ import annotations

import http.server
import json
import os
import sqlite3
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from b1gate.ai.llm_client import DeterministicStubLLM, HostedHTTPClient, build_llm_client
from b1gate.crypto import CryptoMasker, ScopedTokenVault
from b1gate.gateway import B1Gateway
from b1gate.integrity import IntegrityMonitor
from b1gate.selftest import format_report, run_selftest
from tests.fixtures.saffron_fixture import build_isolated_b1gate

RAW_PAN = "5105 1051 0510 5100"


@pytest.fixture()
def gateway(tmp_path: Path) -> B1Gateway:
    return build_isolated_b1gate(tmp_path)


@pytest.fixture()
def masker(gateway: B1Gateway) -> CryptoMasker:
    return gateway.masker


# --- masking actions ------------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "expected"),
    [("ALLOW", RAW_PAN), ("REDACT", "[REDACTED]"), ("BLOCK", "[BLOCKED]"), ("NONSENSE", "[REDACTED]")],
)
def test_static_actions(masker: CryptoMasker, action: str, expected: str) -> None:
    assert masker.mask_value(RAW_PAN, column_name="card_no", action=action) == expected


def test_none_and_empty_values_survive_untouched(masker: CryptoMasker) -> None:
    assert masker.mask_value(None, column_name="card_no", action="PARTIAL") is None
    assert masker.mask_value("", column_name="card_no", action="PARTIAL") == ""


def test_tokenize_and_hash_are_deterministic_within_scope(masker: CryptoMasker) -> None:
    first = masker.mask_value(RAW_PAN, column_name="card_no", action="TOKENIZE", session_id="s1")
    again = masker.mask_value(RAW_PAN, column_name="card_no", action="TOKENIZE", session_id="s1")
    other_session = masker.mask_value(RAW_PAN, column_name="card_no", action="TOKENIZE", session_id="s2")
    assert first == again and first != other_session and first.startswith("TOK_")

    hashed = masker.mask_value(RAW_PAN, column_name="card_no", action="HASH")
    assert hashed == masker.mask_value(RAW_PAN, column_name="card_no", action="HASH")
    assert hashed.startswith("PSEUDO_") and hashed.isupper()


def test_keyed_hmac_is_tenant_scoped(masker: CryptoMasker) -> None:
    assert masker.keyed_hmac("ABC", tenant_id="saffron_in") != masker.keyed_hmac("ABC", tenant_id="saffron_us")


@pytest.mark.parametrize(
    ("value", "bucket"),
    [
        ("9,999", "0 - 10K"),
        ("10,000", "10K - 100K"),
        ("99,999", "10K - 100K"),
        ("100,000", "100K - 500K"),
        ("499,999", "100K - 500K"),
        ("500,000", "500K - 2M"),
        ("2,000,000", "2M+"),
        ("not-a-number", "[REDACTED]"),
    ],
)
def test_financial_buckets(masker: CryptoMasker, value: str, bucket: str) -> None:
    assert masker.mask_value(value, column_name="curr_bal", action="BUCKET") == bucket


@pytest.mark.parametrize(
    ("value", "column", "expected"),
    [
        (RAW_PAN, "card_no", "5105-****-****-5100"),
        ("priya.sharma@saffron.in", "emailid", "p***@saffron.in"),
        ("+91 98765 43210", "mob_no", "******3210"),
        ("Priya Sharma", "customer_name", "P*** S***"),
        ("Priya Sharma", "cust_nm", "P***ma"),
        ("ACC-9931", "account_no", "****9931"),
        ("12 MG Road, Pune", "home_addr", "***, Pune"),
        ("abc", "unknown_col", "****"),
        ("abcdefgh", "unknown_col", "a***gh"),
    ],
)
def test_partial_mask_shapes(masker: CryptoMasker, value: str, column: str, expected: str) -> None:
    assert masker.mask_value(value, column_name=column, action="PARTIAL") == expected


def test_custom_mask_keeps_the_requested_edges(masker: CryptoMasker) -> None:
    assert masker.mask_value("ABCDEFGHIJ", column_name="x", action="CUSTOM_MASK") == "AB****GHIJ"
    assert masker.mask_value("ABCDEFGHIJ", column_name="x", action="CUSTOM_MASK:3:2") == "ABC*****IJ"
    assert masker.mask_value("AB", column_name="x", action="CUSTOM_MASK") == "**"


def test_outbound_sweep_catches_a_leak_in_free_text(masker: CryptoMasker) -> None:
    rows = [{"notes": f"customer card {RAW_PAN} declined", "status": "OK"}]
    cleaned, hits = masker.outbound_leak_sweep(rows, "Support", {"notes": "ALLOW", "status": "ALLOW"})
    assert hits == 1
    assert RAW_PAN not in json.dumps(cleaned)


def test_outbound_sweep_leaves_already_masked_values_alone(masker: CryptoMasker) -> None:
    rows = [{"card": "5105-****-****-5100", "token": "TOK_abcdefghijkl", "flag": "[REDACTED]"}]
    cleaned, hits = masker.outbound_leak_sweep(rows, "Support", {"card": "ALLOW", "token": "TOKENIZE"})
    assert hits == 0 and cleaned == rows


# --- token vault ----------------------------------------------------------------


def test_vault_expires_tokens_and_counts_purges() -> None:
    vault = ScopedTokenVault(ttl_seconds=0)
    token = vault.tokenize("secret")
    assert token.startswith("TOK_")
    assert vault.purge_expired() == 1
    assert vault.stats()["active_tokens"] == 0
    assert vault.stats()["total_purged"] == 1


def test_vault_skips_the_rescan_until_the_next_expiry() -> None:
    vault = ScopedTokenVault(ttl_seconds=300)
    vault.tokenize("secret")
    assert vault.purge_expired() == 0
    assert vault.purge_expired() == 0


def test_vault_ttl_can_be_retuned() -> None:
    vault = ScopedTokenVault(ttl_seconds=300)
    vault.set_ttl(60)
    assert vault.stats()["ttl_seconds"] == 60


def test_vault_never_returns_the_raw_value_in_place_of_a_token() -> None:
    vault = ScopedTokenVault()
    token = vault.tokenize("4111111111111111")
    assert "4111" not in token


# --- integrity baseline ---------------------------------------------------------


@pytest.fixture()
def monitor() -> IntegrityMonitor:
    return IntegrityMonitor()


def test_baseline_detects_a_changed_row(gateway: B1Gateway, monitor: IntegrityMonitor) -> None:
    backend = gateway.backends["sqlite"]
    monitor.create_baseline(backend)
    clean = monitor.verify(backend)
    assert clean["status"] == "INTEGRITY VERIFIED"
    assert clean["changed_tables"] == []

    with sqlite3.connect(backend.db_path) as conn:
        conn.execute(
            "UPDATE customers SET segment = 'TAMPERED' "
            "WHERE customer_id = (SELECT customer_id FROM customers LIMIT 1);"
        )

    after = monitor.verify(backend)
    assert after["status"] != "INTEGRITY VERIFIED"
    assert any(table["table"] == "customers" for table in after["changed_tables"])
    assert any(entry["event_type"] == "INTEGRITY_VERIFY" for entry in monitor.history())


def test_verify_without_a_baseline_creates_one(gateway: B1Gateway, monitor: IntegrityMonitor) -> None:
    backend = gateway.backends["sqlite"]
    report = monitor.verify(backend)
    assert report["tables_monitored"] >= 1
    assert report["baseline_created_at"]


def test_cached_verify_reuses_the_last_snapshot(gateway: B1Gateway, monitor: IntegrityMonitor) -> None:
    backend = gateway.backends["sqlite"]
    first = monitor.verify(backend)
    cached = monitor.verify(backend, use_cache_seconds=60)
    assert cached["verified_at"] == first["verified_at"]


def test_tamper_simulation_reports_the_flip(gateway: B1Gateway, monitor: IntegrityMonitor) -> None:
    backend = gateway.backends["sqlite"]
    monitor.create_baseline(backend)
    report = monitor.simulate_tamper_check(backend)
    assert report["status"] != "INTEGRITY VERIFIED"
    assert report["baseline_sha256"] != report["simulated_mutated_sha256"]
    assert report["real_db_untouched"] is True


# --- hosted LLM client ----------------------------------------------------------

CHAT_RESPONSE = {
    "choices": [{"message": {"content": 'SELECT customer_id FROM customers LIMIT 1;'}}],
}
TWIST_RESPONSE = {
    "choices": [{"message": {"content": '{"role":"Support","column":"card_no","action":"redact"}'}}],
}


class _ChatHandler(http.server.BaseHTTPRequestHandler):
    reply: dict | None = CHAT_RESPONSE
    status = 200
    seen_auth: list[str] = []

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        type(self).seen_auth.append(self.headers.get("Authorization", ""))
        body = json.dumps(type(self).reply).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture()
def tls_chat_server(tmp_path: Path) -> tuple[str, type[_ChatHandler]]:
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    handler = type("Handler", (_ChatHandler,), {"reply": CHAT_RESPONSE, "status": 200, "seen_auth": []})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    previous = os.environ.get("B1_AI_CA_BUNDLE")
    os.environ["B1_AI_CA_BUNDLE"] = str(cert)
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}/v1/chat/completions", handler
    finally:
        server.shutdown()
        if previous is None:
            os.environ.pop("B1_AI_CA_BUNDLE", None)
        else:
            os.environ["B1_AI_CA_BUNDLE"] = previous


def test_hosted_client_rejects_plain_http_endpoints() -> None:
    with pytest.raises(ValueError, match="https://"):
        HostedHTTPClient(api_key="k", model="m", endpoint="http://example.invalid/v1/chat")


def test_hosted_client_uses_the_served_completion(tls_chat_server) -> None:
    endpoint, handler = tls_chat_server
    client = HostedHTTPClient(api_key="test-key", model="m", endpoint=endpoint)
    try:
        served = client._call("system", "user")
    except Exception as exc:  # pragma: no cover - diagnostic path
        pytest.fail(f"hosted call failed: {type(exc).__name__}: {exc}")
    assert served == "SELECT customer_id FROM customers LIMIT 1;"
    assert client.draft_sql("list customers", "customers(customer_id)") == "SELECT customer_id FROM customers LIMIT 1;"
    assert handler.seen_auth and handler.seen_auth[0] == "Bearer test-key"


def test_hosted_client_parses_a_policy_diff(tls_chat_server) -> None:
    endpoint, handler = tls_chat_server
    handler.reply = TWIST_RESPONSE
    client = HostedHTTPClient(api_key="k", model="m", endpoint=endpoint)
    assert client.draft_twist_diff("mask cards for support") == {
        "role": "Support",
        "column": "card_no",
        "action": "REDACT",
    }


def test_hosted_client_falls_back_when_the_provider_fails(tls_chat_server) -> None:
    endpoint, handler = tls_chat_server
    handler.status = 500
    client = HostedHTTPClient(api_key="k", model="m", endpoint=endpoint)
    stub = DeterministicStubLLM()
    assert client.draft_sql("show cards", "schema") == stub.draft_sql("show cards", "schema")
    assert client.draft_twist_diff("redact cards") == stub.draft_twist_diff("redact cards")
    assert client.explain_result("q", "summary", ["PII_HIGH"]) == stub.explain_result("q", "summary", ["PII_HIGH"])


def test_hosted_client_falls_back_when_the_payload_is_not_json(tls_chat_server) -> None:
    endpoint, handler = tls_chat_server
    handler.reply = {"unexpected": "shape"}
    client = HostedHTTPClient(api_key="k", model="m", endpoint=endpoint)
    assert client.draft_sql("show cards", "schema") == DeterministicStubLLM().draft_sql("show cards", "schema")


@pytest.mark.parametrize(
    ("provider", "api_key", "expected"),
    [("stub", "", "stub"), ("hosted", "", "stub"), ("stub", "key", "stub"), ("hosted", "key", "hosted")],
)
def test_client_selection_follows_configuration(monkeypatch, provider: str, api_key: str, expected: str) -> None:
    monkeypatch.setenv("B1_AI_PROVIDER", provider)
    monkeypatch.setenv("B1_AI_API_KEY", api_key)
    assert build_llm_client().provider_name == expected


# --- self-test reporter ---------------------------------------------------------


def test_selftest_passes_on_a_clean_gateway(gateway: B1Gateway) -> None:
    report = run_selftest(gateway)
    assert report["ok"] is True and report["failed"] == 0
    assert report["passed"] >= 20


def test_selftest_reports_a_broken_audit_chain(gateway: B1Gateway) -> None:
    log = gateway.audit
    log.log_event(
        actor="admin_anita",
        role="Admin",
        backend="sqlite",
        column="card_no",
        lineage_tags=["PII_HIGH"],
        sensitivity_tag="PII_HIGH",
        action="ALLOW",
        reason_code="TEST",
        query_digest="TEST",
    )
    path = Path(log.log_path)
    lines = path.read_text(encoding="utf-8").splitlines(True)
    record = json.loads(lines[0])
    record["actor"] = "intruder"
    lines[0] = json.dumps(record) + "\n"
    path.write_text("".join(lines), encoding="utf-8")

    report = run_selftest(gateway)
    failed = [c for c in report["checks"] if not c["passed"]]
    assert failed, "a tampered chain must fail at least one check"
    assert any("audit" in c["name"].lower() for c in failed)
    assert report["ok"] is False
    assert "FAIL" in format_report(report)


def test_selftest_report_is_json_serialisable(gateway: B1Gateway) -> None:
    report = run_selftest(gateway)
    assert json.loads(json.dumps(report))["passed"] == report["passed"]
    assert set(report) >= {"checks", "ok", "passed", "failed", "backend", "generated_at"}
