"""Tests for role-based masking, quoted UPPER-CASE identifiers, token vault, and hot-reload."""

import json
import time
from pathlib import Path

import pytest

from b1gate.crypto import ScopedTokenVault
from b1gate.gateway import B1Gateway
from tests.fixtures.saffron_fixture import build_isolated_b1gate


@pytest.fixture()
def isolated_gateway(tmp_path: Path) -> B1Gateway:
    return build_isolated_b1gate(tmp_path)


def test_role_differentiation_and_quoted_uppercase_columns(isolated_gateway: B1Gateway) -> None:
    admin = isolated_gateway.auth.authenticate(api_key="test_admin_key")
    support = isolated_gateway.auth.authenticate(api_key="test_support_key")
    analyst = isolated_gateway.auth.authenticate(api_key="test_analyst_key")

    sql = 'SELECT "CARD_REF", "CARD_NO", "CUSTOMER_ID", "CREDIT_LIMIT" FROM cards ORDER BY "CARD_REF";'
    comp = isolated_gateway.compare_roles(callers=[admin, support, analyst], sql=sql)
    assert comp["integrity_preserved"] is True

    admin_row = comp["results"]["Admin"]["rows"][0]
    support_row = comp["results"]["Support"]["rows"][0]
    analyst_row = comp["results"]["Analyst"]["rows"][0]

    assert admin_row["CARD_NO"] == "4111-1111-1111-4242"
    assert support_row["CARD_NO"] == "4111-****-****-4242"
    assert support_row["CREDIT_LIMIT"] == "[REDACTED]"
    assert analyst_row["CARD_NO"].startswith("TOK_")
    assert analyst_row["CUSTOMER_ID"].startswith("PSEUDO_")
    assert analyst_row["CREDIT_LIMIT"] == "100K - 500K"


def test_analyst_join_key_determinism(isolated_gateway: B1Gateway) -> None:
    analyst = isolated_gateway.auth.authenticate(api_key="test_analyst_key")
    r1 = isolated_gateway.execute_query(
        caller=analyst,
        sql="SELECT customer_id FROM customers ORDER BY customer_id;",
    )
    r2 = isolated_gateway.execute_query(
        caller=analyst,
        sql="SELECT customer_id FROM accounts ORDER BY account_no;",
    )
    assert {r["customer_id"] for r in r1.rows} == {r["customer_id"] for r in r2.rows}
    assert all(r["customer_id"].startswith("PSEUDO_") for r in r1.rows)


def test_ephemeral_token_vault_expiry_and_purge() -> None:
    vault = ScopedTokenVault(ttl_seconds=1)
    tok = vault.tokenize("ABCDE0000F", session_id="s1")
    assert tok.startswith("TOK_")
    assert vault.stats()["active_tokens"] == 1
    time.sleep(1.1)
    assert vault.purge_expired() == 1
    assert vault.stats()["active_tokens"] == 0


def test_hot_reload_live_twist(isolated_gateway: B1Gateway) -> None:
    cfg_path = isolated_gateway.config_dir / "masking_policy.json"
    with cfg_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["roles"]["Support"]["column_overrides"]["card_no"] = "REDACT"
    with cfg_path.open("w", encoding="utf-8") as f:
        json.dump(cfg, f)

    isolated_gateway.reload_policies()
    support = isolated_gateway.auth.authenticate(api_key="test_support_key")
    res = isolated_gateway.execute_query(caller=support, sql='SELECT "CARD_NO" FROM cards LIMIT 1;')
    assert res.rows[0]["CARD_NO"] == "[REDACTED]"
