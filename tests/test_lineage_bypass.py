"""A value must be masked the same way however the query reaches it.

sqlglot 30 stores the WITH clause under ``with_``, not ``with``. Reading only the old key
left every CTE unresolved, so ``WITH x AS (SELECT curr_bal AS v FROM accounts) SELECT v
FROM x`` resolved to a phantom table ``x``, matched no tag, and returned the raw balance
to a Support caller while the same value was redacted through a subquery.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from b1gate.gateway import B1Gateway, PolicyDeniedError
from b1gate.lineage import LineageDecision, analyze_query
from tests.fixtures.saffron_fixture import build_isolated_b1gate

CTE_RENAME = "WITH x AS (SELECT curr_bal AS v FROM accounts) SELECT v FROM x LIMIT 2;"
DIRECT = "SELECT curr_bal FROM accounts LIMIT 2;"
SUBQUERY_RENAME = "SELECT v FROM (SELECT curr_bal AS v FROM accounts) t LIMIT 2;"
NESTED_CTE = (
    "WITH a AS (SELECT curr_bal AS v FROM accounts), b AS (SELECT v FROM a) "
    "SELECT v FROM b LIMIT 2;"
)


@pytest.fixture()
def gateway(tmp_path: Path) -> B1Gateway:
    return build_isolated_b1gate(tmp_path)


def _support(gateway: B1Gateway):
    return gateway.auth.authenticate(api_key="test_support_key")


def test_cte_rename_cannot_unmask_a_balance(gateway: B1Gateway) -> None:
    rows = gateway.execute_query(caller=_support(gateway), sql=CTE_RENAME).rows
    assert rows and all(r["v"] == "[REDACTED]" for r in rows)


def test_cte_mask_matches_the_direct_query(gateway: B1Gateway) -> None:
    support = _support(gateway)
    direct = [r["curr_bal"] for r in gateway.execute_query(caller=support, sql=DIRECT).rows]
    via_cte = [r["v"] for r in gateway.execute_query(caller=support, sql=CTE_RENAME).rows]
    via_subquery = [r["v"] for r in gateway.execute_query(caller=support, sql=SUBQUERY_RENAME).rows]
    assert direct == via_cte == via_subquery


def test_nested_cte_still_resolves(gateway: B1Gateway) -> None:
    rows = gateway.execute_query(caller=_support(gateway), sql=NESTED_CTE).rows
    assert rows and all(r["v"] == "[REDACTED]" for r in rows)


def test_cte_over_a_card_number_keeps_the_partial_mask(gateway: B1Gateway) -> None:
    sql = "WITH x AS (SELECT CARD_NO FROM cards) SELECT CARD_NO FROM x LIMIT 2;"
    rows = gateway.execute_query(caller=_support(gateway), sql=sql).rows
    assert rows
    for row in rows:
        assert "****" in row["CARD_NO"]


def test_cte_cannot_smuggle_a_catalog_table(gateway: B1Gateway) -> None:
    sql = "WITH x AS (SELECT name FROM sqlite_master) SELECT name FROM x LIMIT 1;"
    with pytest.raises(PolicyDeniedError) as exc:
        gateway.execute_query(caller=_support(gateway), sql=sql)
    assert "METADATA_PROBE_BLOCKED" in exc.value.reason_code


def test_unresolved_lineage_fails_closed(gateway: B1Gateway, monkeypatch: pytest.MonkeyPatch) -> None:
    """If lineage points at a table that does not exist, redact instead of trusting it."""
    sql = "SELECT CARD_NO FROM cards LIMIT 1;"

    def phantom(*args, **kwargs) -> LineageDecision:
        return LineageDecision(
            allowed=True,
            reason="OK",
            query_digest="deadbeefdeadbeef",
            tables_referenced=("cards",),
            projected_sources={"CARD_NO": {("ghost_table", "card_no")}},
        )

    monkeypatch.setattr("b1gate.gateway.analyze_query", phantom)
    res = gateway.execute_query(caller=_support(gateway), sql=sql)
    assert res.rows[0]["CARD_NO"] == "[REDACTED]"
    assert res.column_metadata["CARD_NO"]["reason_code"] == "UNRESOLVED_LINEAGE"


def test_analyzer_resolves_cte_columns_to_their_base_table() -> None:
    from b1gate.backends.base import APPROVED_TABLES
    from b1gate.backends.sqlite_backend import SQLiteBackend
    from tests.fixtures.saffron_fixture import REPO_ROOT

    schema = SQLiteBackend(REPO_ROOT / "data" / "saffron_bank.db").get_schema_map()
    decision = analyze_query(
        CTE_RENAME, dialect="sqlite", approved_tables=APPROVED_TABLES, schema_map=schema,
        blocked_probe_sources=set(),
    )
    assert decision.projected_sources["v"] == {("accounts", "curr_bal")}
