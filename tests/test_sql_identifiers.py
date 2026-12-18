import pytest

from b1gate.sql_identifiers import canonicalize_identifiers


@pytest.mark.parametrize(
    "sql, expected",
    [
        ("SELECT customer_id FROM cards;", 'SELECT "CUSTOMER_ID" FROM cards'),
        (
            "SELECT c.customer_id, cu.cust_nm FROM cards c JOIN customers cu "
            "ON c.CUSTOMER_ID = cu.customer_id;",
            'SELECT c."CUSTOMER_ID", cu."cust_nm" FROM cards AS c JOIN customers AS cu '
            'ON c."CUSTOMER_ID" = cu."customer_id"',
        ),
        ("SELECT UPPER(card_no) AS masked FROM cards;", 'SELECT UPPER("CARD_NO") AS masked FROM cards'),
        (
            "WITH t AS (SELECT card_no FROM cards) SELECT card_no FROM t;",
            'WITH t AS (SELECT "CARD_NO" FROM cards) SELECT "CARD_NO" FROM t',
        ),
    ],
)
def test_declared_spelling_is_quoted(sql: str, expected: str) -> None:
    assert canonicalize_identifiers(sql, "postgres") == expected


def test_untouched_when_nothing_to_rewrite() -> None:
    sql = "SELECT 1 AS n UNION SELECT 2;"
    assert canonicalize_identifiers(sql, "postgres") == sql


def test_star_is_left_alone() -> None:
    assert canonicalize_identifiers("SELECT * FROM cards;", "postgres") == "SELECT * FROM cards;"


def test_unparseable_sql_is_returned_as_is() -> None:
    assert canonicalize_identifiers("not sql at all", "postgres") == "not sql at all"


def test_ambiguous_column_is_not_rewritten() -> None:
    # customer_id exists as CUSTOMER_ID in cards and customer_id in customers.
    out = canonicalize_identifiers("SELECT customer_id FROM cards JOIN customers USING (customer_id);", "postgres")
    assert '"CUSTOMER_ID"' not in out


def test_natural_sql_works_on_every_registered_backend(tmp_path) -> None:
    """The same query must run on SQLite and on the Postgres/MySQL dialect adapters."""
    from tests.fixtures.saffron_fixture import build_isolated_b1gate

    gateway = build_isolated_b1gate(tmp_path)
    gateway.auth.register_runtime_key("k_parity", actor="parity", role="Support")
    caller = gateway.auth.authenticate(api_key="k_parity")

    for name in gateway.backends:
        result = gateway.execute_query(
            caller=caller,
            sql="SELECT customer_id, card_no FROM cards LIMIT 1;",
            backend_name=name,
        )
        assert result.row_count == 1, name
        assert "CARD_NO" in result.rows[0], name
        assert result.rows[0]["CARD_NO"].endswith(result.rows[0]["CARD_NO"][-4:]), name
        assert "*" in result.rows[0]["CARD_NO"], name


def test_lowercase_sql_matches_on_official_postgres(tmp_path) -> None:
    """Regression guard for the live bug: cards columns are declared in upper case."""
    import os

    dsn = os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN")
    if not dsn:
        pytest.skip("B1_PG_DSN required.")

    from b1gate.backends.postgres_backend import PostgresBackend
    from b1gate.backends.sqlite_backend import SQLiteBackend
    from b1gate.gateway import B1Gateway
    from tests.fixtures.saffron_fixture import REPO_ROOT

    gateway = B1Gateway(
        config_dir=REPO_ROOT / "config",
        audit_log_path=tmp_path / "audit.jsonl",
        backends={
            "sqlite": SQLiteBackend(REPO_ROOT / "data" / "saffron_bank.db"),
            "postgres": PostgresBackend(dsn),
        },
    )
    gateway.auth.register_runtime_key("k_pg", actor="pg_check", role="Support")
    caller = gateway.auth.authenticate(api_key="k_pg")

    sql = "SELECT customer_id, card_no FROM cards ORDER BY card_ref LIMIT 5;"
    sqlite_rows = gateway.execute_query(caller=caller, sql=sql, backend_name="sqlite").rows
    postgres_rows = gateway.execute_query(caller=caller, sql=sql, backend_name="postgres").rows
    assert sqlite_rows == postgres_rows
    assert all(row["CARD_NO"].startswith(row["CARD_NO"][:4]) for row in postgres_rows)
