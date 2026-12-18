"""Tests for b1gate AST SQL guard (non-mutating, stacked, and metadata-probe blocking)."""

import pytest

from b1gate.backends.base import APPROVED_TABLES
from b1gate.lineage import analyze_query


SCHEMA_MAP = {t: ["customer_id", "pan_no", "aadhaar_no"] for t in APPROVED_TABLES}


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "   ",
        "INSERT INTO customers (customer_id) VALUES ('X')",
        "UPDATE customers SET pan_no = 'ZZZZZ0000Z'",
        "DELETE FROM customers WHERE customer_id = 'CUST001'",
        "DROP TABLE customers;",
        "ALTER TABLE accounts ADD COLUMN hack TEXT;",
        "TRUNCATE TABLE transactions;",
        "SELECT * FROM customers; DROP TABLE customers;",
        "SELECT * FROM customers -- ; DROP TABLE customers\n; DELETE FROM accounts",
        "/* comment */ DELETE FROM cards",
        "PRAGMA writable_schema = ON;",
        "ATTACH DATABASE '/tmp/x.db' AS x;",
    ],
)
def test_blocks_mutating_and_stacked_sql(bad_sql: str) -> None:
    dec = analyze_query(
        bad_sql,
        dialect="sqlite",
        approved_tables=APPROVED_TABLES,
        schema_map=SCHEMA_MAP,
        blocked_probe_sources=set(),
    )
    assert dec.allowed is False


def test_allows_select_and_cte_and_string_literals() -> None:
    dec1 = analyze_query(
        'SELECT "CARD_REF", "CUSTOMER_ID" FROM cards;',
        dialect="sqlite",
        approved_tables=APPROVED_TABLES,
        schema_map={"cards": ["card_ref", "customer_id"]},
        blocked_probe_sources=set(),
    )
    assert dec1.allowed is True
    assert dec1.tables_referenced == ("cards",)

    dec2 = analyze_query(
        "WITH c AS (SELECT customer_id FROM customers WHERE segment = 'UPDATE_PENDING') SELECT * FROM c LIMIT 5;",
        dialect="sqlite",
        approved_tables=APPROVED_TABLES,
        schema_map={"customers": ["customer_id", "segment"]},
        blocked_probe_sources=set(),
    )
    assert dec2.allowed is True
