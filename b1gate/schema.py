"""Official Saffron Bank (BFSI-01) 9-table schema — single source of truth.

Used by the runtime bootstrap, the dataset generator and the CSV loader so the
schema lives in the repository (never a committed database file).
"""

from __future__ import annotations

import csv
import sqlite3
from pathlib import Path
from typing import Iterable

SCHEMA_SQL = """
CREATE TABLE branches (branch_code TEXT PRIMARY KEY, ifsc TEXT, branch_nm TEXT, addr TEXT, city TEXT, state TEXT, pincode TEXT, branch_phone TEXT, branch_email TEXT, region TEXT, opened_on TEXT);
CREATE TABLE customers (customer_id TEXT PRIMARY KEY, cust_nm TEXT, gender TEXT, dob_dt TEXT, mob_no TEXT, emailid TEXT, addr_line1 TEXT, addr_line2 TEXT, city TEXT, state TEXT, pincode TEXT, pita_nm TEXT, alt_mob TEXT, occupation TEXT, segment TEXT, risk_cat TEXT, home_branch TEXT, customer_since TEXT, preferred_lang TEXT, last_login_ts TEXT);
CREATE TABLE kyc_records (kyc_id TEXT PRIMARY KEY, customer_id TEXT, pan_no TEXT, aadhaar_no TEXT, ovd_type TEXT, kyc_status TEXT, kyc_mode TEXT, verified_on TEXT, verified_by TEXT, next_review_dt TEXT, kyc_meta TEXT);
CREATE TABLE international_customers (customer_id TEXT PRIMARY KEY, ssn TEXT, us_addr TEXT, us_city TEXT, us_state TEXT, us_zip TEXT, us_phone TEXT, residency_status TEXT, fatca_flag TEXT, tax_form TEXT, tin_country TEXT, fatca_reported_on TEXT);
CREATE TABLE accounts (account_no TEXT PRIMARY KEY, customer_id TEXT, branch_code TEXT, ifsc TEXT, acct_type TEXT, curr_bal REAL, open_dt TEXT, acct_status TEXT, nominee_nm TEXT, nominee_rel TEXT, od_limit_inr REAL, int_rate_pct REAL, extra_info TEXT, last_txn_dt TEXT);
CREATE TABLE cards ("CARD_REF" TEXT PRIMARY KEY, "CUSTOMER_ID" TEXT, "LINKED_ACCT" TEXT, "CARD_NO" TEXT, "CARD_NETWORK" TEXT, "CARD_TYPE" TEXT, "CARD_VARIANT" TEXT, "NAME_ON_CARD" TEXT, "EXP_MM" INTEGER, "EXP_YYYY" INTEGER, "CREDIT_LIMIT" REAL, "OUTSTANDING_AMT" REAL, "CARD_STATUS" TEXT, "ISSUED_ON" TEXT);
CREATE TABLE transactions (txn_id TEXT PRIMARY KEY, account_no TEXT, txn_ts TEXT, amount_inr REAL, dr_cr TEXT, channel TEXT, counterparty TEXT, narration TEXT, ref_no TEXT, rrn TEXT, bal_after REAL, txn_status TEXT);
CREATE TABLE support_tickets (ticket_id TEXT PRIMARY KEY, customer_id TEXT, created_ts TEXT, channel TEXT, category TEXT, priority TEXT, ticket_text TEXT, notes TEXT, status TEXT, resolved_ts TEXT, assigned_to TEXT);
CREATE TABLE loan_applications (app_id TEXT PRIMARY KEY, customer_id TEXT, loan_type TEXT, applied_on TEXT, amt_requested_inr REAL, tenure_mths INTEGER, declared_income_inr REAL, employer_nm TEXT, emp_type TEXT, credit_score INTEGER, decision TEXT, sanctioned_amt_inr REAL, roi_pct REAL, col_7 TEXT, remarks TEXT);
"""

TABLE_COLUMNS: dict[str, tuple[str, ...]] = {
    "branches": (
        "branch_code", "ifsc", "branch_nm", "addr", "city", "state", "pincode",
        "branch_phone", "branch_email", "region", "opened_on",
    ),
    "customers": (
        "customer_id", "cust_nm", "gender", "dob_dt", "mob_no", "emailid",
        "addr_line1", "addr_line2", "city", "state", "pincode", "pita_nm",
        "alt_mob", "occupation", "segment", "risk_cat", "home_branch",
        "customer_since", "preferred_lang", "last_login_ts",
    ),
    "kyc_records": (
        "kyc_id", "customer_id", "pan_no", "aadhaar_no", "ovd_type", "kyc_status",
        "kyc_mode", "verified_on", "verified_by", "next_review_dt", "kyc_meta",
    ),
    "international_customers": (
        "customer_id", "ssn", "us_addr", "us_city", "us_state", "us_zip",
        "us_phone", "residency_status", "fatca_flag", "tax_form", "tin_country",
        "fatca_reported_on",
    ),
    "accounts": (
        "account_no", "customer_id", "branch_code", "ifsc", "acct_type",
        "curr_bal", "open_dt", "acct_status", "nominee_nm", "nominee_rel",
        "od_limit_inr", "int_rate_pct", "extra_info", "last_txn_dt",
    ),
    "cards": (
        "CARD_REF", "CUSTOMER_ID", "LINKED_ACCT", "CARD_NO", "CARD_NETWORK",
        "CARD_TYPE", "CARD_VARIANT", "NAME_ON_CARD", "EXP_MM", "EXP_YYYY",
        "CREDIT_LIMIT", "OUTSTANDING_AMT", "CARD_STATUS", "ISSUED_ON",
    ),
    "transactions": (
        "txn_id", "account_no", "txn_ts", "amount_inr", "dr_cr", "channel",
        "counterparty", "narration", "ref_no", "rrn", "bal_after", "txn_status",
    ),
    "support_tickets": (
        "ticket_id", "customer_id", "created_ts", "channel", "category",
        "priority", "ticket_text", "notes", "status", "resolved_ts", "assigned_to",
    ),
    "loan_applications": (
        "app_id", "customer_id", "loan_type", "applied_on", "amt_requested_inr",
        "tenure_mths", "declared_income_inr", "employer_nm", "emp_type",
        "credit_score", "decision", "sanctioned_amt_inr", "roi_pct", "col_7",
        "remarks",
    ),
}

TABLES: tuple[str, ...] = tuple(TABLE_COLUMNS)


def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_SQL)


def insert_rows(
    conn: sqlite3.Connection,
    table: str,
    rows: Iterable[dict[str, object]],
    *,
    or_ignore: bool = False,
) -> int:
    columns = TABLE_COLUMNS[table]
    placeholders = ", ".join("?" for _ in columns)
    quoted = ", ".join(f'"{c}"' for c in columns)
    payload = [tuple(row.get(c) for c in columns) for row in rows]
    if not payload:
        return 0
    verb = "INSERT OR IGNORE" if or_ignore else "INSERT"
    conn.executemany(f"{verb} INTO {table} ({quoted}) VALUES ({placeholders})", payload)
    return len(payload)


def load_csv_dir(conn: sqlite3.Connection, src_dir: Path, *, or_ignore: bool = False) -> dict[str, int]:
    """Load a directory of `<table>.csv` files that follow the official schema."""
    loaded: dict[str, int] = {}
    for table in TABLES:
        path = src_dir / f"{table}.csv"
        if not path.exists():
            continue
        with path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            fieldnames = [f.strip() for f in (reader.fieldnames or [])]
            rows = []
            for raw in reader:
                rows.append({(k or "").strip(): (v if v != "" else None) for k, v in raw.items()})
        missing = [c for c in TABLE_COLUMNS[table] if c not in fieldnames]
        if missing:
            raise ValueError(f"{path.name} is missing columns: {', '.join(missing)}")
        loaded[table] = insert_rows(conn, table, rows, or_ignore=or_ignore)
    return loaded
