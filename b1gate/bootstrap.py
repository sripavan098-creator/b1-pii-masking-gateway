"""Auto-bootstrap the 9-table Saffron Bank schema in SQLite, PostgreSQL and MySQL when empty."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from urllib.parse import urlparse

from .schema import load_csv_dir

TABLE_NAMES = (
    "branches",
    "customers",
    "kyc_records",
    "international_customers",
    "accounts",
    "cards",
    "transactions",
    "support_tickets",
    "loan_applications",
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS branches (branch_code TEXT PRIMARY KEY, ifsc TEXT, branch_nm TEXT, addr TEXT, city TEXT, state TEXT, pincode TEXT, branch_phone TEXT, branch_email TEXT, region TEXT, opened_on TEXT);
CREATE TABLE IF NOT EXISTS customers (customer_id TEXT PRIMARY KEY, cust_nm TEXT, gender TEXT, dob_dt TEXT, mob_no TEXT, emailid TEXT, addr_line1 TEXT, addr_line2 TEXT, city TEXT, state TEXT, pincode TEXT, pita_nm TEXT, alt_mob TEXT, occupation TEXT, segment TEXT, risk_cat TEXT, home_branch TEXT, customer_since TEXT, preferred_lang TEXT, last_login_ts TEXT);
CREATE TABLE IF NOT EXISTS kyc_records (kyc_id TEXT PRIMARY KEY, customer_id TEXT, pan_no TEXT, aadhaar_no TEXT, ovd_type TEXT, kyc_status TEXT, kyc_mode TEXT, verified_on TEXT, verified_by TEXT, next_review_dt TEXT, kyc_meta TEXT);
CREATE TABLE IF NOT EXISTS international_customers (customer_id TEXT PRIMARY KEY, ssn TEXT, us_addr TEXT, us_city TEXT, us_state TEXT, us_zip TEXT, us_phone TEXT, residency_status TEXT, fatca_flag TEXT, tax_form TEXT, tin_country TEXT, fatca_reported_on TEXT);
CREATE TABLE IF NOT EXISTS accounts (account_no TEXT PRIMARY KEY, customer_id TEXT, branch_code TEXT, ifsc TEXT, acct_type TEXT, curr_bal DOUBLE PRECISION, open_dt TEXT, acct_status TEXT, nominee_nm TEXT, nominee_rel TEXT, od_limit_inr DOUBLE PRECISION, int_rate_pct DOUBLE PRECISION, extra_info TEXT, last_txn_dt TEXT);
CREATE TABLE IF NOT EXISTS cards ("CARD_REF" TEXT PRIMARY KEY, "CUSTOMER_ID" TEXT, "LINKED_ACCT" TEXT, "CARD_NO" TEXT, "CARD_NETWORK" TEXT, "CARD_TYPE" TEXT, "CARD_VARIANT" TEXT, "NAME_ON_CARD" TEXT, "EXP_MM" INTEGER, "EXP_YYYY" INTEGER, "CREDIT_LIMIT" DOUBLE PRECISION, "OUTSTANDING_AMT" DOUBLE PRECISION, "CARD_STATUS" TEXT, "ISSUED_ON" TEXT);
CREATE TABLE IF NOT EXISTS transactions (txn_id TEXT PRIMARY KEY, account_no TEXT, txn_ts TEXT, amount_inr DOUBLE PRECISION, dr_cr TEXT, channel TEXT, counterparty TEXT, narration TEXT, ref_no TEXT, rrn TEXT, bal_after DOUBLE PRECISION, txn_status TEXT);
CREATE TABLE IF NOT EXISTS support_tickets (ticket_id TEXT PRIMARY KEY, customer_id TEXT, created_ts TEXT, channel TEXT, category TEXT, priority TEXT, ticket_text TEXT, notes TEXT, status TEXT, resolved_ts TEXT, assigned_to TEXT);
CREATE TABLE IF NOT EXISTS loan_applications (app_id TEXT PRIMARY KEY, customer_id TEXT, loan_type TEXT, applied_on TEXT, amt_requested_inr DOUBLE PRECISION, tenure_mths INTEGER, declared_income_inr DOUBLE PRECISION, employer_nm TEXT, emp_type TEXT, credit_score INTEGER, decision TEXT, sanctioned_amt_inr DOUBLE PRECISION, roi_pct DOUBLE PRECISION, col_7 TEXT, remarks TEXT);
"""

_SEED_STATEMENTS = (
    "INSERT INTO branches VALUES ('0001', 'SAFF0000001', 'MG Road', '12 MG Road', 'Bengaluru', 'KA', '560001', '+91-80-22220001', 'br0001@saffronbank.example', 'SOUTH', '2015-01-01')",
    "INSERT INTO customers VALUES ('CUST001', 'Aarav Sharma', 'M', '1991-04-12', '+91-9000012345', 'aarav@saffronbank.example', '42 MG Road', NULL, 'Bengaluru', 'KA', '560038', 'Ramesh Sharma', '9999900001', 'Engineer', 'RETAIL', 'LOW', '0001', '2020-01-10', 'EN', '2026-09-01T10:15:00')",
    "INSERT INTO customers VALUES ('CUST002', 'Priya Nair', 'F', '1988-09-23', '9999900002', 'priya@saffronbank.example', '18 Marine Drive', NULL, 'Kochi', 'KL', '682031', 'Suresh Nair', NULL, 'Doctor', 'HNI', 'LOW', '0001', '2019-05-12', 'EN', '2026-09-02T11:20:00')",
    """INSERT INTO kyc_records VALUES ('KYC001', 'CUST001', 'ABCDE0000F', '1234 5678 9012', 'Aadhaar', 'VERIFIED', 'IN-PERSON', '2021-01-01', 'E101', '2027-01-01', '{"ovd":"Aadhaar","father_name":"Ramesh Sharma"}')""",
    """INSERT INTO kyc_records VALUES ('KYC002', 'CUST002', 'BXZPN0000K', '999988887777', 'PAN', 'VERIFIED', 'E-KYC', '2022-03-10', 'E102', '2028-03-10', '{"ovd":"PAN","name_match":98}')""",
    "INSERT INTO international_customers VALUES ('CUST001', '912-45-6789', '742 Evergreen Ter', 'San Jose', 'CA', '95112', '+1-408-555-0199', 'NRI', 'Y', 'W-8BEN', 'US', '2026-01-15')",
    "INSERT INTO accounts VALUES ('000012345678', 'CUST001', '0001', 'SAFF0000001', 'SAVINGS', 245000.50, '2020-02-01', 'ACTIVE', 'Kavita Sharma', 'SPOUSE', 0, 3.5, 'Cust alt email lalit940@webmail.example', '2026-09-20')",
    "INSERT INTO accounts VALUES ('000098765432', 'CUST002', '0001', 'SAFF0000001', 'CURRENT', 1850000.00, '2021-07-15', 'ACTIVE', 'Suresh Nair', 'FATHER', 50000, 0.0, 'Passbook re-issued', '2026-09-21')",
    "INSERT INTO cards VALUES ('CRD0001', 'CUST001', '000012345678', '4111-1111-1111-4242', 'VISA', 'CREDIT', 'PLATINUM', 'AARAV SHARMA', 8, 2028, 300000, 45000, 'ACTIVE', '2023-05-01')",
    "INSERT INTO cards VALUES ('CRD0002', 'CUST002', '000098765432', '5500-0000-0000-0004', 'MASTERCARD', 'CREDIT', 'BUSINESS', 'PRIYA NAIR', 12, 2027, 1200000, 120000, 'ACTIVE', '2024-01-15')",
    "INSERT INTO transactions VALUES ('TXN001', '000012345678', '2026-09-20T09:15:00', 4500, 'DR', 'UPI', 'BigBasket', 'UPI aarav@saffronupi', 'REF1', '123456789012', 240500.50, 'SUCCESS')",
    "INSERT INTO transactions VALUES ('TXN002', '000098765432', '2026-09-21T14:40:00', 125000, 'CR', 'NEFT', 'Vendor', 'Invoice via SAFF0000001', 'REF2', '987654321098', 1975000.00, 'SUCCESS')",
    "INSERT INTO support_tickets VALUES ('TKT001', 'CUST001', '2026-09-21T11:10:00', 'WHATSAPP', 'CARD', 'HIGH', 'Sir card 4111-1111-1111-4242 block ho gaya 💳 PAN ABCDE0000F 🙏', 'Aadhaar 1234 5678 9012 shared by Mr. Aarav Sharma', 'OPEN', NULL, 'support_ravi')",
    "INSERT INTO support_tickets VALUES ('TKT002', 'CUST002', '2026-09-22T15:30:00', 'EMAIL', 'UPI', 'MED', 'UPI priya@saffronupi failed; alternate phone 9999900002', 'Verified last-4', 'RESOLVED', '2026-09-22T16:00:00', 'support_neha')",
    "INSERT INTO loan_applications VALUES ('APP001', 'CUST001', 'PERSONAL', '2025-04-01', 500000, 36, 1800000, 'TechCorp', 'SALARIED', 780, 'APPROVED', 450000, 11.2, 'QWNPS0000H', 'Call 9000012345 for EMI')",
)


# MySQL cannot index a TEXT column without a prefix length, so primary keys become VARCHAR(64).
_MYSQL_SCHEMA_SQL = _SCHEMA_SQL.replace("TEXT PRIMARY KEY", "VARCHAR(64) PRIMARY KEY").replace('"', "`")

def ensure_sqlite_db(db_path: Path, sample_dir: Path | None = None) -> None:
    """Create the 9-table schema, seed the two demo customers and (optionally) the sample dataset.

    Every statement is idempotent, so this is safe to run on an existing database. The sample
    CSVs are only loaded into the local demo database; when B1_DB_PATH points at the official
    dataset the caller passes sample_dir=None.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(_SCHEMA_SQL)
        # Never inject demo rows into a database that already holds real data (e.g. the
        # official 129,260-row dump): seeding is for a fresh, empty database only.
        if conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 0:
            for stmt in _SEED_STATEMENTS:
                conn.execute(f"{stmt} ON CONFLICT DO NOTHING;")
            if sample_dir is not None and (sample_dir / "customers.csv").exists():
                load_csv_dir(conn, sample_dir, or_ignore=True)
        conn.commit()
    finally:
        conn.close()


def ensure_postgres_db(dsn: str, sqlite_path: Path | None = None) -> None:
    """Create and seed the 9 Saffron Bank tables in PostgreSQL (bulk-loading 129,260 rows from sqlite_path when available)."""
    import csv
    import io
    import psycopg2

    tables = (
        "branches",
        "customers",
        "kyc_records",
        "international_customers",
        "accounts",
        "cards",
        "transactions",
        "support_tickets",
        "loan_applications",
    )
    conn = psycopg2.connect(dsn, connect_timeout=10)
    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            for ddl in _SCHEMA_SQL.strip().split(";"):
                if ddl.strip():
                    cur.execute(f"{ddl.strip()};")

            cur.execute('SELECT COUNT(*) FROM "branches";')
            pg_branch_count = int(cur.fetchone()[0])

            # Check whether we should bulk-load the full 129,260-row official SQLite DB
            if sqlite_path and Path(sqlite_path).exists() and pg_branch_count <= 1:
                src = sqlite3.connect(f"file:{Path(sqlite_path).resolve()}?mode=ro", uri=True)
                try:
                    src_branches = int(src.execute('SELECT COUNT(*) FROM "branches";').fetchone()[0])
                    if src_branches > 1:
                        for tbl in tables:
                            cur.execute(f'TRUNCATE TABLE "{tbl}";')
                            s_cur = src.execute(f'SELECT * FROM "{tbl}";')  # nosec B608
                            cols = [d[0] for d in s_cur.description]
                            quoted_cols = ", ".join(f'"{c}"' for c in cols)
                            buf = io.StringIO()
                            writer = csv.writer(buf)
                            batch_size = 5000
                            while True:
                                rows = s_cur.fetchmany(batch_size)
                                if not rows:
                                    break
                                buf.seek(0)
                                buf.truncate(0)
                                for r in rows:
                                    writer.writerow(["__B1_NULL__" if v is None else v for v in r])
                                buf.seek(0)
                                cur.copy_expert(
                                    f'COPY "{tbl}" ({quoted_cols}) FROM STDIN WITH (FORMAT csv, NULL \'__B1_NULL__\');',
                                    buf,
                                )
                        return
                finally:
                    src.close()

            if pg_branch_count == 0:
                for stmt in _SEED_STATEMENTS:
                    cur.execute(f"{stmt} ON CONFLICT DO NOTHING;")
    finally:
        conn.close()


def ensure_mysql_db(dsn: str, sqlite_path: Path | None = None) -> None:
    """Create and seed the 9 Saffron Bank tables in MySQL, bulk-loading sqlite_path when available."""
    import pymysql

    parsed = urlparse(dsn)
    database = parsed.path.lstrip("/") or "saffron_bank"
    server = pymysql.connect(
        host=parsed.hostname or "127.0.0.1",
        port=parsed.port or 3306,
        user=parsed.username or "root",
        password=parsed.password or "",
        charset="utf8mb4",
        autocommit=True,
    )
    try:
        with server.cursor() as cur:
            cur.execute(f"CREATE DATABASE IF NOT EXISTS `{database}` CHARACTER SET utf8mb4;")
    finally:
        server.close()

    conn = pymysql.connect(
        host=parsed.hostname or "127.0.0.1",
        port=parsed.port or 3306,
        user=parsed.username or "root",
        password=parsed.password or "",
        database=database,
        charset="utf8mb4",
        autocommit=True,
    )
    try:
        with conn.cursor() as cur:
            for ddl in _MYSQL_SCHEMA_SQL.strip().split(";"):
                if ddl.strip():
                    cur.execute(ddl.strip())

            cur.execute("SELECT COUNT(*) FROM branches;")
            branch_count = int(cur.fetchone()[0])

            if sqlite_path and Path(sqlite_path).exists() and branch_count <= 1:
                src = sqlite3.connect(f"file:{Path(sqlite_path).resolve()}?mode=ro", uri=True)
                try:
                    if int(src.execute("SELECT COUNT(*) FROM branches;").fetchone()[0]) > 1:
                        for table in TABLE_NAMES:
                            cur.execute(f"DELETE FROM `{table}`;")  # nosec B608 - table from TABLE_NAMES
                            s_cur = src.execute(f'SELECT * FROM "{table}";')  # nosec B608
                            cols = [d[0] for d in s_cur.description]
                            placeholders = ", ".join(["%s"] * len(cols))
                            insert = f"INSERT INTO `{table}` VALUES ({placeholders})"  # nosec B608
                            while True:
                                rows = s_cur.fetchmany(5000)
                                if not rows:
                                    break
                                cur.executemany(insert, rows)
                        return
                finally:
                    src.close()

            if branch_count == 0:
                for stmt in _SEED_STATEMENTS:
                    cur.execute(stmt.replace("ON CONFLICT DO NOTHING", "").replace(" ON CONFLICT DO NOTHING;", ";"))
    finally:
        conn.close()
