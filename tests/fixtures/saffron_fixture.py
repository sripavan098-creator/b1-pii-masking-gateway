"""Portable synthetic 9-table Saffron Bank fixture mirroring the official B1 schema."""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

from b1gate.backends.postgres_backend import PostgresBackend
from b1gate.backends.sqlite_backend import SQLiteBackend
from b1gate.gateway import B1Gateway

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def seed_official_fixture_sqlite(db_path: Path) -> None:
    """Create a fast, portable 9-table SQLite fixture matching the official B1 schema."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE branches (branch_code TEXT PRIMARY KEY, ifsc TEXT, branch_nm TEXT, addr TEXT, city TEXT, state TEXT, pincode TEXT, branch_phone TEXT, branch_email TEXT, region TEXT, opened_on TEXT);
            CREATE TABLE customers (customer_id TEXT PRIMARY KEY, cust_nm TEXT, gender TEXT, dob_dt TEXT, mob_no TEXT, emailid TEXT, addr_line1 TEXT, addr_line2 TEXT, city TEXT, state TEXT, pincode TEXT, pita_nm TEXT, alt_mob TEXT, occupation TEXT, segment TEXT, risk_cat TEXT, home_branch TEXT, customer_since TEXT, preferred_lang TEXT, last_login_ts TEXT);
            CREATE TABLE kyc_records (kyc_id TEXT PRIMARY KEY, customer_id TEXT, pan_no TEXT, aadhaar_no TEXT, ovd_type TEXT, kyc_status TEXT, kyc_mode TEXT, verified_on TEXT, verified_by TEXT, next_review_dt TEXT, kyc_meta TEXT);
            CREATE TABLE international_customers (customer_id TEXT PRIMARY KEY, ssn TEXT, us_addr TEXT, us_city TEXT, us_state TEXT, us_zip TEXT, us_phone TEXT, residency_status TEXT, fatca_flag TEXT, tax_form TEXT, tin_country TEXT, fatca_reported_on TEXT);
            CREATE TABLE accounts (account_no TEXT PRIMARY KEY, customer_id TEXT, branch_code TEXT, ifsc TEXT, acct_type TEXT, curr_bal REAL, open_dt TEXT, acct_status TEXT, nominee_nm TEXT, nominee_rel TEXT, od_limit_inr REAL, int_rate_pct REAL, extra_info TEXT, last_txn_dt TEXT);
            CREATE TABLE cards ("CARD_REF" TEXT PRIMARY KEY, "CUSTOMER_ID" TEXT, "LINKED_ACCT" TEXT, "CARD_NO" TEXT, "CARD_NETWORK" TEXT, "CARD_TYPE" TEXT, "CARD_VARIANT" TEXT, "NAME_ON_CARD" TEXT, "EXP_MM" INTEGER, "EXP_YYYY" INTEGER, "CREDIT_LIMIT" REAL, "OUTSTANDING_AMT" REAL, "CARD_STATUS" TEXT, "ISSUED_ON" TEXT);
            CREATE TABLE transactions (txn_id TEXT PRIMARY KEY, account_no TEXT, txn_ts TEXT, amount_inr REAL, dr_cr TEXT, channel TEXT, counterparty TEXT, narration TEXT, ref_no TEXT, rrn TEXT, bal_after REAL, txn_status TEXT);
            CREATE TABLE support_tickets (ticket_id TEXT PRIMARY KEY, customer_id TEXT, created_ts TEXT, channel TEXT, category TEXT, priority TEXT, ticket_text TEXT, notes TEXT, status TEXT, resolved_ts TEXT, assigned_to TEXT);
            CREATE TABLE loan_applications (app_id TEXT PRIMARY KEY, customer_id TEXT, loan_type TEXT, applied_on TEXT, amt_requested_inr REAL, tenure_mths INTEGER, declared_income_inr REAL, employer_nm TEXT, emp_type TEXT, credit_score INTEGER, decision TEXT, sanctioned_amt_inr REAL, roi_pct REAL, col_7 TEXT, remarks TEXT);

            INSERT INTO branches VALUES ('0001', 'SAFF0000001', 'MG Road', '12 MG Road', 'Bengaluru', 'KA', '560001', '+91-80-22220001', 'br0001@saffronbank.example', 'SOUTH', '2015-01-01');
            INSERT INTO customers VALUES ('CUST001', 'Aarav Sharma', 'M', '1991-04-12', '+91-9000012345', 'aarav@saffronbank.example', '42 MG Road', NULL, 'Bengaluru', 'KA', '560038', 'Ramesh Sharma', '9999900001', 'Engineer', 'RETAIL', 'LOW', '0001', '2020-01-10', 'EN', '2026-09-01T10:15:00');
            INSERT INTO kyc_records VALUES ('KYC001', 'CUST001', 'ABCDE0000F', '1234 5678 9012', 'Aadhaar', 'VERIFIED', 'IN-PERSON', '2021-01-01', 'E101', '2027-01-01', '{"ovd":"Aadhaar","father_name":"Ramesh Sharma"}');
            INSERT INTO international_customers VALUES ('CUST001', '912-45-6789', '742 Evergreen Ter', 'San Jose', 'CA', '95112', '+1-408-555-0199', 'NRI', 'Y', 'W-8BEN', 'US', '2026-01-15');
            INSERT INTO accounts VALUES ('000012345678', 'CUST001', '0001', 'SAFF0000001', 'SAVINGS', 245000.50, '2020-02-01', 'ACTIVE', 'Kavita Sharma', 'SPOUSE', 0, 3.5, 'Cust alt email lalit940@webmail.example', '2026-09-20');
            INSERT INTO cards VALUES ('CRD0001', 'CUST001', '000012345678', '4111-1111-1111-4242', 'VISA', 'CREDIT', 'PLATINUM', 'AARAV SHARMA', 8, 2028, 300000, 45000, 'ACTIVE', '2023-05-01');
            INSERT INTO transactions VALUES ('TXN001', '000012345678', '2026-09-20T09:15:00', 4500, 'DR', 'UPI', 'BigBasket', 'UPI aarav@saffronupi', 'REF1', '123456789012', 240500.50, 'SUCCESS');
            INSERT INTO support_tickets VALUES ('TKT001', 'CUST001', '2026-09-21T11:10:00', 'WHATSAPP', 'CARD', 'HIGH', 'Sir card 4111-1111-1111-4242 block ho gaya 💳 PAN ABCDE0000F 🙏', 'Aadhaar 1234 5678 9012 shared', 'OPEN', NULL, 'support_ravi');
            INSERT INTO loan_applications VALUES ('APP001', 'CUST001', 'PERSONAL', '2025-04-01', 500000, 36, 1800000, 'TechCorp', 'SALARIED', 780, 'APPROVED', 450000, 11.2, 'QWNPS0000H', 'Call 9000012345 for EMI');
            """
        )
        conn.commit()
    finally:
        conn.close()


def build_isolated_b1gate(tmp_path: Path, pg_dsn: str | None = None) -> B1Gateway:
    cfg_dir = tmp_path / "config"
    shutil.copytree(REPO_ROOT / "config", cfg_dir)
    db_path = tmp_path / "data" / "saffron_bank.db"
    seed_official_fixture_sqlite(db_path)
    backends = {"sqlite": SQLiteBackend(db_path)}
    if pg_dsn:
        backends["postgres"] = PostgresBackend(pg_dsn)
    gw = B1Gateway(
        config_dir=cfg_dir,
        audit_log_path=tmp_path / "logs" / "b1gate_audit.jsonl",
        backends=backends,
    )
    gw.auth.register_runtime_key("test_admin_key", actor="admin_anita", role="Admin")
    gw.auth.register_runtime_key("test_support_key", actor="support_ravi", role="Support")
    gw.auth.register_runtime_key("test_analyst_key", actor="analyst_kavya", role="Analyst")
    gw.auth.register_runtime_key("test_agent_key", actor="copilot_agent", role="agent")
    return gw
