#!/usr/bin/env python3
"""CLI for b1-pii-masking-gateway: schema scan, role-aware query, and live role-toggle demo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
ROOT_DIR = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from db_adapter import DatabaseAdapter  # noqa: E402
from gateway import MaskingGateway  # noqa: E402
from scanner import scan_database  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Saffron Bank Smart PII Masking Gateway.")
    ap.add_argument("--db", type=Path, required=True, help="Path to saffron_bank.db")
    ap.add_argument("--users", type=Path, default=None, help="Path to users.csv")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Run automated schema-wide PII inventory")
    p_scan.add_argument("--limit", type=int, default=200)
    p_scan.add_argument("--out", type=Path, default=None)

    p_q = sub.add_parser("query", help="Execute a read-only SQL query with role-aware masking")
    p_q.add_argument("--user", required=True, help="Username from users.csv or role name (Admin/Support/Analyst)")
    p_q.add_argument("--sql", required=True)

    sub.add_parser("demo", help="Compare Admin vs Support vs Analyst masking on sample records")
    args = ap.parse_args()

    gw = MaskingGateway(
        policy_path=ROOT_DIR / "config" / "masking_policy.json",
        patterns_path=ROOT_DIR / "config" / "pii_patterns.json",
        users_csv=args.users,
    )
    db = DatabaseAdapter(backend="sqlite", dsn_or_path=args.db)
    try:
        if args.cmd == "scan":
            inv = scan_database(db, gw.detector, sample_limit=args.limit)
            txt = json.dumps(inv, indent=2)
            if args.out:
                args.out.write_text(txt, encoding="utf-8")
                print(f"Wrote schema inventory to {args.out}")
            else:
                print(txt)
        elif args.cmd == "query":
            res = gw.execute_query(db, args.user, args.sql)
            print(json.dumps(res, indent=2, default=str))
        elif args.cmd == "demo":
            sql = (
                "SELECT c.customer_id, c.cust_nm, c.mob_no, c.emailid, k.pan_no, k.aadhaar_no, "
                "a.account_no, a.curr_bal "
                "FROM customers c JOIN kyc_records k ON c.customer_id = k.customer_id "
                "JOIN accounts a ON c.customer_id = a.customer_id LIMIT 1"
            )
            for u in ("admin_anita", "support_ravi", "analyst_kavya"):
                res = gw.execute_query(db, u, sql)
                print(f"\n--- {u} ({res['role']}) ---")
                print(json.dumps(res["rows"], indent=2, default=str))
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
