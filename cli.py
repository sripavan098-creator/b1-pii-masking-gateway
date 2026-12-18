"""Reproducible CLI entrypoint for Saffron Bank (BFSI-01 / b1gate)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from b1gate.backends.postgres_backend import PostgresBackend
from b1gate.backends.sqlite_backend import SQLiteBackend
from b1gate.gateway import B1Gateway

BASE_DIR = Path(__file__).resolve().parent

ROLE_TO_KEY = {
    "Admin": "saffron_admin_key_2026",
    "Support": "saffron_support_key_2026",
    "Analyst": "saffron_analyst_key_2026",
}


def build_gateway(pg_dsn: str | None = None) -> B1Gateway:
    db_path = Path(os.environ.get("B1_DB_PATH", BASE_DIR / "data" / "saffron_bank.db"))
    backends = {"sqlite": SQLiteBackend(db_path)}
    if pg_dsn:
        backends["postgres"] = PostgresBackend(pg_dsn)
    return B1Gateway(
        config_dir=Path(os.environ.get("B1_CONFIG_DIR", BASE_DIR / "config")),
        audit_log_path=Path(os.environ.get("B1_AUDIT_LOG", BASE_DIR / "logs" / "b1gate_audit.jsonl")),
        backends=backends,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="b1gate — Saffron Bank Zero-Trust PII Masking Gateway CLI")
    parser.add_argument("--pg-dsn", default=os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN"))
    sub = parser.add_subparsers(dest="cmd", required=True)

    s_p = sub.add_parser("scan", help="Auto-scan schema metadata and row samples across all 9 tables")
    s_p.add_argument("--backend", default="sqlite")
    s_p.add_argument("--sample-limit", type=int, default=25)

    q_p = sub.add_parser("query", help="Execute a read-only SQL query under an authenticated role")
    q_p.add_argument("--sql", required=True)
    q_p.add_argument("--role", default="Support", choices=["Admin", "Support", "Analyst"])
    q_p.add_argument("--backend", default="sqlite")
    q_p.add_argument("--purpose", default=None)

    c_p = sub.add_parser("compare", help="Compare Admin vs Support vs Analyst on the same SQL")
    c_p.add_argument("--sql", required=True)
    c_p.add_argument("--backend", default="sqlite")

    sub.add_parser("integrity", help="Verify raw table row counts & SHA-256 checksums")
    sub.add_parser("verify-audit", help="Verify tamper-evident audit hash chain")

    args = parser.parse_args()
    gw = build_gateway(args.pg_dsn)

    if args.cmd == "scan":
        catalog = gw.scanner.scan_backend(gw.backends[args.backend], sample_limit=args.sample_limit)
        print(json.dumps({"backend": args.backend, "columns_scanned": len(catalog), "catalog": catalog}, indent=2))
    elif args.cmd == "query":
        caller = gw.auth.authenticate(api_key=ROLE_TO_KEY[args.role])
        res = gw.execute_query(caller=caller, sql=args.sql, backend_name=args.backend, purpose=args.purpose)
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    elif args.cmd == "compare":
        callers = [gw.auth.authenticate(api_key=ROLE_TO_KEY[r]) for r in ("Admin", "Support", "Analyst")]
        res = gw.compare_roles(callers=callers, sql=args.sql, backend_name=args.backend)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "integrity":
        out = {name: b.table_integrity_snapshot() for name, b in gw.backends.items()}
        print(json.dumps(out, indent=2))
    elif args.cmd == "verify-audit":
        ok, count = gw.audit.verify_chain()
        print(json.dumps({"chain_valid": ok, "entries_verified": count}, indent=2))


if __name__ == "__main__":
    main()
