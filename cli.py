"""Reproducible CLI entrypoint for Saffron Bank (BFSI-01 / b1gate)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from b1gate.ai.audit_analyst import AuditAnalyst
from b1gate.ai.copilot import GatewayCopilot, PolicyTwistCopilot
from b1gate.backends.postgres_backend import PostgresBackend
from b1gate.backends.sqlite_backend import SQLiteBackend
from b1gate.gateway import B1Gateway

BASE_DIR = Path(__file__).resolve().parent


def build_gateway(pg_dsn: str | None = None) -> B1Gateway:
    db_path = Path(os.environ.get("B1_DB_PATH", BASE_DIR / "data" / "saffron_bank.db"))
    backends = {"sqlite": SQLiteBackend(db_path)}
    if pg_dsn:
        backends["postgres"] = PostgresBackend(pg_dsn)
    gw = B1Gateway(
        config_dir=Path(os.environ.get("B1_CONFIG_DIR", BASE_DIR / "config")),
        audit_log_path=Path(os.environ.get("B1_AUDIT_LOG", BASE_DIR / "logs" / "b1gate_audit.jsonl")),
        backends=backends,
    )
    gw.auth.register_runtime_key("cli_admin", actor="admin_anita", role="Admin")
    gw.auth.register_runtime_key("cli_support", actor="support_ravi", role="Support")
    gw.auth.register_runtime_key("cli_analyst", actor="analyst_kavya", role="Analyst")
    return gw


ROLE_TO_KEY = {"Admin": "cli_admin", "Support": "cli_support", "Analyst": "cli_analyst"}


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

    cop_p = sub.add_parser("copilot", help="Ask the agentic Gateway Copilot (capped agent role, no API key needed)")
    cop_p.add_argument("--question", required=True)
    cop_p.add_argument("--role", default="Support", choices=["Admin", "Support", "Analyst"])
    cop_p.add_argument("--backend", default="sqlite")
    cop_p.add_argument("--no-auto-heal", action="store_true")

    tw_p = sub.add_parser("twist", help="Propose (and optionally apply) a policy twist via PolicyTwistCopilot")
    tw_p.add_argument("--instruction", required=True)
    tw_p.add_argument("--apply", action="store_true")
    tw_p.add_argument("--confirm-weaken", action="store_true")

    sub.add_parser("integrity", help="Verify raw table row counts & SHA-256 checksums")
    sub.add_parser("verify-audit", help="Verify tamper-evident audit hash chain")
    sub.add_parser("audit-summary", help="Run statistical AuditAnalyst security summary")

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
    elif args.cmd == "copilot":
        caller = gw.auth.authenticate(api_key=ROLE_TO_KEY[args.role])
        cop = GatewayCopilot(gw)
        res = cop.ask(invoker=caller, question=args.question, backend_name=args.backend, auto_heal=not args.no_auto_heal)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "twist":
        tc = PolicyTwistCopilot(gw)
        prop = tc.propose(args.instruction)
        if args.apply:
            d = prop["diff"]
            applied = tc.apply(role=d["role"], column=d["column"], action=d["action"], approved=True, confirm_weaken=args.confirm_weaken)
            print(json.dumps({"proposal": prop, "applied": applied}, indent=2))
        else:
            print(json.dumps(prop, indent=2))
    elif args.cmd == "integrity":
        out = {name: b.table_integrity_snapshot() for name, b in gw.backends.items()}
        print(json.dumps(out, indent=2))
    elif args.cmd == "verify-audit":
        ok, count = gw.audit.verify_chain()
        print(json.dumps({"chain_valid": ok, "entries_verified": count}, indent=2))
    elif args.cmd == "audit-summary":
        print(json.dumps(AuditAnalyst(gw.audit).summarize(), indent=2))


if __name__ == "__main__":
    main()
