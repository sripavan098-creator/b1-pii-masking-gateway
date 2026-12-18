#!/usr/bin/env python3
"""b1gate CLI — the whole product works from a terminal, no browser required.

    python cli.py selftest                 # 27 checks: masking, guard, audit, integrity, truncation
    python cli.py demo                     # same query, four roles, side by side
    python cli.py scan                     # auto-tag all 9 tables
    python cli.py query --sql "SELECT ..." --role Support
    python cli.py compare --sql "SELECT ..."
    python cli.py audit                    # hash-chain verification + recent entries
    python cli.py integrity                # row counts + per-table SHA-256
    python cli.py copilot --question "..."
    python cli.py report                   # regenerate reports/ from live code
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from b1gate.ai.copilot import GatewayCopilot, PolicyTwistCopilot  # noqa: E402
from b1gate.backends.mysql_backend import MySQLBackend  # noqa: E402
from b1gate.backends.postgres_backend import PostgresBackend  # noqa: E402
from b1gate.backends.sqlite_backend import SQLiteBackend  # noqa: E402
from b1gate.bootstrap import ensure_sqlite_db  # noqa: E402
from b1gate.gateway import B1Gateway  # noqa: E402
from b1gate.reporting import write_reports  # noqa: E402
from b1gate.selftest import format_report, run_selftest  # noqa: E402

ROLE_TO_KEY = {
    "Admin": "cli_admin",
    "Support": "cli_support",
    "Analyst": "cli_analyst",
    "Auditor": "cli_auditor",
}
ROLES = ("Admin", "Support", "Analyst", "Auditor")

DEMO_SQL = (
    'SELECT "CARD_REF", "CARD_NO", "CUSTOMER_ID", "CREDIT_LIMIT" FROM cards '
    'WHERE "CREDIT_LIMIT" IS NOT NULL ORDER BY "CARD_REF" LIMIT 3;'
)


def build_gateway(db_path: Path | None = None, config_dir: Path | None = None) -> B1Gateway:
    db = Path(db_path or os.environ.get("B1_DB_PATH") or BASE_DIR / "data" / "saffron_bank.db")
    if not db.exists():
        ensure_sqlite_db(db, sample_dir=BASE_DIR / "data" / "sample")
    backends: dict[str, Any] = {"sqlite": SQLiteBackend(db)}

    pg_dsn = os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN")
    if pg_dsn:
        backends["postgres"] = PostgresBackend(pg_dsn)
    mysql_dsn = os.environ.get("B1_MYSQL_DSN")
    if mysql_dsn:
        backends["mysql"] = MySQLBackend(mysql_dsn)

    gateway = B1Gateway(
        config_dir=Path(config_dir or os.environ.get("B1_CONFIG_DIR") or BASE_DIR / "config"),
        audit_log_path=Path(os.environ.get("B1_AUDIT_LOG") or BASE_DIR / "logs" / "b1gate_audit.jsonl"),
        backends=backends,
    )
    for role, key in ROLE_TO_KEY.items():
        gateway.auth.register_runtime_key(key, actor=f"cli_{role.lower()}", role=role)
    return gateway


def print_table(columns: list[str], rows: list[list[str]], max_width: int = 44) -> None:
    def clip(value: str) -> str:
        return value if len(value) <= max_width else value[: max_width - 1] + "…"

    widths = [len(c) for c in columns]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = min(max(widths[idx], len(clip(cell))), max_width)
    print("  ".join(c.ljust(widths[i]) for i, c in enumerate(columns)))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print("  ".join(clip(c).ljust(widths[i]) for i, c in enumerate(row)))


def print_query(res: dict[str, Any]) -> None:
    columns = res["columns"]
    print_table(columns, [[str(row.get(c, "")) for c in columns] for row in res["rows"]])
    print()
    for col in columns:
        meta = res["column_metadata"][col]
        print(
            f"  {col:<24} tag={meta['sensitivity_tag']:<26} action={meta['policy_action']:<14} "
            f"reason={meta['reason_code']}"
        )
    flags = res.get("security_flags", {})
    print(
        f"\n  rows={res['row_count']} actor={res['actor']} role={res['role']} "
        f"burst={flags.get('burst_triggered')} purpose_mismatch={flags.get('purpose_mismatch')}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="b1gate — Saffron Bank zero-trust PII masking gateway (BFSI-01)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--db", type=Path, default=None, help="SQLite database (default: data/saffron_bank.db)")
    parser.add_argument("--config-dir", type=Path, default=None, help="policy/config directory (default: config/)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    selftest = sub.add_parser("selftest", help="run every end-to-end check (masking, guard, audit, integrity)")
    selftest.add_argument("--backend", default="sqlite", help="sqlite (default), postgres or mysql")

    demo = sub.add_parser("demo", help="show one query masked for all four roles")
    demo.add_argument("--sql", default=DEMO_SQL)

    scan = sub.add_parser("scan", help="auto-tag columns from schema metadata and row samples")
    scan.add_argument("--backend", default="sqlite")
    scan.add_argument("--sample-limit", type=int, default=25)

    query = sub.add_parser("query", help="run one read-only query as a role")
    query.add_argument("--sql", required=True)
    query.add_argument("--role", default="Support", choices=sorted(ROLE_TO_KEY))
    query.add_argument("--backend", default="sqlite")
    query.add_argument("--purpose", default=None)
    query.add_argument("--json", action="store_true", help="print the raw JSON response")

    compare = sub.add_parser("compare", help="run the same SQL as every role")
    compare.add_argument("--sql", required=True)
    compare.add_argument("--backend", default="sqlite")
    compare.add_argument("--json", action="store_true")

    audit = sub.add_parser("audit", help="verify the audit hash chain and show recent entries")
    audit.add_argument("--limit", type=int, default=10)

    sub.add_parser("integrity", help="row counts and SHA-256 checksums per table")

    copilot = sub.add_parser("copilot", help="agentic copilot (capped agent role, no API key needed)")
    copilot.add_argument("--question", required=True)
    copilot.add_argument("--role", default="Support", choices=sorted(ROLE_TO_KEY))
    copilot.add_argument("--backend", default="sqlite")
    copilot.add_argument("--no-auto-heal", action="store_true")

    twist = sub.add_parser("twist", help="propose (and optionally apply) a policy twist")
    twist.add_argument("--instruction", required=True)
    twist.add_argument("--apply", action="store_true")
    twist.add_argument("--confirm-weaken", action="store_true")

    report = sub.add_parser("report", help="regenerate reports/ from live code paths")
    report.add_argument("--out", type=Path, default=BASE_DIR / "reports")
    report.add_argument("--junit", type=Path, default=BASE_DIR / "reports" / "pytest-junit.xml")

    args = parser.parse_args()
    gateway = build_gateway(db_path=args.db, config_dir=args.config_dir)

    if args.cmd == "selftest":
        report_data = run_selftest(gateway, backend_name=args.backend)
        print(format_report(report_data))
        raise SystemExit(0 if report_data["ok"] else 1)

    if args.cmd == "demo":
        callers = [gateway.auth.authenticate(api_key=ROLE_TO_KEY[r]) for r in ROLES]
        result = gateway.compare_roles(callers=callers, sql=args.sql)
        for col in result["results"]["Admin"]["columns"]:
            print(f"\n{col}")
            for role in ROLES:
                role_result = result["results"][role]
                values = ", ".join(str(r.get(col)) for r in role_result["rows"])
                action = role_result["column_metadata"][col]["policy_action"]
                print(f"  {role:<8} {action:<12} {values}")
        print(f"\nintegrity_preserved={result['integrity_preserved']}")
        return

    if args.cmd == "scan":
        catalog = gateway.scanner.scan_backend(gateway.backends[args.backend], sample_limit=args.sample_limit)
        print_table(
            ["column", "tag", "hint", "pattern"],
            [
                [
                    f"{c['table']}.{c['column']}",
                    c["sensitivity_tag"],
                    c.get("column_hint") or "—",
                    c.get("pattern_id") or "—",
                ]
                for c in catalog
            ],
        )
        print(f"\n{len(catalog)} columns across {len({c['table'] for c in catalog})} tables")
        return

    if args.cmd == "query":
        caller = gateway.auth.authenticate(api_key=ROLE_TO_KEY[args.role])
        res = gateway.execute_query(caller=caller, sql=args.sql, backend_name=args.backend, purpose=args.purpose).to_dict()
        print(json.dumps(res, indent=2, ensure_ascii=False) if args.json else "", end="")
        if not args.json:
            print_query(res)
        return

    if args.cmd == "compare":
        callers = [gateway.auth.authenticate(api_key=ROLE_TO_KEY[r]) for r in ROLES]
        result = gateway.compare_roles(callers=callers, sql=args.sql, backend_name=args.backend)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        rows = []
        for col in result["results"]["Admin"]["columns"]:
            row = [col]
            for role in ROLES:
                role_result = result["results"][role]
                row.append(", ".join(str(r.get(col)) for r in role_result["rows"]))
            rows.append(row)
        print_table(["column", *ROLES], rows)
        print(f"\nintegrity_preserved={result['integrity_preserved']}")
        return

    if args.cmd == "audit":
        ok, count = gateway.audit.verify_chain()
        entries = gateway.audit.read_recent(limit=args.limit)
        print(f"chain_valid={ok} entries_verified={count}\n")
        print_table(
            ["time", "role", "column", "action", "reason", "digest"],
            [
                [e["timestamp"][11:19], e["role"], e["column"], e["action"], e["reason_code"], e["query_digest"][:12]]
                for e in entries
            ],
        )
        return

    if args.cmd == "integrity":
        for backend_name, backend in gateway.backends.items():
            print(f"\n[{backend_name}]")
            print_table(
                ["table", "rows", "sha256"],
                [[t, str(v["row_count"]), v["sha256"][:16]] for t, v in backend.table_integrity_snapshot().items()],
            )
        return

    if args.cmd == "copilot":
        caller = gateway.auth.authenticate(api_key=ROLE_TO_KEY[args.role])
        res = GatewayCopilot(gateway).ask(
            invoker=caller,
            question=args.question,
            backend_name=args.backend,
            auto_heal=not args.no_auto_heal,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    if args.cmd == "twist":
        twist_copilot = PolicyTwistCopilot(gateway)
        proposal = twist_copilot.propose(args.instruction)
        if not args.apply:
            print(json.dumps(proposal, indent=2))
            return
        diff = proposal["diff"]
        applied = twist_copilot.apply(
            role=diff["role"],
            column=diff["column"],
            action=diff["action"],
            approved=True,
            confirm_weaken=args.confirm_weaken,
        )
        print(json.dumps({"proposal": proposal, "applied": applied}, indent=2))
        return

    if args.cmd == "report":
        for name, path in write_reports(args.out, gateway, backend_name="sqlite", junit_path=args.junit).items():
            print(f"{name:<10} {path}")
        return


if __name__ == "__main__":
    main()
