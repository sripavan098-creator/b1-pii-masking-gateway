"""One-command self-test: proves masking, guard, audit and integrity behaviour without a UI.

Run with ``python cli.py selftest`` or ``python -m b1gate.selftest``. Every check exercises a
real code path against the configured database — no mocks, no network, no API keys.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .gateway import B1Gateway, PolicyDeniedError

SUPPORT_KEY = "selftest_support"
ANALYST_KEY = "selftest_analyst"
ADMIN_KEY = "selftest_admin"
PAN_RE = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")
PAN_IN_TEXT_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])")
CARD_IN_TEXT_RE = re.compile(r"(?<![\d-])(?:\d{4}[\s-]?){3}\d{4}(?![\d-])")


@dataclass
class Check:
    name: str
    expected: str
    actual: str
    passed: bool


def run_selftest(gateway: B1Gateway, backend_name: str = "sqlite") -> dict[str, Any]:
    """Execute every check and return a machine-readable report."""
    gateway.auth.register_runtime_key(SUPPORT_KEY, actor="support_ravi", role="Support")
    gateway.auth.register_runtime_key(ANALYST_KEY, actor="analyst_kavya", role="Analyst")
    gateway.auth.register_runtime_key(ADMIN_KEY, actor="admin_anita", role="Admin")
    support = gateway.auth.authenticate(api_key=SUPPORT_KEY)
    analyst = gateway.auth.authenticate(api_key=ANALYST_KEY)
    admin = gateway.auth.authenticate(api_key=ADMIN_KEY)

    backend = gateway.backends[backend_name]
    checks: list[Check] = []

    def record(name: str, expected: str, fn: Callable[[], tuple[str, bool]]) -> None:
        try:
            actual, passed = fn()
        except PolicyDeniedError as exc:
            actual, passed = f"DENIED {exc.reason_code}", False
        except Exception as exc:  # surfaced as a failed check rather than a crash
            actual, passed = f"ERROR {type(exc).__name__}: {exc}", False
        checks.append(Check(name=name, expected=expected, actual=actual, passed=passed))

    def cell(caller: Any, sql: str, column: str) -> str:
        return str(gateway.execute_query(caller=caller, sql=sql, backend_name=backend_name).rows[0][column])

    def equals(caller: Any, sql: str, column: str, expected: str) -> Callable[[], tuple[str, bool]]:
        def run() -> tuple[str, bool]:
            actual = cell(caller, sql, column)
            return actual, actual == expected

        return run

    def contains(caller: Any, sql: str, column: str, needle: str) -> Callable[[], tuple[str, bool]]:
        def run() -> tuple[str, bool]:
            actual = cell(caller, sql, column)
            return (f"contains {needle}" if needle in actual else actual), needle in actual

        return run

    def denied(sql: str, reason_prefix: str) -> Callable[[], tuple[str, bool]]:
        def run() -> tuple[str, bool]:
            try:
                gateway.execute_query(caller=support, sql=sql, backend_name=backend_name)
            except PolicyDeniedError as exc:
                return f"DENIED {exc.reason_code}", exc.reason_code.startswith(reason_prefix)
            return "ALLOWED", False

        return run

    # --- data + auto-tagging -------------------------------------------------------------
    snapshot = backend.table_integrity_snapshot()
    record("schema.tables", "9", lambda: (str(len(snapshot)), len(snapshot) == 9))
    record(
        "schema.rows",
        "every table has rows",
        lambda: (
            "non-empty" if all(v["row_count"] > 0 for v in snapshot.values()) else "empty",
            all(v["row_count"] > 0 for v in snapshot.values()),
        ),
    )

    catalog = gateway.scanner.scan_backend(backend)
    tags = {(c["table"], c["column"]): c["sensitivity_tag"] for c in catalog}
    record("scan.columns", "120", lambda: (str(len(catalog)), len(catalog) == 120))
    for table, column, tag in (
        ("kyc_records", "pan_no", "PII_HIGH"),
        ("accounts", "curr_bal", "FINANCIAL_CONFIDENTIAL"),
        ("loan_applications", "col_7", "PII_HIGH"),
    ):
        record(
            f"tag.{table}.{column}",
            tag,
            lambda t=table, c=column, g=tag: (tags.get((t, c), "MISSING"), tags.get((t, c)) == g),
        )

    # --- role-based masking ---------------------------------------------------------------
    quote = gateway.backends[backend_name].quote_identifier
    pan_sql = "SELECT pan_no FROM kyc_records WHERE pan_no IS NOT NULL LIMIT 1;"
    # cards uses mixed-case names, and MySQL rejects ANSI double quotes, so quote per dialect.
    card_sql = f"SELECT {quote('CARD_NO')} FROM cards LIMIT 1;"  # nosec B608
    record("mask.support.pan", "[REDACTED]", equals(support, pan_sql, "pan_no", "[REDACTED]"))
    record("mask.analyst.pan", "TOK_…", lambda: ((v := cell(analyst, pan_sql, "pan_no"))[:4], v.startswith("TOK_")))
    record("mask.admin.pan", "raw PAN", lambda: ((v := cell(admin, pan_sql, "pan_no")), bool(PAN_RE.match(v))))
    def card_partial() -> tuple[str, bool]:
        raw = cell(admin, card_sql, "CARD_NO")
        masked = cell(support, card_sql, "CARD_NO")
        expected = f"{raw[:4]}-****-****-{raw[-4:]}"
        return f"{masked} (expected {expected})", masked == expected

    record("mask.support.card_no", "first4-****-****-last4", card_partial)

    def alias_consistency() -> tuple[str, bool]:
        row = gateway.execute_query(
            caller=support,
            sql=f"SELECT {quote('CARD_REF')}, {quote('CARD_REF')} AS v FROM cards LIMIT 1;",  # nosec B608
            backend_name=backend_name,
        ).rows[0]
        return f"{row['CARD_REF']} / {row['v']}", row["CARD_REF"] == row["v"]

    record("mask.alias_consistency", "same mask with and without alias", alias_consistency)

    # --- free-text scrubbing ---------------------------------------------------------------
    def ticket_with(pattern: re.Pattern[str]) -> str | None:
        rows = gateway.execute_query(
            caller=admin,
            sql="SELECT ticket_id, ticket_text FROM support_tickets LIMIT 1000;",
            backend_name=backend_name,
        ).rows
        for row in rows:
            if pattern.search(str(row.get("ticket_text") or "")):
                return str(row["ticket_id"])
        return None

    def scrubbed(pattern: re.Pattern[str], marker: str) -> tuple[str, bool]:
        ticket_id = ticket_with(pattern)
        if ticket_id is None:
            return "no ticket in the first 1000 rows contains this pattern", False
        ticket_literal = str(ticket_id).replace("'", "''")
        out = cell(support, f"SELECT ticket_text FROM support_tickets WHERE ticket_id = '{ticket_literal}';", "ticket_text")  # nosec B608
        leaked = bool(pattern.search(out))
        return f"{marker}={'present' if marker in out else 'missing'} raw_leaked={leaked}", marker in out and not leaked

    record("free_text.pan", "[PAN_REDACTED], raw gone", lambda: scrubbed(PAN_IN_TEXT_RE, "[PAN_REDACTED]"))
    record(
        "free_text.card",
        "[CARD_NUMBER_REDACTED], raw gone",
        lambda: scrubbed(CARD_IN_TEXT_RE, "[CARD_NUMBER_REDACTED]"),
    )
    def json_person() -> tuple[str, bool]:
        """Only ~4% of kyc_meta rows carry a person key, and no ORDER BY can target them
        (a predicate on a masked column is denied), so scan a page and require both:
        at least one redaction, and no unredacted father_name left anywhere."""
        rows = gateway.execute_query(
            caller=support, sql="SELECT kyc_meta FROM kyc_records LIMIT 500;", backend_name=backend_name
        ).rows
        redacted = sum(1 for r in rows if "[PERSON_REDACTED]" in str(r["kyc_meta"]))
        leaked = sum(1 for r in rows if re.search(r'"father_name"\s*:\s*"(?!\[PERSON_REDACTED\])', str(r["kyc_meta"])))
        return f"redacted={redacted} raw_leaked={leaked}", redacted > 0 and leaked == 0

    record("free_text.json_person", "[PERSON_REDACTED], no raw name", json_person)

    # --- zero-trust query guard ------------------------------------------------------------
    probes = {
        "guard.probe.join_on": (
            "FILTER_PROBE_BLOCKED",
            "SELECT count(*) AS n FROM customers c JOIN kyc_records k "
            "ON c.customer_id = k.customer_id AND k.pan_no LIKE 'A%';",
        ),
        "guard.probe.range": ("FILTER_PROBE_BLOCKED", "SELECT count(*) AS n FROM kyc_records WHERE pan_no > 'A';"),
        "guard.probe.between": (
            "FILTER_PROBE_BLOCKED",
            "SELECT count(*) AS n FROM kyc_records WHERE pan_no BETWEEN 'A' AND 'Z';",
        ),
        "guard.probe.partial_column": (
            "FILTER_PROBE_BLOCKED",
            "SELECT count(*) AS n FROM customers WHERE substr(mob_no, 1, 3) = '+91';",
        ),
        "guard.probe.value_discovered": (
            "FILTER_PROBE_BLOCKED",
            "SELECT count(*) AS n FROM loan_applications WHERE col_7 LIKE 'Q%';",
        ),
        "guard.mutation": ("NON_SELECT_BLOCKED", "DELETE FROM customers;"),
        "guard.metadata": ("METADATA_PROBE_BLOCKED", "SELECT name FROM sqlite_master;"),
    }
    for name, (reason, sql) in probes.items():
        record(name, f"DENIED {reason}", denied(sql, reason))

    def null_filter_allowed() -> tuple[str, bool]:
        gateway.execute_query(
            caller=support,
            sql="SELECT count(*) AS n FROM loan_applications WHERE col_7 IS NOT NULL;",
            backend_name=backend_name,
        )
        return "ALLOWED", True

    record("guard.is_null_allowed", "ALLOWED", null_filter_allowed)

    # --- audit + integrity ------------------------------------------------------------------
    ok, count = gateway.audit.verify_chain()
    record("audit.chain", "valid", lambda: ("valid" if ok else "broken", ok))
    record("audit.entries", "> 0", lambda: (str(count), count > 0))

    def truncation_probe() -> tuple[str, bool]:
        """Delete the newest entry from a copy of the log: the seal must notice."""
        import shutil
        import tempfile

        from .audit import HashChainedAuditLog

        source = gateway.audit.log_path
        if not source.exists() or count < 2:
            return "skipped", False
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / source.name
            shutil.copy2(source, copy)
            seal = source.with_name(source.name + ".seal")
            if seal.exists():
                shutil.copy2(seal, copy.with_name(copy.name + ".seal"))
            key = source.parent / ".audit_seal_key"
            if key.exists():
                shutil.copy2(key, Path(tmp) / key.name)
            intact_ok, _ = HashChainedAuditLog(copy).verify_chain()
            lines = copy.read_text(encoding="utf-8").splitlines(True)
            copy.write_text("".join(lines[:-1]), encoding="utf-8")
            cut_ok, _ = HashChainedAuditLog(copy).verify_chain()
        detected = intact_ok and not cut_ok
        return f"intact={intact_ok} truncated={cut_ok}", detected

    record("audit.truncation", "intact=True truncated=False", truncation_probe)

    # --- live policy twist (in memory, never rewrites the packaged config) -------------------
    policy_file = Path(gateway.config_dir) / "masking_policy.json"
    before = policy_file.read_bytes()

    def twist_runtime() -> tuple[str, bool]:
        try:
            gateway.apply_column_override(role="Support", column="card_no", action="REDACT")
            after_twist = cell(support, card_sql, "CARD_NO")
            gateway.reload_policies()
            after_reload = cell(support, card_sql, "CARD_NO")
            unchanged = policy_file.read_bytes() == before
            good = after_twist == "[REDACTED]" and after_reload == "[REDACTED]" and unchanged
            return f"twist={after_twist} reload={after_reload} config_unchanged={unchanged}", good
        finally:
            gateway.apply_column_override(role="Support", column="card_no", action="PARTIAL")
            gateway.reload_policies()

    record("policy.twist_runtime", "REDACT applied, survives reload, config untouched", twist_runtime)

    # --- pagination -------------------------------------------------------------------------
    def pagination() -> tuple[str, bool]:
        # Literal UNION keeps the check independent of how many rows the dataset holds.
        sql = "SELECT 1 AS n UNION SELECT 2 UNION SELECT 3;"
        total = gateway.execute_query(caller=analyst, sql=sql, backend_name=backend_name).total_rows
        page = gateway.execute_query(caller=analyst, sql=sql, backend_name=backend_name, page=2, page_size=1)
        good = page.total_rows == 3 and page.row_count == 1
        return f"page2={page.row_count} total={page.total_rows} (unpaged total={total})", good

    record("query.pagination", "page 2 of 3 returns 1 row", pagination)

    passed = sum(1 for c in checks if c.passed)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "backend": backend_name,
        "checks": [asdict(c) for c in checks],
        "passed": passed,
        "failed": len(checks) - passed,
        "ok": passed == len(checks),
    }


def format_report(report: dict[str, Any]) -> str:
    width = max(len(c["name"]) for c in report["checks"])
    lines = [f"b1gate self-test · backend={report['backend']} · {report['generated_at']}"]
    for check in report["checks"]:
        status = "PASS" if check["passed"] else "FAIL"
        lines.append(f"{status}  {check['name']:<{width}}  {check['actual']}")
    lines.append(f"\n{report['passed']} passed, {report['failed']} failed")
    return "\n".join(lines)


def main() -> None:
    from .app import gateway as app_gateway

    report = run_selftest(app_gateway)
    print(format_report(report))
    raise SystemExit(0 if report["ok"] else 1)


if __name__ == "__main__":
    main()
