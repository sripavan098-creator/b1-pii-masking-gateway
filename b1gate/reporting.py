"""Generate the submission report pack from live code paths (no hand-written numbers).

``python cli.py report`` writes:

    reports/TEST_REPORT.md           pytest summary parsed from reports/pytest-junit.xml
    reports/SECURITY_VERIFICATION.md every self-test check with expected vs actual
    reports/DATA_PROFILE.md          per-table row counts and the 120-column sensitivity catalog
    reports/selftest.json            machine-readable self-test output
"""

from __future__ import annotations

import json
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .gateway import B1Gateway
from .selftest import run_selftest

TABLE_ORDER = (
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


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    return "\n".join(lines)


def read_junit(junit_path: Path) -> dict[str, Any]:
    if not junit_path.exists():
        return {"available": False}
    root = ElementTree.parse(junit_path).getroot()  # nosec B314 - our own pytest output
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    totals = Counter()
    cases: list[dict[str, Any]] = []
    for suite in suites:
        for case in suite.iter("testcase"):
            outcome = "passed"
            if case.find("failure") is not None:
                outcome = "failed"
            elif case.find("error") is not None:
                outcome = "error"
            elif case.find("skipped") is not None:
                outcome = "skipped"
            totals[outcome] += 1
            cases.append(
                {
                    "class": case.get("classname", ""),
                    "name": case.get("name", ""),
                    "time": float(case.get("time", 0) or 0),
                    "outcome": outcome,
                }
            )
    totals["total"] = len(cases)
    totals["time"] = round(sum(c["time"] for c in cases), 3)
    return {"available": True, "totals": dict(totals), "cases": cases}


def _read_coverage(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        totals = json.loads(path.read_text(encoding="utf-8"))["totals"]
    except (json.JSONDecodeError, KeyError):
        return None
    return totals


def write_test_report(path: Path, junit_path: Path) -> dict[str, Any]:
    junit = read_junit(junit_path)
    lines = [
        "# Test report",
        "",
        f"Generated: {_now()}",
        "",
        "## Environment",
        "",
        _table(
            ["Item", "Value"],
            [
                ["Python", sys.version.split()[0]],
                ["Platform", platform.platform()],
                ["sqlglot", _version("sqlglot")],
                ["fastapi", _version("fastapi")],
            ],
        ),
        "",
        "## Result",
        "",
    ]
    if not junit["available"]:
        lines += [
            f"No JUnit XML found at `{junit_path.name}`.",
            "",
            "Run `./scripts/run_reports.sh` (or `make report`) to execute pytest and regenerate this file.",
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"available": False}

    totals = junit["totals"]
    lines += [
        _table(
            ["Total", "Passed", "Failed", "Errors", "Skipped", "Duration (s)"],
            [[totals.get("total", 0), totals.get("passed", 0), totals.get("failed", 0),
              totals.get("error", 0), totals.get("skipped", 0), totals.get("time", 0)]],
        ),
        "",
        "## Per test file",
        "",
    ]
    by_file: dict[str, Counter] = {}
    for case in junit["cases"]:
        parts = case["class"].split(".")
        module = ".".join(parts[:2]) if len(parts) > 1 else parts[0]
        by_file.setdefault(module, Counter())[case["outcome"]] += 1
    lines.append(
        _table(
            ["Test module", "Passed", "Failed", "Skipped"],
            [
                [module, counts.get("passed", 0), counts.get("failed", 0) + counts.get("error", 0), counts.get("skipped", 0)]
                for module, counts in sorted(by_file.items())
            ],
        )
    )
    coverage = _read_coverage(path.parent / "coverage.json")
    if coverage:
        lines += [
            "",
            "## Line coverage",
            "",
            _table(
                ["Scope", "Lines", "Covered", "Percent"],
                [
                    [
                        "`b1gate`",
                        coverage["num_statements"],
                        coverage["covered_lines"],
                        f"{coverage['percent_covered']:.1f}%",
                    ]
                ],
            ),
            "",
            "`tests/test_postgres_bootstrap.py` skips without `B1_PG_DSN`, so a local run is a",
            "little lower than the CI run, which starts a real `postgres:16` service.",
        ]

    skipped = [c for c in junit["cases"] if c["outcome"] == "skipped"]
    if skipped:
        lines += ["", "## Skipped tests and why", ""]
        lines += [f"- `{c['class']}::{c['name']}` — requires an external Postgres/MySQL DSN (see README)." for c in skipped]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return junit


def write_security_report(path: Path, selftest: dict[str, Any]) -> None:
    rows = [
        [f"`{c['name']}`", c["expected"], c["actual"], "PASS" if c["passed"] else "FAIL"]
        for c in selftest["checks"]
    ]
    lines = [
        "# Security verification",
        "",
        f"Generated: {selftest['generated_at']} · backend `{selftest['backend']}`",
        "",
        f"**{selftest['passed']} of {len(selftest['checks'])} checks passed.** Every row below is produced by",
        "executing the real gateway, not by asserting on mocks.",
        "",
        _table(["Check", "Expected", "Observed", "Result"], rows),
        "",
        "## Reproduce",
        "",
        "```bash",
        "python cli.py selftest",
        "```",
        "",
        "## What the guard rejects",
        "",
        "- `FILTER_PROBE_BLOCKED` — a predicate compares a masked column with a literal. This covers",
        "  `WHERE`, `HAVING` and `JOIN … ON`, every comparison operator (`=`, `>`, `<`, `BETWEEN`,",
        "  `LIKE`, `GLOB`, `IN`) and function-wrapped columns such as `substr(mob_no, 1, 3)`.",
        "  Predicates without literals (`IS NULL`, joins on a hashed key) remain usable.",
        "- `NON_SELECT_BLOCKED` — anything that is not a single read-only `SELECT`/`UNION`.",
        "- `METADATA_PROBE_BLOCKED` — `sqlite_master`, `PRAGMA`, `information_schema`, `pg_catalog`.",
        "- `SQL_STACKED_BLOCKED` — multiple statements.",
        "- `UNAPPROVED_TABLE_BLOCKED` — tables outside the official nine.",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_data_profile(path: Path, gateway: B1Gateway, backend_name: str) -> None:
    backend = gateway.backends[backend_name]
    snapshot = backend.table_integrity_snapshot()
    catalog = gateway.scanner.scan_backend(backend)
    tag_counts = Counter(c["sensitivity_tag"] for c in catalog)
    rows = [
        [f"`{t}`", snapshot.get(t, {}).get("row_count", 0), str(snapshot.get(t, {}).get("sha256", ""))[:12]]
        for t in TABLE_ORDER
        if t in snapshot
    ]
    total_rows = sum(int(r[1]) for r in rows)
    catalog_rows = [
        [f"`{c['table']}.{c['column']}`", c["sensitivity_tag"], c.get("column_hint") or "—", c.get("pattern_id") or "—"]
        for c in catalog
    ]
    lines = [
        "# Data profile",
        "",
        f"Generated: {_now()} · backend `{backend_name}`",
        "",
        f"{len(rows)} tables · {total_rows} rows · {len(catalog)} columns auto-tagged.",
        "",
        "## Tables",
        "",
        _table(["Table", "Rows", "SHA-256 (prefix)"], rows),
        "",
        "## Sensitivity tags",
        "",
        _table(["Tag", "Columns"], [[tag, count] for tag, count in sorted(tag_counts.items())]),
        "",
        "## Column catalog",
        "",
        _table(["Column", "Tag", "Hint", "Pattern"], catalog_rows),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_reports(
    out_dir: Path,
    gateway: B1Gateway,
    backend_name: str = "sqlite",
    junit_path: Path | None = None,
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    junit_path = junit_path or out_dir / "pytest-junit.xml"

    selftest = run_selftest(gateway, backend_name=backend_name)
    (out_dir / "selftest.json").write_text(json.dumps(selftest, indent=2) + "\n", encoding="utf-8")

    paths = {
        "selftest": out_dir / "selftest.json",
        "tests": out_dir / "TEST_REPORT.md",
        "security": out_dir / "SECURITY_VERIFICATION.md",
        "data": out_dir / "DATA_PROFILE.md",
    }
    write_test_report(paths["tests"], junit_path)
    write_security_report(paths["security"], selftest)
    write_data_profile(paths["data"], gateway, backend_name)
    return paths


def _version(module: str) -> str:
    try:
        return __import__(module).__version__
    except Exception:
        return "unknown"


def main() -> None:
    from .app import gateway as app_gateway

    backend = next(iter(app_gateway.backends))
    paths = write_reports(Path("reports"), app_gateway, backend_name=backend)
    for name, path in paths.items():
        print(f"{name:<10} {path}")


if __name__ == "__main__":
    main()
