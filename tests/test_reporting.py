"""The report pack must be generated from live data and must never echo a raw value."""

from __future__ import annotations

from pathlib import Path

import pytest

from b1gate.gateway import B1Gateway
from b1gate.reporting import (
    read_junit,
    write_data_profile,
    write_security_report,
    write_test_report,
)
from tests.fixtures.saffron_fixture import build_isolated_b1gate

JUNIT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="pytest" tests="3" failures="0" errors="0" skipped="1" time="0.42">
  <testcase classname="tests.test_a" name="test_one" time="0.1"/>
  <testcase classname="tests.test_a" name="test_two" time="0.2"/>
  <testcase classname="tests.test_a" name="test_three" time="0.0"><skipped message="needs B1_PG_DSN"/></testcase>
</testsuite></testsuites>
"""


@pytest.fixture()
def gw(tmp_path: Path) -> B1Gateway:
    return build_isolated_b1gate(tmp_path)


def test_junit_is_parsed_into_counts(tmp_path: Path) -> None:
    junit = tmp_path / "junit.xml"
    junit.write_text(JUNIT, encoding="utf-8")

    summary = read_junit(junit)
    assert summary["available"] is True
    assert summary["totals"]["passed"] == 2
    assert summary["totals"]["skipped"] == 1
    assert summary["totals"].get("failed", 0) == 0
    assert summary["totals"]["total"] == 3


def test_test_report_states_the_real_counts(tmp_path: Path) -> None:
    junit = tmp_path / "junit.xml"
    junit.write_text(JUNIT, encoding="utf-8")
    out = tmp_path / "TEST_REPORT.md"

    summary = write_test_report(out, junit)
    text = out.read_text(encoding="utf-8")
    assert summary["totals"]["passed"] == 2
    assert "| 3 | 2 | 0 | 0 | 1 |" in text
    assert "tests.test_a" in text
    assert "requires an external Postgres/MySQL DSN" in text


def test_security_report_lists_every_selftest_check(tmp_path: Path) -> None:
    out = tmp_path / "SECURITY_VERIFICATION.md"
    selftest = {
        "generated_at": "2026-12-18T00:00:00+00:00",
        "backend": "sqlite",
        "passed": 2,
        "checks": [
            {"name": "mask.partial", "passed": True, "expected": "4111-****-****-4242", "actual": "4111-****-****-4242"},
            {"name": "guard.probe", "passed": True, "expected": "403", "actual": "FILTER_PROBE_BLOCKED"},
        ],
    }

    write_security_report(out, selftest)
    text = out.read_text(encoding="utf-8")
    assert "mask.partial" in text and "guard.probe" in text
    assert "PASS" in text


def test_data_profile_counts_rows_without_echoing_values(tmp_path: Path, gw: B1Gateway) -> None:
    out = tmp_path / "DATA_PROFILE.md"
    write_data_profile(out, gw, "sqlite")
    text = out.read_text(encoding="utf-8")

    assert "9 tables · 9 rows · 120 columns auto-tagged" in text
    assert "`cards.card_no`" in text
    assert "PII_HIGH" in text
    for raw in ("4111-1111-1111-4242", "ABCDE0000F", "1234 5678 9012", "912-45-6789", "Aarav Sharma"):
        assert raw not in text, raw
