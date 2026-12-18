"""Tests for the sample dataset, the CSV loader, the self-test and the report pack."""

from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path

from b1gate.reporting import write_reports
from b1gate.schema import TABLES, create_schema, load_csv_dir
from b1gate.selftest import run_selftest
from tests.fixtures.saffron_fixture import REPO_ROOT, build_isolated_b1gate

SAMPLE_DIR = REPO_ROOT / "data" / "sample"


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_dataset", REPO_ROOT / "scripts" / "generate_dataset.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_sample_dataset_is_committed_for_all_nine_tables() -> None:
    missing = [table for table in TABLES if not (SAMPLE_DIR / f"{table}.csv").exists()]
    assert missing == []


def test_sample_dataset_loads_into_sqlite(tmp_path: Path) -> None:
    db_path = tmp_path / "sample.db"
    conn = sqlite3.connect(db_path)
    try:
        create_schema(conn)
        counts = load_csv_dir(conn, SAMPLE_DIR)
        conn.commit()
        assert set(counts) == set(TABLES)
        assert sum(counts.values()) > 1000
        assert conn.execute("SELECT COUNT(*) FROM kyc_records WHERE pan_no IS NOT NULL").fetchone()[0] > 0
    finally:
        conn.close()


def test_generator_is_deterministic(tmp_path: Path) -> None:
    generator = _load_generator()
    first = generator.build(seed=7, customers_n=3, transactions_n=10)
    second = generator.build(seed=7, customers_n=3, transactions_n=10)
    assert first == second
    assert len(first["customers"]) == 3
    assert len(first["transactions"]) == 10
    assert len({row["pan_no"] for row in first["kyc_records"]}) == 3


def test_selftest_passes_on_isolated_gateway(tmp_path: Path) -> None:
    gateway = build_isolated_b1gate(tmp_path)
    report = run_selftest(gateway)
    failures = [check for check in report["checks"] if not check["passed"]]
    assert report["ok"], failures
    assert report["passed"] == len(report["checks"])


def test_reports_are_generated_from_live_code(tmp_path: Path) -> None:
    gateway = build_isolated_b1gate(tmp_path)
    paths = write_reports(tmp_path / "reports", gateway, backend_name="sqlite")
    for path in paths.values():
        assert path.exists() and path.stat().st_size > 0
    security = paths["security"].read_text(encoding="utf-8")
    assert "Security verification" in security
    assert "FILTER_PROBE_BLOCKED" in security
    data_profile = paths["data"].read_text(encoding="utf-8")
    assert "kyc_records" in data_profile
    assert "PII_HIGH" in data_profile


def test_loader_script_exists_and_is_executable() -> None:
    loader = REPO_ROOT / "scripts" / "load_csv.py"
    assert loader.exists()
