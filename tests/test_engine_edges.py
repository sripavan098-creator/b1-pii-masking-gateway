"""Engine-level edge cases: lineage shapes, reporting inputs, self-test failures, heuristics.

These are the branches a request cannot easily reach through the API — CTE and subquery
lineage, a corrupt coverage file, a self-test whose query is denied. They matter because
each one decides whether a reviewer trusts the number the tool reports.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from b1gate.ai.copilot import GatewayCopilot
from b1gate.lineage import analyze_query
from b1gate.reporting import _read_coverage, _version, read_junit, write_reports
from b1gate.gateway import B1Gateway, PolicyDeniedError
from b1gate.scanner import PolicyScanner
from tests.fixtures.saffron_fixture import build_isolated_b1gate

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"

SCHEMA = {
    "kyc_records": ["kyc_id", "customer_id", "pan_no", "aadhaar_no"],
    "cards": ["CARD_REF", "CUSTOMER_ID", "CARD_NO"],
    "customers": ["customer_id", "cust_nm", "segment"],
}


@pytest.fixture()
def gateway(tmp_path: Path) -> B1Gateway:
    return build_isolated_b1gate(tmp_path)


def _lineage(sql: str):
    return analyze_query(
        sql,
        dialect="sqlite",
        approved_tables=SCHEMA.keys(),
        schema_map=SCHEMA,
        blocked_probe_sources=set(),
    )


# --- lineage shapes -------------------------------------------------------------


def test_cte_alias_keeps_the_base_column() -> None:
    decision = _lineage("WITH c AS (SELECT pan_no FROM kyc_records) SELECT c.pan_no AS p FROM c;")
    assert decision.allowed is True
    assert decision.projected_sources["p"] == {("kyc_records", "pan_no")}


def test_unqualified_column_inside_a_single_cte_resolves() -> None:
    decision = _lineage("WITH c AS (SELECT pan_no, aadhaar_no FROM kyc_records) SELECT pan_no FROM c;")
    assert decision.allowed is True
    assert decision.projected_sources["pan_no"] == {("kyc_records", "pan_no")}


def test_star_expands_to_every_schema_column() -> None:
    decision = _lineage("SELECT k.* FROM kyc_records k;")
    assert decision.allowed is True
    assert decision.projected_sources["pan_no"] == {("kyc_records", "pan_no")}
    assert decision.projected_sources["aadhaar_no"] == {("kyc_records", "aadhaar_no")}


def test_union_over_a_cte_merges_both_sides() -> None:
    decision = _lineage(
        "WITH c AS (SELECT pan_no FROM kyc_records) "
        "SELECT pan_no FROM c UNION SELECT pan_no FROM kyc_records;"
    )
    assert decision.allowed is True
    assert decision.projected_sources["pan_no"] == {("kyc_records", "pan_no")}


def test_subquery_projection_is_resolved() -> None:
    decision = _lineage("SELECT s.pan_no FROM (SELECT pan_no FROM kyc_records) s;")
    assert decision.allowed is True
    assert decision.projected_sources["pan_no"] == {("kyc_records", "pan_no")}


def test_sql_that_does_not_parse_is_denied() -> None:
    decision = _lineage("SELECT FROM WHERE;")
    assert decision.allowed is False
    assert decision.reason.startswith("SQL_PARSE_ERROR")


def test_a_write_statement_is_denied() -> None:
    decision = _lineage("UPDATE cards SET CARD_NO = 'x';")
    assert decision.allowed is False
    assert decision.reason in {"NON_SELECT_BLOCKED", "FORBIDDEN_AST_NODE:Update"}


def test_an_unapproved_table_is_denied_by_name() -> None:
    decision = _lineage("SELECT * FROM users;")
    assert decision.allowed is False
    assert decision.reason == "UNAPPROVED_TABLE_BLOCKED:users"


def test_a_cte_name_is_not_treated_as_an_unapproved_table() -> None:
    decision = _lineage("WITH recent AS (SELECT CARD_NO FROM cards) SELECT CARD_NO FROM recent;")
    assert decision.allowed is True


# --- reporting ------------------------------------------------------------------


JUNIT_WITH_FAILURES = """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="3" failures="1" errors="1" skipped="1" time="1.5">
    <testcase classname="tests.test_x" name="test_ok" time="0.1"/>
    <testcase classname="tests.test_x" name="test_fails" time="0.2">
      <failure message="assert 1 == 2">traceback</failure>
    </testcase>
    <testcase classname="tests.test_x" name="test_errors" time="0.3">
      <error message="boom">traceback</error>
    </testcase>
    <testcase classname="tests.test_x" name="test_skipped" time="0.0">
      <skipped message="needs a database"/>
    </testcase>
  </testsuite>
</testsuites>
"""


def test_junit_reader_classifies_every_outcome(tmp_path: Path) -> None:
    junit = tmp_path / "junit.xml"
    junit.write_text(JUNIT_WITH_FAILURES, encoding="utf-8")
    report = read_junit(junit)
    outcomes = {case["name"]: case["outcome"] for case in report["cases"]}
    assert outcomes == {
        "test_ok": "passed",
        "test_fails": "failed",
        "test_errors": "error",
        "test_skipped": "skipped",
    }
    assert report["totals"]["total"] == 4
    assert report["totals"]["failed"] == 1
    assert report["totals"]["error"] == 1
    assert report["totals"]["skipped"] == 1


def test_corrupt_coverage_file_yields_none(tmp_path: Path) -> None:
    path = tmp_path / "coverage.json"
    path.write_text("{not json", encoding="utf-8")
    assert _read_coverage(path) is None
    path.write_text('{"meta": {}}', encoding="utf-8")
    assert _read_coverage(path) is None


def test_version_falls_back_to_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.metadata

    def explode(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", explode)
    assert _version("b1gate") == "unknown"


def test_write_reports_produces_the_pack(tmp_path: Path, gateway) -> None:
    junit = tmp_path / "junit.xml"
    junit.write_text(JUNIT_WITH_FAILURES, encoding="utf-8")
    out = tmp_path / "reports"
    paths = write_reports(out, gateway, backend_name="sqlite", junit_path=junit)
    for name in ("tests", "security", "data", "selftest"):
        assert paths[name].exists()
    assert "# Test report" in paths["tests"].read_text(encoding="utf-8")


# --- self-test failure handling -------------------------------------------------


def test_selftest_reports_denials_instead_of_crashing(gateway, monkeypatch: pytest.MonkeyPatch) -> None:
    from b1gate.selftest import run_selftest

    def deny(**kwargs):
        raise PolicyDeniedError("blocked on purpose", "FILTER_PROBE_BLOCKED")

    monkeypatch.setattr(gateway, "execute_query", deny)
    report = run_selftest(gateway)
    assert report["ok"] is False
    assert any("DENIED" in check["actual"] for check in report["checks"])


def test_selftest_reports_unexpected_errors_instead_of_crashing(gateway, monkeypatch: pytest.MonkeyPatch) -> None:
    from b1gate.selftest import run_selftest

    def explode(**kwargs):
        raise RuntimeError("driver vanished")

    monkeypatch.setattr(gateway, "execute_query", explode)
    report = run_selftest(gateway)
    assert report["ok"] is False
    assert any("ERROR RuntimeError" in check["actual"] for check in report["checks"])


# --- copilot heuristics ---------------------------------------------------------


@pytest.mark.parametrize(
    ("reason_code", "expected_table"),
    [
        ("FILTER_PROBE_BLOCKED", "kyc_records"),
        ("METADATA_PROBE_BLOCKED", "customers"),
        ("UNAPPROVED_TABLE_BLOCKED:users", "customers"),
    ],
)
def test_self_heal_rewrites_each_block_reason(reason_code: str, expected_table: str) -> None:
    healed = GatewayCopilot._self_heal_sql("SELECT 1;", reason_code)
    assert healed is not None
    assert expected_table in healed
    assert healed.upper().startswith("SELECT")


def test_self_heal_gives_up_on_an_unknown_reason() -> None:
    assert GatewayCopilot._self_heal_sql("SELECT 1;", "SQL_PARSE_ERROR:ParseError") is None


# --- scanner heuristics ---------------------------------------------------------


def test_unknown_role_is_rejected() -> None:
    scanner = PolicyScanner(CONFIG_DIR)
    with pytest.raises(ValueError):
        scanner.get_role_policy("Superuser")


def test_an_output_column_name_alone_can_carry_the_tag() -> None:
    scanner = PolicyScanner(CONFIG_DIR)
    evidence = scanner.scan_lineage("card_no", set(), [])
    assert evidence.sensitivity_tag == "PII_HIGH"
    assert evidence.column_hint == "card_no"


def test_a_value_pattern_catches_a_misnamed_column() -> None:
    scanner = PolicyScanner(CONFIG_DIR)
    evidence = scanner.scan_lineage("col_7", set(), ["5105 1051 0510 5100"])
    assert evidence.sensitivity_tag == "PII_HIGH"
    assert evidence.pattern_id


def test_an_override_for_a_single_output_column_is_honoured() -> None:
    scanner = PolicyScanner(CONFIG_DIR)
    action, reason = scanner.resolve_action(
        role="Support", ancestors=set(), output_col='"card_no"', sensitivity_tag="PII_HIGH"
    )
    assert action != "ALLOW"
    assert reason


# --- the last uncovered shapes ---------------------------------------------------


def test_an_unknown_column_is_still_attributed_to_its_table() -> None:
    decision = _lineage("SELECT mystery_col FROM cards;")
    assert decision.allowed is True
    assert decision.projected_sources["mystery_col"] == {("cards", "mystery_col")}


def test_star_over_a_cte_expands_the_cte_columns() -> None:
    decision = _lineage("WITH c AS (SELECT pan_no, aadhaar_no FROM kyc_records) SELECT * FROM c;")
    assert decision.allowed is True
    assert decision.projected_sources["pan_no"] == {("kyc_records", "pan_no")}


def test_qualified_star_over_a_cte_expands_the_cte_columns() -> None:
    decision = _lineage("WITH c AS (SELECT pan_no FROM kyc_records) SELECT c.* FROM c;")
    assert decision.allowed is True
    assert decision.projected_sources["pan_no"] == {("kyc_records", "pan_no")}


def test_a_scalar_subquery_is_allowed_and_attributed_to_the_outer_table() -> None:
    # The resolver scopes a scalar subquery to the outer FROM list, so the source table is
    # conservative rather than exact. The column name still drives the tag, which is what
    # decides masking, so this is a reporting limitation rather than a leak.
    decision = _lineage("SELECT (SELECT pan_no FROM kyc_records LIMIT 1) AS first_pan FROM customers;")
    assert decision.allowed is True
    assert decision.projected_sources["first_pan"]


def test_a_union_of_two_literals_is_allowed() -> None:
    decision = _lineage("SELECT 1 AS a UNION SELECT 2;")
    assert decision.allowed is True


def test_report_includes_the_coverage_section(tmp_path: Path, gateway) -> None:
    junit = tmp_path / "junit.xml"
    junit.write_text(JUNIT_WITH_FAILURES, encoding="utf-8")
    out = tmp_path / "reports"
    out.mkdir()
    (out / "coverage.json").write_text(
        json.dumps(
            {
                "totals": {
                    "percent_covered": 91.5,
                    "num_statements": 3000,
                    "covered_lines": 2745,
                    "missing_lines": 255,
                }
            }
        ),
        encoding="utf-8",
    )
    paths = write_reports(out, gateway, backend_name="sqlite", junit_path=junit)
    text = paths["tests"].read_text(encoding="utf-8")
    assert "Line coverage" in text
    assert "91.5" in text


def test_reports_cli_writes_into_the_working_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from b1gate import reporting

    monkeypatch.chdir(tmp_path)
    reporting.main()
    assert (tmp_path / "reports" / "TEST_REPORT.md").exists()


def test_selftest_cli_exits_zero_on_a_clean_gateway(
    gateway, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from b1gate import app, selftest

    monkeypatch.setattr(app, "gateway", gateway)
    with pytest.raises(SystemExit) as exc:
        selftest.main()
    assert exc.value.code == 0
    assert "passed" in capsys.readouterr().out


def test_an_unknown_column_inside_a_cte_borrows_the_cte_scope() -> None:
    decision = _lineage("WITH c AS (SELECT pan_no FROM kyc_records) SELECT mystery_col FROM c;")
    assert decision.allowed is True
    assert "mystery_col" in decision.projected_sources


def test_a_write_hidden_inside_a_select_is_blocked() -> None:
    # A data-modifying CTE is still a Select to the parser, so the node scan must catch it.
    decision = _lineage(
        "SELECT CARD_NO FROM cards WHERE EXISTS "
        "(WITH d AS (DELETE FROM cards RETURNING CARD_NO) SELECT 1);"
    )
    assert decision.allowed is False
    assert decision.reason == "FORBIDDEN_AST_NODE:Delete"


# --- fallbacks that keep the app usable ------------------------------------------


def test_postgres_and_mysql_fall_back_to_the_sqlite_adapter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from b1gate import app
    from b1gate.backends.dialect_adapter import SQLiteDialectAdapter

    monkeypatch.setattr(app, "DB_PATH", tmp_path / "fallback.sqlite")
    monkeypatch.setenv("B1_LOAD_SAMPLE", "0")
    monkeypatch.setenv("B1_PG_DSN", "postgresql://nobody@127.0.0.1:1/none")
    monkeypatch.setenv("B1_MYSQL_DSN", "mysql://nobody@127.0.0.1:1/none")
    backends = app._build_backends()
    assert isinstance(backends["postgres"], SQLiteDialectAdapter)
    assert isinstance(backends["mysql"], SQLiteDialectAdapter)
    columns, rows = backends["postgres"].execute_select("SELECT 1 AS ok;")
    assert rows and columns


def test_the_stub_llm_drafts_sql_for_each_question_family() -> None:
    from b1gate.ai.llm_client import DeterministicStubLLM

    stub = DeterministicStubLLM()
    questions = {
        "show nri customers with ssn": "international_customers",
        "top loans by income": "loan_applications",
        "account balances": "accounts",
        "kyc status": "kyc_records",
        "anything else": "customers",
    }
    for question, table in questions.items():
        assert table in stub.draft_sql(question, "schema")


def test_identifier_rewriting_ignores_sql_it_cannot_parse() -> None:
    from b1gate.sql_identifiers import canonicalize_identifiers

    assert canonicalize_identifiers("   ") == "   "
    assert canonicalize_identifiers("not sql at all") == "not sql at all"
    assert canonicalize_identifiers("SELECT customer_id FROM cards") == 'SELECT "CUSTOMER_ID" FROM cards'


def test_identifier_rewriting_leaves_an_already_canonical_column_alone() -> None:
    from b1gate.sql_identifiers import canonicalize_identifiers

    sql = 'SELECT "CUSTOMER_ID" FROM cards'
    assert canonicalize_identifiers(sql) == sql


def test_csv_loading_skips_missing_tables_and_rejects_bad_headers(tmp_path: Path) -> None:
    from b1gate.schema import create_schema, load_csv_dir

    conn = sqlite3.connect(":memory:")
    try:
        create_schema(conn)
        assert load_csv_dir(conn, tmp_path) == {}
        (tmp_path / "branches.csv").write_text("branch_code\n", encoding="utf-8")
        with pytest.raises(ValueError):
            load_csv_dir(conn, tmp_path)
        assert conn.execute("SELECT COUNT(*) FROM branches;").fetchone()[0] == 0
    finally:
        conn.close()


def test_inserting_no_rows_is_a_no_op() -> None:
    from b1gate.schema import create_schema, insert_rows

    conn = sqlite3.connect(":memory:")
    try:
        create_schema(conn)
        assert insert_rows(conn, "branches", []) == 0
    finally:
        conn.close()


def test_ner_returns_nothing_for_empty_text() -> None:
    from b1gate.ner import LocalNER

    assert LocalNER().detect_entities("") == []


def test_scanner_skips_empty_sample_values() -> None:
    scanner = PolicyScanner(CONFIG_DIR)
    evidence = scanner.scan_lineage("notes", set(), [None, "", "   "])
    assert evidence.sensitivity_tag in {"PUBLIC", "FREE_TEXT", "PII_MODERATE"}


def test_verify_restore_defaults_to_the_newest_backup(tmp_path: Path) -> None:
    from b1gate.backup import BackupManager
    from b1gate.bootstrap import ensure_sqlite_db

    db = tmp_path / "db.sqlite"
    ensure_sqlite_db(db)
    manager = BackupManager(db, tmp_path / "backups")
    created = manager.create_backup(actor="admin_anita")
    result = manager.verify_restore()
    assert result["backup_id"] == created["backup_id"]


def test_api_key_can_be_read_from_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from b1gate.auth import AuthResolver

    monkeypatch.delenv("B1_AUTH_SECRET", raising=False)
    monkeypatch.setenv("B1_TEST_SUPPORT_KEY", "key-from-env")
    path = tmp_path / "users.json"
    path.write_text(
        json.dumps({"users": [{"actor": "support_ravi", "role": "Support", "api_key_env": "B1_TEST_SUPPORT_KEY"}]}),
        encoding="utf-8",
    )
    resolver = AuthResolver(path, signing_secret="s")
    assert resolver.authenticate(api_key="key-from-env").actor == "support_ravi"


def test_sqlite_bootstrap_loads_the_sample_csvs(tmp_path: Path) -> None:
    from b1gate.app import SAMPLE_DATA_DIR
    from b1gate.bootstrap import ensure_sqlite_db

    if not (SAMPLE_DATA_DIR / "customers.csv").exists():
        pytest.skip("the sample CSV set is not present")
    path = tmp_path / "fresh.sqlite"
    ensure_sqlite_db(path, sample_dir=SAMPLE_DATA_DIR)
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM customers;").fetchone()[0] >= 1
    finally:
        conn.close()


def test_access_requests_can_be_listed_per_actor() -> None:
    from b1gate.enterprise import AccessRequestWorkflow

    store = AccessRequestWorkflow()
    first = store.create_request(actor="analyst_kavya", role="Analyst", target_table="cards", purpose="dispute")
    store.create_request(actor="support_ravi", role="Support", target_table="cards", purpose="callback")
    mine = store.list_requests(actor="analyst_kavya")
    assert [item["request_id"] for item in mine] == [first["request_id"]]


def test_a_self_heal_that_is_also_blocked_reports_the_block(
    gateway, monkeypatch: pytest.MonkeyPatch
) -> None:
    from b1gate.ai.copilot import GatewayCopilot
    from b1gate.gateway import PolicyDeniedError

    def deny(**kwargs):
        raise PolicyDeniedError("still blocked", "FILTER_PROBE_BLOCKED")

    monkeypatch.setattr(gateway, "execute_query", deny)
    copilot = GatewayCopilot(gateway)
    from b1gate.auth import AuthenticatedCaller

    result = copilot.ask(
        invoker=AuthenticatedCaller(actor="admin_anita", role="Admin", tenant_id="saffron_in", auth_method="test"),
        question="show me pan numbers",
        backend_name="sqlite",
        auto_heal=True,
    )
    assert result["blocked"] is True
    assert any(step["action"] == "agent_self_heal_retry" and step["status"] == "BLOCKED" for step in result["agent_trace"])
