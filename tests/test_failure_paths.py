"""What the gateway does when the filesystem, the database or the caller is broken.

The happy paths are covered elsewhere. These tests pin the degraded behaviour, because a
masking gateway that crashes on a corrupt audit file, or silently verifies the wrong
backup, is worse than one that refuses.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from b1gate.audit import HashChainedAuditLog
from b1gate.auth import AuthResolver, AuthenticationError
from b1gate.backup import BackupManager
from b1gate.bootstrap import ensure_mysql_db, ensure_postgres_db
from b1gate.integrity import IntegrityMonitor
from b1gate.policy_history import PolicyVersionStore

PG_DSN = os.environ.get("B1_PG_DSN")
MYSQL_DSN = os.environ.get("B1_MYSQL_DSN")

POLICY = {"roles": {"Admin": {}, "Support": {"card_no": "REDACT"}}}


# --- audit log robustness -------------------------------------------------------


def test_seal_key_can_come_from_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("B1_AUDIT_SEAL_KEY", "a-shared-secret")
    log = HashChainedAuditLog(tmp_path / "audit.jsonl")
    assert log._seal_key == b"a-shared-secret"
    log.log_event(
        actor="admin_anita",
        role="Admin",
        backend="sqlite",
        column="card_no",
        lineage_tags=["cards.card_no"],
        sensitivity_tag="PII_HIGH",
        action="MASK",
        reason_code="POLICY",
        query_digest="d",
    )
    assert log.seal_status()["matches"] is True


def test_unwritable_key_directory_leaves_the_log_working(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("B1_AUDIT_SEAL_KEY", raising=False)
    monkeypatch.delenv("B1_HMAC_PEPPER", raising=False)
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    blocked.chmod(0o500)
    try:
        log = HashChainedAuditLog(blocked / "audit.jsonl")
    finally:
        blocked.chmod(0o700)
    assert log._seal_key == b""
    log.log_event(
        actor="admin_anita",
        role="Admin",
        backend="sqlite",
        column="card_no",
        lineage_tags=["cards.card_no"],
        sensitivity_tag="PII_HIGH",
        action="MASK",
        reason_code="POLICY",
        query_digest="d",
    )
    assert log.seal_status()["protected"] is False


def test_corrupt_seal_file_is_reported_as_unprotected(tmp_path: Path) -> None:
    log = HashChainedAuditLog(tmp_path / "audit.jsonl")
    log.log_event(
        actor="admin_anita",
        role="Admin",
        backend="sqlite",
        column="card_no",
        lineage_tags=["cards.card_no"],
        sensitivity_tag="PII_HIGH",
        action="MASK",
        reason_code="POLICY",
        query_digest="d",
    )
    assert log.verify_chain()[0] is True
    log.checkpoint_path.write_text("{not json", encoding="utf-8")
    assert log.seal_status() == {"protected": False, "entries": 0, "matches": False}
    ok, _count = log.verify_chain()
    assert ok is False


def test_an_unwritable_checkpoint_fails_closed_but_keeps_the_entries(tmp_path: Path) -> None:
    log = HashChainedAuditLog(tmp_path / "audit.jsonl")
    log.checkpoint_path.mkdir()
    log.log_event(
        actor="admin_anita",
        role="Admin",
        backend="sqlite",
        column="card_no",
        lineage_tags=["cards.card_no"],
        sensitivity_tag="PII_HIGH",
        action="MASK",
        reason_code="POLICY",
        query_digest="d",
    )
    # The entry is written; the seal cannot be read back, so verification fails closed.
    assert log.read_recent()
    assert log.verify_chain()[0] is False


def test_an_empty_log_file_starts_from_genesis(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("", encoding="utf-8")
    log = HashChainedAuditLog(path)
    assert log._prev_hash == "GENESIS_0000000000000000"


def test_missing_log_is_an_empty_valid_chain(tmp_path: Path) -> None:
    log = HashChainedAuditLog(tmp_path / "does-not-exist.jsonl")
    assert log.read_recent() == []
    assert log.verify_chain() == (True, 0)


def test_truncated_last_line_resets_the_chain_to_genesis(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text('{"entry_hash": "abc"}\n{"entry_hash": "trunc', encoding="utf-8")
    log = HashChainedAuditLog(path)
    assert log._prev_hash == "GENESIS_0000000000000000"


def test_unreachable_postgres_falls_back_to_the_file(tmp_path: Path) -> None:
    log = HashChainedAuditLog(tmp_path / "audit.jsonl", pg_dsn="postgresql://nobody@127.0.0.1:1/none")
    assert log._pg_ready is False
    assert log._pg_entries == 0
    assert log.read_recent() == []
    assert log.verify_chain() == (True, 0)


def test_pg_backed_chain_round_trips(tmp_path: Path) -> None:
    pytest.importorskip("psycopg2")
    if not PG_DSN:
        pytest.skip("B1_PG_DSN is not configured")
    log = HashChainedAuditLog(tmp_path / "audit.jsonl", pg_dsn=PG_DSN)
    assert log._pg_ready is True
    before = log._pg_count()
    log.log_event(
        actor="auditor_meera",
        role="Auditor",
        backend="sqlite",
        column="pan_no",
        lineage_tags=["kyc_records.pan_no"],
        sensitivity_tag="PII_HIGH",
        action="MASK",
        reason_code="POLICY",
        query_digest="pg-round-trip",
    )
    assert log._pg_count() == before + 1
    recent = log.read_recent(limit=5)
    assert any(e.get("query_digest") == "pg-round-trip" for e in recent)
    ok, count = log.verify_chain()
    assert ok is True
    assert count >= before + 1

    reopened = HashChainedAuditLog(tmp_path / "audit.jsonl", pg_dsn=PG_DSN)
    assert reopened._pg_ready is True
    assert reopened._prev_hash == log._prev_hash


# --- integrity monitor ----------------------------------------------------------


def test_integrity_survives_an_unreachable_postgres(tmp_path: Path) -> None:
    monitor = IntegrityMonitor(pg_dsn="postgresql://nobody@127.0.0.1:1/none")
    assert monitor._pg_ready is False
    assert monitor.history() == []


# --- auth -----------------------------------------------------------------------


def _users_file(tmp_path: Path, payload: dict) -> Path:
    path = tmp_path / "users.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_secret_can_come_from_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("B1_AUTH_SECRET", "env-secret")
    monkeypatch.delenv("VERCEL_DEPLOYMENT_ID", raising=False)
    resolver = AuthResolver(_users_file(tmp_path, {"users": []}))
    assert resolver._secret == b"env-secret"


def test_secret_can_be_derived_from_the_vercel_deployment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("B1_AUTH_SECRET", raising=False)
    monkeypatch.setenv("VERCEL_DEPLOYMENT_ID", "dpl_123")
    monkeypatch.setenv("VERCEL_URL", "b1gate.vercel.app")
    resolver = AuthResolver(_users_file(tmp_path, {"users": []}))
    assert len(resolver._secret) == 32


def test_users_file_may_be_keyed_by_api_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("B1_AUTH_SECRET", raising=False)
    path = _users_file(
        tmp_path,
        {"users": {"literal-key-1": {"actor": "ops_lead", "role": "Admin", "tenant_id": "saffron_in"}}},
    )
    resolver = AuthResolver(path, signing_secret="s")
    caller = resolver.authenticate(api_key="literal-key-1")
    assert caller.actor == "ops_lead"
    assert caller.auth_method == "api_key"


def test_token_can_be_revoked_by_its_jti_or_its_raw_value(tmp_path: Path) -> None:
    resolver = AuthResolver(_users_file(tmp_path, {"users": []}), signing_secret="s")
    token = resolver.issue_signed_token("support_ravi", "Support")
    jti = json.loads(base64.urlsafe_b64decode(token.split(".")[1].encode("ascii")))["jti"]
    assert resolver.revoke_token(jti) is True
    with pytest.raises(AuthenticationError) as exc:
        resolver.verify_signed_token(token)
    assert exc.value.reason_code == "AUTH_REVOKED"

    second = resolver.issue_signed_token("analyst_kavya", "Analyst")
    assert resolver.revoke_token(second) is True
    with pytest.raises(AuthenticationError):
        resolver.verify_signed_token(second)


def test_revoking_a_malformed_token_is_refused(tmp_path: Path) -> None:
    resolver = AuthResolver(_users_file(tmp_path, {"users": []}), signing_secret="s")
    assert resolver.revoke_token("b1.not-base64.at-all") is False
    assert resolver.revoke_token("") is False


def test_totp_rejects_anything_that_is_not_six_digits(tmp_path: Path) -> None:
    resolver = AuthResolver(_users_file(tmp_path, {"users": []}), signing_secret="s")
    assert resolver.verify_totp_code("JBSWY3DPEHPK3PXP", "") is False
    assert resolver.verify_totp_code("JBSWY3DPEHPK3PXP", "abc123") is False
    assert resolver.verify_totp_code("JBSWY3DPEHPK3PXP", "12345") is False
    assert resolver.verify_totp_code("not base32!!", "123456") is False


def test_corrupt_token_payload_is_rejected(tmp_path: Path) -> None:
    resolver = AuthResolver(_users_file(tmp_path, {"users": []}), signing_secret="s")
    import hashlib
    import hmac

    payload_b64 = base64.urlsafe_b64encode(b"not json at all").decode("ascii").rstrip("=")
    sig = hmac.new(b"s", payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    with pytest.raises(AuthenticationError) as exc:
        resolver.verify_signed_token(f"b1.{payload_b64}.{sig}")
    assert exc.value.reason_code == "AUTH_INVALID_TOKEN"


def test_expired_token_is_rejected(tmp_path: Path) -> None:
    resolver = AuthResolver(_users_file(tmp_path, {"users": []}), signing_secret="s")
    token = resolver.issue_signed_token("admin_anita", "Admin", ttl_seconds=-1)
    with pytest.raises(AuthenticationError) as exc:
        resolver.verify_signed_token(token)
    assert exc.value.reason_code == "AUTH_EXPIRED"


def test_bearer_api_key_is_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("B1_AUTH_SECRET", raising=False)
    path = _users_file(
        tmp_path, {"users": {"literal-key-2": {"actor": "auditor_meera", "role": "Auditor"}}}
    )
    resolver = AuthResolver(path, signing_secret="s")
    caller = resolver.authenticate(authorization="Bearer literal-key-2")
    assert caller.auth_method == "bearer_key"
    assert caller.role == "Auditor"


# --- policy versions ------------------------------------------------------------


def test_policy_store_snapshots_the_initial_baseline(tmp_path: Path) -> None:
    policy = tmp_path / "masking_policy.json"
    policy.write_text(json.dumps(POLICY), encoding="utf-8")
    store = PolicyVersionStore(policy, tmp_path / "history")
    versions = store.list_versions()
    assert len(versions) == 1
    assert versions[0]["reason"] == "initial_baseline"
    assert versions[0]["actor"] == "system"


def test_policy_store_ignores_a_corrupt_index(tmp_path: Path) -> None:
    policy = tmp_path / "masking_policy.json"
    policy.write_text(json.dumps(POLICY), encoding="utf-8")
    history = tmp_path / "history"
    history.mkdir()
    (history / "index.json").write_text("{broken", encoding="utf-8")
    store = PolicyVersionStore(policy, history)
    assert store.list_versions() == []


def test_policy_rollback_to_an_unknown_version_is_refused(tmp_path: Path) -> None:
    policy = tmp_path / "masking_policy.json"
    policy.write_text(json.dumps(POLICY), encoding="utf-8")
    store = PolicyVersionStore(policy, tmp_path / "history")
    with pytest.raises(FileNotFoundError):
        store.rollback("v-does-not-exist", actor="admin_anita")


# --- backups --------------------------------------------------------------------


def _seed_sqlite(path: Path) -> Path:
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE branches (branch_code TEXT PRIMARY KEY);")
        conn.execute("INSERT INTO branches VALUES ('0001');")
        conn.commit()
    finally:
        conn.close()
    return path


def test_backup_manager_with_no_backups(tmp_path: Path) -> None:
    manager = BackupManager(_seed_sqlite(tmp_path / "db.sqlite"), tmp_path / "backups")
    assert manager.status()["backups"] == []
    with pytest.raises(FileNotFoundError):
        manager.verify_restore()


def test_backup_index_that_is_not_json_is_ignored(tmp_path: Path) -> None:
    manager = BackupManager(_seed_sqlite(tmp_path / "db.sqlite"), tmp_path / "backups")
    manager._index_path.write_text("{nope", encoding="utf-8")
    assert manager.status()["backups"] == []


def test_verify_a_named_backup_that_is_missing_is_a_404(tmp_path: Path) -> None:
    manager = BackupManager(_seed_sqlite(tmp_path / "db.sqlite"), tmp_path / "backups")
    created = manager.create_backup(actor="admin_anita")
    with pytest.raises(FileNotFoundError):
        manager.verify_restore(backup_id="bkp_not_there")
    assert created["backup_id"]


def test_verify_a_backup_whose_file_disappeared_is_a_404(tmp_path: Path) -> None:
    manager = BackupManager(_seed_sqlite(tmp_path / "db.sqlite"), tmp_path / "backups")
    created = manager.create_backup(actor="admin_anita")
    (manager.backup_dir / f"{created['backup_id']}.db").unlink()
    with pytest.raises(FileNotFoundError):
        manager.verify_restore(backup_id=created["backup_id"])


def test_verify_a_tampered_backup_is_a_checksum_error(tmp_path: Path) -> None:
    manager = BackupManager(_seed_sqlite(tmp_path / "db.sqlite"), tmp_path / "backups")
    created = manager.create_backup(actor="admin_anita")
    target = manager.backup_dir / f"{created['backup_id']}.db"
    with target.open("ab") as handle:
        handle.write(b"\x00")
    with pytest.raises(ValueError):
        manager.verify_restore(backup_id=created["backup_id"])


# --- bootstrap: a fresh PostgreSQL/MySQL database -------------------------------


def _sqlite_source_with_rows(tmp_path: Path) -> Path:
    """A source database with more than one branch, which triggers the bulk copy."""
    from b1gate.bootstrap import ensure_sqlite_db

    path = tmp_path / "source.sqlite"
    ensure_sqlite_db(path)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "INSERT INTO branches VALUES ('0002','SAFF0000002','Kochi','1 Marine Drive','Kochi','KL','682031','+91-80-22220002','br0002@saffronbank.example','SOUTH','2016-01-01');"
        )
        conn.commit()
    finally:
        conn.close()
    return path


def _child_pg_dsn(base: str, database: str) -> str:
    head, _, _tail = base.rpartition("/")
    return f"{head}/{database}"


def test_postgres_bootstrap_copies_rows_into_a_fresh_database(tmp_path: Path) -> None:
    psycopg2 = pytest.importorskip("psycopg2")
    if not PG_DSN:
        pytest.skip("B1_PG_DSN is not configured")
    database = f"b1gate_copy_{os.getpid()}"
    admin = psycopg2.connect(PG_DSN, connect_timeout=10)
    admin.autocommit = True
    try:
        with admin.cursor() as cur:
            cur.execute(f'DROP DATABASE IF EXISTS "{database}";')
            cur.execute(f'CREATE DATABASE "{database}";')
    finally:
        admin.close()

    dsn = _child_pg_dsn(PG_DSN, database)
    ensure_postgres_db(dsn, str(_sqlite_source_with_rows(tmp_path)))
    conn = psycopg2.connect(dsn, connect_timeout=10)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM branches;")
            assert cur.fetchone()[0] >= 2
            cur.execute("SELECT COUNT(*) FROM customers;")
            assert cur.fetchone()[0] >= 2
    finally:
        conn.close()
        admin = psycopg2.connect(PG_DSN, connect_timeout=10)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f'DROP DATABASE IF EXISTS "{database}";')
        admin.close()


def test_postgres_bootstrap_seeds_an_empty_database(tmp_path: Path) -> None:
    psycopg2 = pytest.importorskip("psycopg2")
    if not PG_DSN:
        pytest.skip("B1_PG_DSN is not configured")
    database = f"b1gate_seed_{os.getpid()}"
    admin = psycopg2.connect(PG_DSN, connect_timeout=10)
    admin.autocommit = True
    try:
        with admin.cursor() as cur:
            cur.execute(f'DROP DATABASE IF EXISTS "{database}";')
            cur.execute(f'CREATE DATABASE "{database}";')
    finally:
        admin.close()

    dsn = _child_pg_dsn(PG_DSN, database)
    ensure_postgres_db(dsn, None)
    conn = psycopg2.connect(dsn, connect_timeout=10)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM customers;")
            assert cur.fetchone()[0] >= 1
    finally:
        conn.close()
        admin = psycopg2.connect(PG_DSN, connect_timeout=10)
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(f'DROP DATABASE IF EXISTS "{database}";')
        admin.close()


def test_mysql_bootstrap_copies_rows_into_a_fresh_schema(tmp_path: Path) -> None:
    pymysql = pytest.importorskip("pymysql")
    if not MYSQL_DSN:
        pytest.skip("B1_MYSQL_DSN is not configured")
    from urllib.parse import urlparse

    parsed = urlparse(MYSQL_DSN)
    database = f"b1gate_copy_{os.getpid()}"
    server = pymysql.connect(
        host=parsed.hostname or "127.0.0.1",
        port=parsed.port or 3306,
        user=parsed.username or "root",
        password=parsed.password or "",
        autocommit=True,
    )
    try:
        with server.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS `{database}`;")
            cur.execute(f"CREATE DATABASE `{database}`;")
    finally:
        server.close()

    dsn = MYSQL_DSN.replace(parsed.path, f"/{database}")
    ensure_mysql_db(dsn, str(_sqlite_source_with_rows(tmp_path)))
    conn = pymysql.connect(
        host=parsed.hostname or "127.0.0.1",
        port=parsed.port or 3306,
        user=parsed.username or "root",
        password=parsed.password or "",
        database=database,
    )
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM branches;")
            assert cur.fetchone()[0] >= 2
    finally:
        conn.close()
        server = pymysql.connect(
            host=parsed.hostname or "127.0.0.1",
            port=parsed.port or 3306,
            user=parsed.username or "root",
            password=parsed.password or "",
            autocommit=True,
        )
        with server.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS `{database}`;")
        server.close()


def test_mysql_bootstrap_seeds_an_empty_schema(tmp_path: Path) -> None:
    pymysql = pytest.importorskip("pymysql")
    if not MYSQL_DSN:
        pytest.skip("B1_MYSQL_DSN is not configured")
    from urllib.parse import urlparse

    parsed = urlparse(MYSQL_DSN)
    database = f"b1gate_seed_{os.getpid()}"
    server = pymysql.connect(
        host=parsed.hostname or "127.0.0.1",
        port=parsed.port or 3306,
        user=parsed.username or "root",
        password=parsed.password or "",
        autocommit=True,
    )
    try:
        with server.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS `{database}`;")
            cur.execute(f"CREATE DATABASE `{database}`;")
    finally:
        server.close()

    dsn = MYSQL_DSN.replace(parsed.path, f"/{database}")
    ensure_mysql_db(dsn, None)
    conn = pymysql.connect(
        host=parsed.hostname or "127.0.0.1",
        port=parsed.port or 3306,
        user=parsed.username or "root",
        password=parsed.password or "",
        database=database,
    )
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM customers;")
            assert cur.fetchone()[0] >= 1
    finally:
        conn.close()
        server = pymysql.connect(
            host=parsed.hostname or "127.0.0.1",
            port=parsed.port or 3306,
            user=parsed.username or "root",
            password=parsed.password or "",
            autocommit=True,
        )
        with server.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS `{database}`;")
        server.close()


def test_sqlite_bootstrap_is_idempotent(tmp_path: Path) -> None:
    from b1gate.bootstrap import ensure_sqlite_db

    path = tmp_path / "demo.sqlite"
    ensure_sqlite_db(path)
    ensure_sqlite_db(path)
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM branches;").fetchone()[0] == 1
    finally:
        conn.close()


# --- the app must still boot when the configured database is down ---------------


def _import_app(env: dict[str, str], tmp_path: Path) -> subprocess.CompletedProcess[str]:
    project = Path(__file__).resolve().parents[1]
    child_env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"B1_PG_DSN", "SAFFRON_PG_DSN", "DATABASE_URL", "B1_MYSQL_DSN", "MYSQL_URL"}
    }
    child_env.update(env)
    child_env["B1_DB_PATH"] = str(tmp_path / "boot.sqlite")
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "from b1gate.app import gateway; print(sorted(gateway.backends))",
        ],
        cwd=project,
        env=child_env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def test_app_boots_with_an_unreachable_postgres(tmp_path: Path) -> None:
    result = _import_app({"B1_PG_DSN": "postgresql://nobody@127.0.0.1:1/none"}, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "sqlite" in result.stdout


def test_app_boots_with_an_unreachable_mysql(tmp_path: Path) -> None:
    result = _import_app({"B1_MYSQL_DSN": "mysql://nobody@127.0.0.1:1/none"}, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "sqlite" in result.stdout


def test_a_batch_keeps_the_chain_and_the_seal_in_step(tmp_path: Path) -> None:
    log = HashChainedAuditLog(tmp_path / "audit.jsonl")
    log.log_event(
        actor="admin_anita",
        role="Admin",
        backend="sqlite",
        column="card_no",
        lineage_tags=["cards.card_no"],
        sensitivity_tag="PII_HIGH",
        action="MASK",
        reason_code="POLICY",
        query_digest="d1",
    )
    log.log_events_batch(
        [
            {
                "actor": "support_ravi",
                "role": "Support",
                "backend": "sqlite",
                "column": column,
                "lineage_tags": [f"cards.{column}"],
                "sensitivity_tag": "PII_HIGH",
                "action": "REDACT",
                "reason_code": "POLICY",
                "query_digest": "d2",
            }
            for column in ("card_no", "pan_no", "aadhaar_no")
        ]
    )
    ok, count = log.verify_chain()
    assert ok is True
    assert count == 4
    status = log.seal_status()
    assert status["protected"] is True
    assert status["matches"] is True
    assert status["entries"] == 4
