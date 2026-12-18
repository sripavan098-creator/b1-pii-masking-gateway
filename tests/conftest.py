"""Test-suite isolation.

`b1gate.app` reads its config and audit paths from the environment at import
time. Point them at a throw-away copy so running the tests never rewrites the
tracked `config/` (the policy twist and rollback endpoints persist to disk).
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_SESSION_DIR = Path(tempfile.mkdtemp(prefix="b1gate-tests-"))
_CONFIG_DIR = _SESSION_DIR / "config"
shutil.copytree(REPO_ROOT / "config", _CONFIG_DIR)

os.environ.setdefault("B1_CONFIG_DIR", str(_CONFIG_DIR))
os.environ.setdefault("B1_AUDIT_LOG", str(_SESSION_DIR / "logs" / "b1gate_audit.jsonl"))


def _reset_pg_audit_table() -> None:
    """With B1_PG_DSN set the app logs to a shared table; start each run from an empty chain."""
    dsn = os.environ.get("B1_PG_DSN")
    if not dsn:
        return
    try:
        import psycopg2

        conn = psycopg2.connect(dsn, connect_timeout=5)
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute("DROP TABLE IF EXISTS b1gate_audit_events;")
        finally:
            conn.close()
    except Exception:
        pass


_reset_pg_audit_table()
