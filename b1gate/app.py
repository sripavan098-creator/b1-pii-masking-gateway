"""FastAPI server for b1gate (hardened CORS, input limits, server-side auth, 3-backend support)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .ai.audit_analyst import AuditAnalyst
from .ai.copilot import GatewayCopilot, PolicyTwistCopilot
from .auth import AuthenticationError
from .backends.mysql_backend import MySQLBackend
from .backends.postgres_backend import PostgresBackend
from .backends.sqlite_backend import SQLiteBackend
from .bootstrap import ensure_sqlite_db
from .gateway import B1Gateway, PolicyDeniedError
from .integrity import IntegrityMonitor

PACKAGE_DIR = Path(__file__).resolve().parent
BASE_DIR = PACKAGE_DIR.parent
_DEFAULT_WRITABLE_DIR = Path("/tmp/b1gate") if os.environ.get("VERCEL") else BASE_DIR
DATA_DIR = Path(os.environ.get("B1_DATA_DIR", _DEFAULT_WRITABLE_DIR / "data"))
DB_PATH = Path(os.environ.get("B1_DB_PATH", DATA_DIR / "saffron_bank.db"))
CONFIG_DIR = Path(os.environ.get("B1_CONFIG_DIR", BASE_DIR / "config"))
AUDIT_LOG = Path(os.environ.get("B1_AUDIT_LOG", _DEFAULT_WRITABLE_DIR / "logs" / "b1gate_audit.jsonl"))
STATIC_DIR = BASE_DIR / "static"


def _build_backends() -> dict[str, Any]:
    backends: dict[str, Any] = {}
    ensure_sqlite_db(DB_PATH)
    backends["sqlite"] = SQLiteBackend(DB_PATH)
    pg_dsn = os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN")
    if pg_dsn:
        try:
            backends["postgres"] = PostgresBackend(pg_dsn)
        except Exception:
            pass
    mysql_dsn = os.environ.get("B1_MYSQL_DSN")
    if mysql_dsn:
        try:
            backends["mysql"] = MySQLBackend(mysql_dsn)
        except Exception:
            pass
    return backends


gateway = B1Gateway(
    config_dir=CONFIG_DIR,
    audit_log_path=AUDIT_LOG,
    backends=_build_backends(),
)
gateway_copilot = GatewayCopilot(gateway)
twist_copilot = PolicyTwistCopilot(gateway)
audit_analyst = AuditAnalyst(gateway.audit)
integrity_monitor = IntegrityMonitor()

app = FastAPI(title="b1gate — Saffron Bank Zero-Trust PII Masking Gateway", debug=False)

allowed_origins = [
    o.strip()
    for o in os.environ.get(
        "B1_CORS_ORIGINS",
        "http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:8010",
    ).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class QueryRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=4000)
    backend: str = Field(default="sqlite", max_length=32)
    purpose: Optional[str] = Field(default=None, max_length=64)
    claimed_role: Optional[str] = Field(default=None, max_length=32)


class CompareRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=4000)
    backend: str = Field(default="sqlite", max_length=32)
    tokens: Optional[list[str]] = None
    api_keys: Optional[list[str]] = None


class TwistRequest(BaseModel):
    column: str = Field(default="card_no", min_length=1, max_length=64)
    action: str = Field(default="REDACT", min_length=1, max_length=32)


class CopilotRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=500)
    backend: str = Field(default="sqlite", max_length=32)
    auto_heal: bool = True


class TwistProposeRequest(BaseModel):
    instruction: str = Field(..., min_length=1, max_length=300)
    backend: str = Field(default="sqlite", max_length=32)


class TwistApplyAIRequest(BaseModel):
    role: str = Field(..., min_length=1, max_length=32)
    column: str = Field(..., min_length=1, max_length=64)
    action: str = Field(..., min_length=1, max_length=32)
    approved: bool = False
    confirm_weaken: bool = False


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "backends": list(gateway.backends.keys()), "engine": "b1gate-ast"}


@app.get("/api/demo/sessions")
def demo_sessions() -> dict[str, str]:
    """Issue short-TTL signed session tokens for the local Jury UI when B1_ENABLE_DEMO_UI=1."""
    if os.environ.get("B1_ENABLE_DEMO_UI", "1") != "1":
        raise HTTPException(status_code=403, detail={"error": "Demo UI tokens disabled", "reason_code": "DEMO_DISABLED"})
    return {
        "Admin": gateway.auth.issue_signed_token("admin_anita", "Admin", ttl_seconds=900),
        "Support": gateway.auth.issue_signed_token("support_ravi", "Support", ttl_seconds=900),
        "Analyst": gateway.auth.issue_signed_token("analyst_kavya", "Analyst", ttl_seconds=900),
        "Auditor": gateway.auth.issue_signed_token("auditor_meera", "Auditor", ttl_seconds=900),
    }


@app.get("/api/scan")
def scan_schema(backend: str = "sqlite", sample_limit: int = Query(default=25, ge=1, le=200)) -> dict[str, Any]:
    if backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{backend}' not found")
    catalog = gateway.scanner.scan_backend(gateway.backends[backend], sample_limit=sample_limit)
    return {"backend": backend, "columns_scanned": len(catalog), "catalog": catalog}


@app.post("/api/query")
def run_query(
    req: QueryRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(
            authorization=authorization,
            api_key=x_api_key,
            claimed_role=req.claimed_role,
        )
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=401 if exc.reason_code == "AUTH_REQUIRED" else 403,
            detail={"error": str(exc), "reason_code": exc.reason_code},
        )

    try:
        res = gateway.execute_query(
            caller=caller,
            sql=req.sql,
            backend_name=req.backend,
            purpose=req.purpose,
        )
        return res.to_dict()
    except PolicyDeniedError as exc:
        raise HTTPException(status_code=403, detail={"error": str(exc), "reason_code": exc.reason_code})
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)})


@app.post("/api/compare")
def compare_roles(req: CompareRequest) -> dict[str, Any]:
    callers = []
    if req.tokens:
        for tok in req.tokens:
            try:
                callers.append(gateway.auth.authenticate(authorization=f"Bearer {tok}"))
            except AuthenticationError as exc:
                raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    elif req.api_keys:
        for key in req.api_keys:
            try:
                callers.append(gateway.auth.authenticate(api_key=key))
            except AuthenticationError as exc:
                raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    else:
        raise HTTPException(status_code=401, detail={"error": "Credentials required", "reason_code": "AUTH_REQUIRED"})

    try:
        return gateway.compare_roles(callers=callers, sql=req.sql, backend_name=req.backend)
    except PolicyDeniedError as exc:
        raise HTTPException(status_code=403, detail={"error": str(exc), "reason_code": exc.reason_code})
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)})


@app.get("/api/integrity")
def integrity(backend: str = "sqlite") -> dict[str, Any]:
    if backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{backend}' not found")
    return integrity_monitor.verify(gateway.backends[backend])


@app.post("/api/integrity/baseline")
def create_integrity_baseline(
    backend: str = "sqlite",
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})
    if backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{backend}' not found")
    return integrity_monitor.create_baseline(gateway.backends[backend])


@app.get("/api/audit")
def get_audit(
    limit: int = Query(default=30, ge=1, le=200),
    role: Optional[str] = None,
    action: Optional[str] = None,
) -> dict[str, Any]:
    ok, count = gateway.audit.verify_chain()
    entries = gateway.audit.read_recent(limit=200)
    if role:
        entries = [e for e in entries if e.get("role") == role]
    if action:
        entries = [e for e in entries if e.get("action") == action]
    return {"chain_valid": ok, "total_entries": count, "entries": entries[:limit]}


@app.get("/api/audit/verify")
def verify_audit() -> dict[str, Any]:
    ok, count = gateway.audit.verify_chain()
    return {"chain_valid": ok, "entries_verified": count}


@app.get("/api/vault/stats")
def vault_stats() -> dict[str, int]:
    return gateway.vault.stats()


@app.post("/api/policies/reload")
def reload_policies(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})
    return {"reloaded": True, **gateway.reload_policies()}


@app.post("/api/twist/apply")
def apply_live_twist(
    req: TwistRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})

    policy_path = CONFIG_DIR / "masking_policy.json"
    with policy_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["roles"]["Support"].setdefault("column_overrides", {})[req.column] = req.action
    with policy_path.open("w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    info = gateway.reload_policies()
    return {"twist_applied": True, "column": req.column, "action": req.action, **info}


@app.post("/api/ai/copilot")
def run_copilot(
    req: CopilotRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    return gateway_copilot.ask(
        invoker=caller,
        question=req.question,
        backend_name=req.backend,
        auto_heal=req.auto_heal,
    )


@app.get("/api/ai/audit-summary")
def ai_audit_summary(limit: int = Query(default=200, ge=1, le=1000)) -> dict[str, Any]:
    return audit_analyst.summarize(limit=limit)


@app.post("/api/ai/twist/propose")
def propose_twist(
    req: TwistProposeRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})
    return twist_copilot.propose(req.instruction, backend_name=req.backend)


@app.post("/api/ai/twist/apply")
def apply_twist_ai(
    req: TwistApplyAIRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})
    try:
        return twist_copilot.apply(
            role=req.role,
            column=req.column,
            action=req.action,
            approved=req.approved,
            confirm_weaken=req.confirm_weaken,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail={"error": str(exc), "reason_code": "TWIST_CONFIRMATION_REQUIRED"})
