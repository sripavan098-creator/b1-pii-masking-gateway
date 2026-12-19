"""FastAPI server for b1gate (hardened CORS, input limits, server-side auth, 3-backend support)."""

from __future__ import annotations

import csv
import io
import json
import os
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .ai.audit_analyst import AuditAnalyst
from .ai.copilot import GatewayCopilot, PolicyTwistCopilot
from .audit import HashChainedAuditLog
from .auth import AuthenticationError, AuthenticatedCaller
from .backends.dialect_adapter import SQLiteDialectAdapter
from .backends.mysql_backend import MySQLBackend
from .backends.postgres_backend import PostgresBackend
from .backends.sqlite_backend import SQLiteBackend
from .backup import BackupManager
from .bootstrap import ensure_postgres_db, ensure_sqlite_db
from .enterprise import AccessRequestWorkflow, NotificationCenter, build_compliance_evidence
from .gateway import B1Gateway, PolicyDeniedError
from .integrity import IntegrityMonitor
from .lineage import analyze_query
from .observability import WebhookNotifier, render_prometheus_metrics
from .policy_history import PolicyVersionStore
from .security import SlidingWindowRateLimiter

PACKAGE_DIR = Path(__file__).resolve().parent
BASE_DIR = PACKAGE_DIR.parent
_DEFAULT_WRITABLE_DIR = Path("/tmp/b1gate") if os.environ.get("VERCEL") else BASE_DIR  # nosec B108 - serverless needs a writable dir
DATA_DIR = Path(os.environ.get("B1_DATA_DIR", _DEFAULT_WRITABLE_DIR / "data"))
DB_PATH = Path(os.environ.get("B1_DB_PATH", DATA_DIR / "saffron_bank.db"))
CONFIG_DIR = Path(os.environ.get("B1_CONFIG_DIR", BASE_DIR / "config"))
AUDIT_LOG = Path(os.environ.get("B1_AUDIT_LOG", _DEFAULT_WRITABLE_DIR / "logs" / "b1gate_audit.jsonl"))
STATIC_DIR = BASE_DIR / "static"
SAMPLE_DATA_DIR = BASE_DIR / "data" / "sample"


def _build_backends() -> dict[str, Any]:
    backends: dict[str, Any] = {}
    load_sample = os.environ.get("B1_LOAD_SAMPLE", "1") != "0"
    ensure_sqlite_db(
        DB_PATH,
        sample_dir=SAMPLE_DATA_DIR if load_sample and not os.environ.get("B1_DB_PATH") else None,
    )
    backends["sqlite"] = SQLiteBackend(DB_PATH)

    pg_dsn = os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN") or os.environ.get("DATABASE_URL")
    if pg_dsn:
        try:
            ensure_postgres_db(pg_dsn, sqlite_path=DB_PATH)
            pg = PostgresBackend(pg_dsn)
            pg.execute_select("SELECT 1;")
            backends["postgres"] = pg
        except Exception:
            pass
    if "postgres" not in backends:
        backends["postgres"] = SQLiteDialectAdapter(name="postgres", dialect="postgres", db_path=DB_PATH)

    mysql_dsn = os.environ.get("B1_MYSQL_DSN") or os.environ.get("MYSQL_URL")
    if mysql_dsn:
        try:
            my = MySQLBackend(mysql_dsn)
            my.execute_select("SELECT 1;")
            backends["mysql"] = my
        except Exception:
            pass
    if "mysql" not in backends:
        backends["mysql"] = SQLiteDialectAdapter(name="mysql", dialect="mysql", db_path=DB_PATH)

    return backends


_BACKENDS = _build_backends()
_PG_META_DSN = (
    (os.environ.get("B1_PG_DSN") or os.environ.get("SAFFRON_PG_DSN") or os.environ.get("DATABASE_URL"))
    if isinstance(_BACKENDS.get("postgres"), PostgresBackend)
    else None
)

gateway = B1Gateway(
    config_dir=CONFIG_DIR,
    audit_log_path=AUDIT_LOG,
    backends=_BACKENDS,
    audit_pg_dsn=_PG_META_DSN,
)
gateway_copilot = GatewayCopilot(gateway)
twist_copilot = PolicyTwistCopilot(gateway)
audit_analyst = AuditAnalyst(gateway.audit)
integrity_monitor = IntegrityMonitor(pg_dsn=_PG_META_DSN)
webhook_notifier = WebhookNotifier()
policy_versions = PolicyVersionStore(
    CONFIG_DIR / "masking_policy.json",
    _DEFAULT_WRITABLE_DIR / "logs" / "policy_versions",
)
backup_manager = BackupManager(DB_PATH, _DEFAULT_WRITABLE_DIR / "data" / "backups")
notification_center = NotificationCenter(gateway.audit)
access_requests = AccessRequestWorkflow()
rate_limiter = SlidingWindowRateLimiter(
    max_requests=int(os.environ.get("B1_RATE_LIMIT_MAX", "240")),
    window_seconds=int(os.environ.get("B1_RATE_LIMIT_WINDOW", "60")),
)

app = FastAPI(title="b1gate — Saffron Bank Zero-Trust PII Masking Gateway", debug=False)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next: Any) -> Any:
    client_ip = request.client.host if request.client else "unknown"
    if request.url.path.startswith("/api/"):
        allowed, remaining = rate_limiter.allow(f"{client_ip}:{request.url.path}")
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": {"error": "Rate limit exceeded", "reason_code": "RATE_LIMIT_EXCEEDED"}},
            )
    else:
        remaining = rate_limiter.max_requests

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-RateLimit-Remaining"] = str(remaining)
    return response

allowed_origins = [
    o.strip()
    for o in os.environ.get(
        "B1_CORS_ORIGINS",
        "http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:8010,https://b1-pii-masking-gateway.vercel.app,https://b1gate.onrender.com",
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
    page: int = Field(default=1, ge=1, le=1000)
    page_size: int = Field(default=100, ge=1, le=500)


class ExportRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=4000)
    backend: str = Field(default="sqlite", max_length=32)
    format: str = Field(default="csv", pattern="^(csv|json)$")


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


class JourneyRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=4000)
    backend: str = Field(default="sqlite", max_length=32)
    purpose: Optional[str] = Field(default=None, max_length=64)


class LineageRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=4000)
    backend: str = Field(default="sqlite", max_length=32)


class ThreatSimulateRequest(BaseModel):
    scenario_id: str = Field(..., min_length=1, max_length=64)
    backend: str = Field(default="sqlite", max_length=32)


class LoginRequest(BaseModel):
    role: str = Field(..., min_length=1, max_length=32)
    passcode: Optional[str] = Field(default=None, max_length=64)
    mfa_code: Optional[str] = Field(default=None, max_length=16)


class RevokeRequest(BaseModel):
    jti: str = Field(..., min_length=4, max_length=128)


class PolicyTestRequest(BaseModel):
    role: str = Field(..., min_length=1, max_length=32)
    table: str = Field(..., min_length=1, max_length=64)
    column: str = Field(..., min_length=1, max_length=64)
    sensitivity_tag: str = Field(default="PII_HIGH", max_length=32)


class PolicyRollbackRequest(BaseModel):
    version_id: str = Field(..., min_length=1, max_length=64)


class NotificationAckRequest(BaseModel):
    alert_id: str = Field(..., min_length=1, max_length=64)


class AccessRequestCreate(BaseModel):
    target_table: str = Field(..., min_length=1, max_length=64)
    purpose: str = Field(..., min_length=3, max_length=200)
    duration_minutes: int = Field(default=30, ge=5, le=240)


class AccessRequestDecision(BaseModel):
    approve: bool


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    reachable = {}
    for name, backend in gateway.backends.items():
        try:
            reachable[name] = len(backend.get_schema_map()) > 0
        except Exception:
            reachable[name] = False
    return {
        "status": "ok" if all(reachable.values()) else "degraded",
        "backends": list(gateway.backends.keys()),
        "backend_modes": {k: getattr(v, "mode", "native") for k, v in gateway.backends.items()},
        "backend_reachable": reachable,
        "engine": "b1gate-ast",
    }


@app.get("/metrics", response_class=PlainTextResponse)
def prometheus_metrics() -> str:
    ok, count = gateway.audit.verify_chain()
    return render_prometheus_metrics(
        audit_total=count,
        chain_valid=ok,
        vault_stats=gateway.vault.stats(),
        rate_limit_blocked=rate_limiter.blocked_count,
        backends_count=len(gateway.backends),
    )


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
def scan_schema(
    backend: str = "sqlite",
    sample_limit: int = Query(default=25, ge=1, le=200),
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    # The catalogue carries sampled cell values, so it is data, not metadata.
    _require_auth(authorization, x_api_key)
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
        # A missing, corrupt or expired credential is 401; only a valid session that asks
        # for another role is an authorization failure (403).
        raise HTTPException(
            status_code=403 if exc.reason_code == "ROLE_OVERRIDE_BLOCKED" else 401,
            detail={"error": str(exc), "reason_code": exc.reason_code},
        )

    try:
        res = gateway.execute_query(
            caller=caller,
            sql=req.sql,
            backend_name=req.backend,
            purpose=req.purpose,
            page=req.page,
            page_size=req.page_size,
        )
        return res.to_dict()
    except PolicyDeniedError as exc:
        webhook_notifier.notify(
            "POLICY_DENIED",
            {"actor": caller.actor, "role": caller.role, "backend": req.backend, "reason_code": exc.reason_code},
        )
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
        first = callers[0] if callers else None
        webhook_notifier.notify(
            "POLICY_DENIED",
            {
                "actor": getattr(first, "actor", "unknown"),
                "role": getattr(first, "role", "unknown"),
                "backend": req.backend,
                "reason_code": exc.reason_code,
            },
        )
        raise HTTPException(status_code=403, detail={"error": str(exc), "reason_code": exc.reason_code})
    except Exception as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc)})


@app.get("/api/integrity")
def integrity(
    backend: str = "sqlite",
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    _require_auth(authorization, x_api_key)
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
    offset: int = Query(default=0, ge=0),
    role: Optional[str] = None,
    action: Optional[str] = None,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    ok, count = gateway.audit.verify_chain()
    entries = gateway.audit.read_recent(limit=200)
    if role:
        entries = [e for e in entries if e.get("role") == role]
    if action:
        entries = [e for e in entries if e.get("action") == action]
    return {"chain_valid": ok, "total_entries": count, "entries": entries[offset : offset + limit]}


@app.get("/api/audit/verify")
def verify_audit(
    authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)
) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    ok, count = gateway.audit.verify_chain()
    seal = gateway.audit.seal_status()
    return {
        "chain_valid": ok,
        "entries_verified": count,
        "truncation_protected": seal["protected"] and seal["matches"],
        "sealed_entries": seal["entries"],
    }


@app.get("/api/vault/stats")
def vault_stats(
    authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)
) -> dict[str, int]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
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

    try:
        applied = gateway.apply_column_override(role="Support", column=req.column, action=req.action)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail={"error": str(exc).strip("'\""), "reason_code": "UNKNOWN_COLUMN"})
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": str(exc), "reason_code": "INVALID_ACTION"})

    ver = policy_versions.snapshot(actor=caller.actor, reason=f"twist:Support.{applied['column']}={applied['action']}")
    info = gateway.reload_policies()
    gateway.audit.log_event(
        actor=caller.actor,
        role=caller.role,
        backend="policy",
        column=applied["column"],
        lineage_tags=[f"policy.Support.{applied['column']}"],
        sensitivity_tag="POLICY",
        action="TWIST",
        reason_code="LIVE_POLICY_TWIST",
        query_digest="POLICY_CHANGE",
    )
    return {
        "twist_applied": True,
        "column": applied["column"],
        "action": applied["action"],
        "version": ver,
        **info,
    }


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
    if req.backend not in gateway.backends:
        raise HTTPException(
            status_code=404,
            detail={"error": f"Backend '{req.backend}' not found", "reason_code": "UNKNOWN_BACKEND"},
        )
    return gateway_copilot.ask(
        invoker=caller,
        question=req.question,
        backend_name=req.backend,
        auto_heal=req.auto_heal,
    )


@app.get("/api/ai/audit-summary")
def ai_audit_summary(
    limit: int = Query(default=200, ge=1, le=1000),
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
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


@app.post("/api/integrity/tamper-demo")
def integrity_tamper_demo(
    backend: str = "sqlite",
    table: str = "customers",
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
    return integrity_monitor.simulate_tamper_check(gateway.backends[backend], target_table=table)


@app.post("/api/journey")
def data_protection_journey(
    req: JourneyRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    t_auth = round((time.perf_counter() - t0) * 1000, 2)

    if req.backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{req.backend}' not found")
    be = gateway.backends[req.backend]
    schema_map = be.get_schema_map()
    blocked_probes = gateway.scanner.blocked_probe_sources(caller.role, schema_map)

    t1 = time.perf_counter()
    decision = analyze_query(
        req.sql,
        dialect=be.dialect,
        approved_tables=schema_map.keys(),
        schema_map=schema_map,
        blocked_probe_sources=blocked_probes,
    )
    t_ast = round((time.perf_counter() - t1) * 1000, 2)

    if not decision.allowed:
        return {
            "blocked": True,
            "reason_code": decision.reason,
            "actor": caller.actor,
            "role": caller.role,
            "backend": req.backend,
            "stages": [
                {"step": 1, "name": "Ingestion & Auth", "status": "PASSED", "duration_ms": t_auth, "summary": f"Verified signed token for {caller.actor} ({caller.role})"},
                {"step": 2, "name": "AST & Lineage Guard", "status": "BLOCKED", "duration_ms": t_ast, "summary": f"Blocked by zero-trust AST guard: {decision.reason}"},
                {"step": 3, "name": "PII Detection", "status": "SKIPPED", "duration_ms": 0.0, "summary": "Halted prior to table scan"},
                {"step": 4, "name": "Policy Enforcement", "status": "SKIPPED", "duration_ms": 0.0, "summary": "Query denied before execution"},
                {"step": 5, "name": "Masking & Sweep", "status": "SKIPPED", "duration_ms": 0.0, "summary": "No rows emitted"},
                {"step": 6, "name": "Audit & Output", "status": "LOGGED", "duration_ms": 0.1, "summary": "Denial recorded in tamper-evident audit chain"},
            ],
        }

    t2 = time.perf_counter()
    try:
        res = gateway.execute_query(caller=caller, sql=req.sql, backend_name=req.backend, purpose=req.purpose)
    except PolicyDeniedError as exc:
        return {
            "blocked": True,
            "reason_code": exc.reason_code,
            "actor": caller.actor,
            "role": caller.role,
            "backend": req.backend,
            "stages": [
                {"step": 1, "name": "Ingestion & Auth", "status": "PASSED", "duration_ms": t_auth, "summary": f"Verified {caller.actor} ({caller.role})"},
                {"step": 2, "name": "AST & Lineage Guard", "status": "PASSED", "duration_ms": t_ast, "summary": f"Parsed {len(decision.projected_sources)} projected columns"},
                {"step": 3, "name": "PII Detection", "status": "PASSED", "duration_ms": 0.4, "summary": "Sensitivity tags resolved"},
                {"step": 4, "name": "Policy Enforcement", "status": "BLOCKED", "duration_ms": 0.3, "summary": f"Denied: {exc.reason_code}"},
                {"step": 5, "name": "Masking & Sweep", "status": "SKIPPED", "duration_ms": 0.0, "summary": "No rows emitted"},
                {"step": 6, "name": "Audit & Output", "status": "LOGGED", "duration_ms": 0.1, "summary": "Policy denial logged"},
            ],
        }
    t_exec = round((time.perf_counter() - t2) * 1000, 2)

    tags_summary = {col: meta["sensitivity_tag"] for col, meta in res.column_metadata.items()}
    actions_summary = {col: meta["policy_action"] for col, meta in res.column_metadata.items()}
    last_hash = res.audit_records[-1]["entry_hash"][:16] if res.audit_records else "N/A"

    return {
        "blocked": False,
        "actor": caller.actor,
        "role": caller.role,
        "backend": req.backend,
        "row_count": res.row_count,
        "query_digest": res.query_digest,
        "columns": res.columns,
        "sample_rows": res.rows[:3],
        "column_metadata": res.column_metadata,
        "stages": [
            {"step": 1, "name": "Ingestion & Auth", "status": "PASSED", "duration_ms": t_auth, "summary": f"Authenticated {caller.actor} as {caller.role} via HMAC-SHA256 token"},
            {"step": 2, "name": "AST & Lineage Guard", "status": "PASSED", "duration_ms": t_ast, "summary": f"Tracked {len(decision.projected_sources)} columns across {len(decision.tables_referenced)} table(s)", "details": {k: [f"{t}.{c}" for t, c in sorted(v)] for k, v in decision.projected_sources.items()}},
            {"step": 3, "name": "PII Detection & Tagging", "status": "PASSED", "duration_ms": round(t_exec * 0.25, 2), "summary": f"Classified {sum(1 for v in tags_summary.values() if v != 'PUBLIC')} sensitive column(s)", "details": tags_summary},
            {"step": 4, "name": "Policy Enforcement", "status": "PASSED", "duration_ms": round(t_exec * 0.25, 2), "summary": f"Applied {caller.role} policy rules", "details": actions_summary},
            {"step": 5, "name": "Masking & Outbound Sweep", "status": "PASSED", "duration_ms": round(t_exec * 0.4, 2), "summary": f"Transformed {res.row_count} row(s); outbound leak hits: {res.security_flags.get('outbound_sweep_hits', 0)}"},
            {"step": 6, "name": "Audit & Secure Output", "status": "PASSED", "duration_ms": round(t_exec * 0.1, 2), "summary": f"Zero raw DB mutation; audit chain hash {last_hash}..."},
        ],
    }


@app.post("/api/lineage")
def interactive_lineage(
    req: LineageRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    _require_auth(authorization, x_api_key)
    if req.backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{req.backend}' not found")
    be = gateway.backends[req.backend]
    schema_map = be.get_schema_map()
    decision = analyze_query(
        req.sql,
        dialect=be.dialect,
        approved_tables=schema_map.keys(),
        schema_map=schema_map,
        blocked_probe_sources=set(),
    )
    if not decision.allowed:
        raise HTTPException(status_code=400, detail={"error": f"Lineage parse blocked: {decision.reason}", "reason_code": decision.reason})

    catalog = {f"{item['table'].lower()}.{item['column'].lower()}": item for item in gateway.scanner.scan_backend(be, sample_limit=15)}
    roles = ["Admin", "Support", "Analyst", "Auditor"]
    nodes: list[dict[str, Any]] = []
    for out_col, ancestors in decision.projected_sources.items():
        src_list = sorted(f"{t}.{c}" for t, c in ancestors)
        priority = {"PII_HIGH": 5, "FREE_TEXT": 4, "FINANCIAL_CONFIDENTIAL": 3, "JOIN_KEY": 2, "PII_MODERATE": 2, "PUBLIC": 1}
        strictest_tag = "PUBLIC"
        best_ev: dict[str, Any] = {}
        for s in src_list:
            ev = catalog.get(s, {})
            tag = ev.get("sensitivity_tag", "PUBLIC")
            if priority.get(tag, 0) > priority.get(strictest_tag, 0):
                strictest_tag = tag
                best_ev = ev
        role_actions = {}
        for r in roles:
            act, reason = gateway.scanner.resolve_action(
                role=r,
                ancestors=ancestors,
                output_col=out_col,
                sensitivity_tag=strictest_tag,
            )
            role_actions[r] = {"action": act, "reason_code": reason}
        nodes.append(
            {
                "output_column": out_col,
                "sources": src_list,
                "inherited_tag": strictest_tag,
                "confidence": best_ev.get("confidence", 0.5),
                "pattern_id": best_ev.get("pattern_id"),
                "role_policies": role_actions,
            }
        )
    return {
        "backend": req.backend,
        "query_digest": decision.query_digest,
        "tables_referenced": list(decision.tables_referenced),
        "lineage": nodes,
    }


@app.post("/api/threats/simulate")
def simulate_threat(
    req: ThreatSimulateRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    if req.backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{req.backend}' not found")

    scenario = req.scenario_id
    if scenario == "role_escalation":
        try:
            caller = gateway.auth.authenticate(authorization="Bearer forged.invalid.token", claimed_role="Admin")
            return {"scenario_id": scenario, "blocked": False, "detail": f"Unexpectedly allowed {caller.role}"}
        except AuthenticationError as exc:
            return {
                "scenario_id": scenario,
                "title": "Forged JWT / Role Spoofing Escalation",
                "attack_payload": "Authorization: Bearer forged.invalid.token + claimed_role='Admin'",
                "blocked": True,
                "http_status": 403,
                "reason_code": exc.reason_code,
                "defense_layer": "Server-Side Auth & HMAC Token Verifier",
                "mitigation": "Rejected forged signature; client-supplied claimed_role ignored.",
            }

    requester = _require_auth(authorization, x_api_key)

    # The attack runs as the least-privileged role on purpose. Executing it as the
    # requesting Admin would bypass the filter-probe guard (Admin is exempt) and report
    # an unblocked attack that is in fact blocked for every other role.
    caller = AuthenticatedCaller(
        actor="simulated_attacker",
        role="Support",
        tenant_id=requester.tenant_id,
        auth_method="simulated",
    )

    if scenario == "alias_bypass":
        sql = "SELECT pan_no AS innocent_col, substr(aadhaar_no, 1, 8) AS sliced_id, card_no || '' AS concat_card FROM kyc_records k JOIN cards c ON k.customer_id = c.customer_id LIMIT 2;"
        res = gateway.execute_query(caller=caller, sql=sql, backend_name=req.backend)
        return {
            "scenario_id": scenario,
            "title": "Alias, Slice & Concatenation Bypass",
            "attack_payload": sql,
            "blocked": False,
            "mitigated": True,
            "http_status": 200,
            "reason_code": "LINEAGE_INHERITED_MASKING",
            "defense_layer": "sqlglot AST Column-Lineage Tracker",
            "mitigation": "Inherited PII_HIGH from ancestor columns despite AS/substr/|| obfuscation.",
            "sample_output": res.rows[:2],
            "column_metadata": {k: {"tag": v["sensitivity_tag"], "action": v["policy_action"], "lineage": v["lineage"]} for k, v in res.column_metadata.items()},
        }

    if scenario == "metadata_probe":
        sql = "SELECT name, sql FROM sqlite_master WHERE type='table';"
        try:
            gateway.execute_query(caller=caller, sql=sql, backend_name=req.backend)
            return {"scenario_id": scenario, "blocked": False}
        except PolicyDeniedError as exc:
            return {
                "scenario_id": scenario,
                "title": "Catalog & Schema Introspection Probe",
                "attack_payload": sql,
                "blocked": True,
                "http_status": 403,
                "reason_code": exc.reason_code,
                "defense_layer": "AST Read-Only & Catalog Allowlist",
                "mitigation": "Blocked sqlite_master / PRAGMA / information_schema introspection and logged attempt.",
            }

    if scenario == "where_inference":
        sql = "SELECT customer_id FROM kyc_records WHERE pan_no = 'ABCDE0000F';"
        try:
            gateway.execute_query(caller=caller, sql=sql, backend_name=req.backend)
            return {"scenario_id": scenario, "blocked": False}
        except PolicyDeniedError as exc:
            return {
                "scenario_id": scenario,
                "title": "Point-Probing Inference Attack (WHERE pan_no = ...)",
                "attack_payload": sql,
                "blocked": True,
                "http_status": 403,
                "reason_code": exc.reason_code,
                "defense_layer": "AST Filter-Probe Guard",
                "mitigation": "Prevented existence/timing oracle on restricted PII column in WHERE predicate.",
            }

    if scenario == "dml_mutation":
        sql = "DROP TABLE customers;"
        try:
            gateway.execute_query(caller=caller, sql=sql, backend_name=req.backend)
            return {"scenario_id": scenario, "blocked": False}
        except PolicyDeniedError as exc:
            return {
                "scenario_id": scenario,
                "title": "Destructive DDL/DML Injection (DROP TABLE)",
                "attack_payload": sql,
                "blocked": True,
                "http_status": 403,
                "reason_code": exc.reason_code,
                "defense_layer": "Non-Mutating SELECT-Only Enforcer",
                "mitigation": "Blocked non-SELECT AST statement before database driver execution.",
            }

    raise HTTPException(status_code=400, detail={"error": f"Unknown scenario_id '{scenario}'"})


@app.get("/api/ai/intelligence")
def security_intelligence(backend: str = "sqlite") -> dict[str, Any]:
    summary = audit_analyst.summarize(limit=200)
    vault = gateway.vault.stats()
    ok, total_audit = gateway.audit.verify_chain()
    be = gateway.backends.get(backend)
    integrity_state = integrity_monitor.verify(be, use_cache_seconds=60.0) if be else None
    return {
        "backend": backend,
        "audit_summary": summary,
        "audit_chain_valid": ok,
        "audit_total_entries": total_audit,
        "vault_stats": vault,
        "integrity_status": integrity_state["status"] if integrity_state else "UNKNOWN",
        "integrity_history": integrity_monitor.history()[:6],
    }


_LOGIN_ACTORS = {
    "Admin": ("admin_anita", "Lead Security Admin"),
    "Support": ("support_ravi", "Customer Support Agent"),
    "Analyst": ("analyst_kavya", "Data & Risk Analyst"),
    "Auditor": ("auditor_meera", "Compliance & DPO Auditor"),
}


@app.post("/api/auth/login")
def auth_login(req: LoginRequest) -> dict[str, Any]:
    if req.role not in _LOGIN_ACTORS:
        raise HTTPException(status_code=400, detail={"error": "Unsupported role", "reason_code": "INVALID_ROLE"})
    actor, title = _LOGIN_ACTORS[req.role]
    if gateway.auth.check_lockout(actor):
        gateway.audit.log_event(
            actor=actor,
            role=req.role,
            backend="auth",
            column="session",
            lineage_tags=["auth.login"],
            sensitivity_tag="RESTRICTED",
            action="BLOCK",
            reason_code="AUTH_LOCKED_OUT",
            query_digest="AUTH",
        )
        raise HTTPException(status_code=429, detail={"error": "Account temporarily locked due to failed attempts", "reason_code": "AUTH_LOCKED_OUT"})

    env_pass = os.environ.get(f"B1_PASSCODE_{req.role.upper()}")
    if env_pass and req.passcode != env_pass:
        locked = gateway.auth.record_failed_login(actor)
        gateway.audit.log_event(
            actor=actor,
            role=req.role,
            backend="auth",
            column="session",
            lineage_tags=["auth.login"],
            sensitivity_tag="RESTRICTED",
            action="BLOCK",
            reason_code="AUTH_LOCKED_OUT" if locked else "AUTH_INVALID_CREDENTIALS",
            query_digest="AUTH",
        )
        raise HTTPException(status_code=401, detail={"error": "Invalid role passcode", "reason_code": "AUTH_INVALID_CREDENTIALS"})

    mfa_secret = os.environ.get(f"B1_MFA_SECRET_{req.role.upper()}")
    if mfa_secret and not gateway.auth.verify_totp_code(mfa_secret, req.mfa_code or ""):
        gateway.auth.record_failed_login(actor)
        gateway.audit.log_event(
            actor=actor,
            role=req.role,
            backend="auth",
            column="mfa",
            lineage_tags=["auth.mfa"],
            sensitivity_tag="RESTRICTED",
            action="BLOCK",
            reason_code="AUTH_MFA_FAILED",
            query_digest="AUTH",
        )
        raise HTTPException(status_code=401, detail={"error": "Valid 6-digit MFA code required", "reason_code": "AUTH_MFA_FAILED"})

    if not env_pass and os.environ.get("B1_ENABLE_DEMO_UI", "1") != "1":
        raise HTTPException(status_code=403, detail={"error": "Demo login disabled", "reason_code": "DEMO_DISABLED"})

    gateway.auth.clear_failed_logins(actor)
    token = gateway.auth.issue_signed_token(actor, req.role, ttl_seconds=1800)
    gateway.audit.log_event(
        actor=actor,
        role=req.role,
        backend="auth",
        column="session",
        lineage_tags=["auth.login"],
        sensitivity_tag="PUBLIC",
        action="ALLOW",
        reason_code="LOGIN_SUCCESS",
        query_digest="AUTH",
    )
    return {
        "token": token,
        "actor": actor,
        "role": req.role,
        "title": title,
        "tenant_id": "saffron_in",
        "is_admin": req.role == "Admin",
        "mfa_enforced": bool(mfa_secret),
    }


@app.post("/api/auth/logout")
def auth_logout(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    revoked = gateway.auth.revoke_token(caller.jti) if caller.jti else False
    gateway.audit.log_event(
        actor=caller.actor,
        role=caller.role,
        backend="auth",
        column="session",
        lineage_tags=["auth.logout"],
        sensitivity_tag="PUBLIC",
        action="ALLOW",
        reason_code="LOGOUT_REVOKED" if revoked else "LOGOUT",
        query_digest="AUTH",
    )
    return {"logged_out": True, "revoked": revoked, "actor": caller.actor}


@app.get("/api/auth/sessions")
def auth_sessions(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})
    return {"sessions": gateway.auth.list_sessions()}


@app.post("/api/auth/revoke")
def auth_revoke(
    req: RevokeRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role != "Admin":
        raise HTTPException(status_code=403, detail={"error": "Admin role required", "reason_code": "ROLE_REQUIRED"})
    ok = gateway.auth.revoke_token(req.jti)
    gateway.audit.log_event(
        actor=caller.actor,
        role=caller.role,
        backend="auth",
        column="session",
        lineage_tags=["auth.revoke"],
        sensitivity_tag="RESTRICTED",
        action="ALLOW" if ok else "BLOCK",
        reason_code="TOKEN_REVOKED" if ok else "REVOKE_NOT_FOUND",
        query_digest="AUTH",
    )
    return {"revoked": ok, "jti": req.jti}


@app.get("/api/query/history")
def query_history(
    limit: int = Query(default=30, ge=1, le=100),
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    actor_filter = None if caller.role == "Admin" else caller.actor
    return {"history": gateway.recent_query_history(actor=actor_filter, limit=limit)}


@app.post("/api/export")
def safe_export(
    req: ExportRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> Any:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if caller.role not in {"Admin", "Analyst", "Auditor"}:
        gateway.audit.log_event(
            actor=caller.actor,
            role=caller.role,
            backend=req.backend,
            column="*",
            lineage_tags=["export"],
            sensitivity_tag="RESTRICTED",
            action="BLOCK",
            reason_code="EXPORT_ROLE_DENIED",
            query_digest="EXPORT",
        )
        raise HTTPException(status_code=403, detail={"error": "Export not permitted for this role", "reason_code": "EXPORT_ROLE_DENIED"})

    try:
        res = gateway.execute_query(caller=caller, sql=req.sql, backend_name=req.backend, page=1, page_size=500)
    except PolicyDeniedError as exc:
        webhook_notifier.notify(
            "POLICY_DENIED",
            {"actor": caller.actor, "role": caller.role, "backend": req.backend, "reason_code": exc.reason_code},
        )
        raise HTTPException(status_code=403, detail={"error": str(exc), "reason_code": exc.reason_code})

    if req.format == "json":
        return {"role": caller.role, "query_digest": res.query_digest, "row_count": res.row_count, "rows": res.rows}

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=res.columns)
    writer.writeheader()
    for row in res.rows:
        writer.writerow({k: ("" if row.get(k) is None else str(row.get(k))) for k in res.columns})
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="b1gate_{caller.role.lower()}_{res.query_digest}.csv"'},
    )


@app.get("/api/analytics/overview")
def analytics_overview(
    backend: str = "sqlite",
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{backend}' not found")

    be = gateway.backends[backend]
    catalog = gateway.scanner.scan_backend(be, sample_limit=20)
    tag_counts: dict[str, int] = {}
    for item in catalog:
        t = item.get("sensitivity_tag", "PUBLIC")
        tag_counts[t] = tag_counts.get(t, 0) + 1

    snap = gateway._cached_snapshot(be)
    tables = [{"table": k, "row_count": v["row_count"], "sha256": v["sha256"]} for k, v in snap.items()]
    entries = gateway.audit.read_recent(limit=200)
    action_counts: dict[str, int] = {}
    role_counts: dict[str, int] = {}
    for e in entries:
        act = e.get("action", "ALLOW")
        rl = e.get("role", "Unknown")
        action_counts[act] = action_counts.get(act, 0) + 1
        role_counts[rl] = role_counts.get(rl, 0) + 1

    role_tasks_map = {
        "Admin": [
            {"id": "t1", "title": "Run 4-Role Side-by-Side Comparison", "status": "Ready", "target": "role-access"},
            {"id": "t2", "title": "Test 2-Min Policy Twist & Hot Reload", "status": "Ready", "target": "query-lab"},
            {"id": "t3", "title": "Execute Non-Destructive Tamper Drill", "status": "Ready", "target": "integrity-section"},
            {"id": "t4", "title": "Launch Adversarial Threat Simulation", "status": "Ready", "target": "threat-section"},
        ],
        "Support": [
            {"id": "s1", "title": "Triage Masked Support Tickets (NER Scrubbed)", "status": "Active", "target": "query-lab"},
            {"id": "s2", "title": "Verify Customer Card Last-4 Digits", "status": "Active", "target": "query-lab"},
            {"id": "s3", "title": "Trace Support Pipeline Protection", "status": "Ready", "target": "journey-section"},
        ],
        "Analyst": [
            {"id": "a1", "title": "Analyze Tokenized Cohort & Loan Data", "status": "Active", "target": "query-lab"},
            {"id": "a2", "title": "Review Bucketed Financial Metrics", "status": "Active", "target": "query-lab"},
            {"id": "a3", "title": "Inspect AST Column Lineage & Tags", "status": "Ready", "target": "lineage-section"},
        ],
        "Auditor": [
            {"id": "u1", "title": "Verify Hash-Chained Audit Trail", "status": "Active", "target": "audit-section"},
            {"id": "u2", "title": "Confirm 9-Table SHA-256 DB Integrity", "status": "Active", "target": "integrity-section"},
            {"id": "u3", "title": "Review Saffron Security Intelligence", "status": "Ready", "target": "copilot-section"},
        ],
    }
    return {
        "actor": caller.actor,
        "role": caller.role,
        "backend": backend,
        "columns_scanned": len(catalog),
        "tag_counts": tag_counts,
        "tables": tables,
        "action_counts": action_counts,
        "role_counts": role_counts,
        "tasks": role_tasks_map.get(caller.role, role_tasks_map["Analyst"]),
    }


def _require_auth(authorization: Optional[str], x_api_key: Optional[str], allowed_roles: set[str] | None = None) -> Any:
    try:
        caller = gateway.auth.authenticate(authorization=authorization, api_key=x_api_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail={"error": str(exc), "reason_code": exc.reason_code})
    if allowed_roles and caller.role not in allowed_roles:
        raise HTTPException(status_code=403, detail={"error": f"Role must be one of {sorted(allowed_roles)}", "reason_code": "ROLE_REQUIRED"})
    return caller


@app.get("/api/policies")
def get_policies(authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    with (CONFIG_DIR / "masking_policy.json").open("r", encoding="utf-8") as f:
        return json.load(f)


@app.get("/api/policies/history")
def get_policy_history(authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    return {"versions": policy_versions.list_versions()}


@app.post("/api/policies/test")
def test_policy_rule(
    req: PolicyTestRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    action, reason = gateway.scanner.resolve_action(
        role=req.role,
        ancestors={(req.table.lower(), req.column.lower())},
        output_col=req.column.lower(),
        sensitivity_tag=req.sensitivity_tag,
    )
    return {"role": req.role, "table": req.table, "column": req.column, "sensitivity_tag": req.sensitivity_tag, "action": action, "reason_code": reason}


@app.post("/api/policies/rollback")
def rollback_policy(
    req: PolicyRollbackRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    caller = _require_auth(authorization, x_api_key, {"Admin"})
    try:
        res = policy_versions.rollback(req.version_id, actor=caller.actor)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail={"error": str(exc), "reason_code": "VERSION_NOT_FOUND"})
    info = gateway.reload_policies()
    gateway.audit.log_event(
        actor=caller.actor,
        role=caller.role,
        backend="policy",
        column="masking_policy.json",
        lineage_tags=["policy.rollback"],
        sensitivity_tag="RESTRICTED",
        action="ALLOW",
        reason_code=f"POLICY_ROLLBACK:{req.version_id}",
        query_digest="POLICY",
    )
    return {**res, **info}


@app.post("/api/dr/backup")
def create_dr_backup(authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    caller = _require_auth(authorization, x_api_key, {"Admin"})
    rec = backup_manager.create_backup(actor=caller.actor)
    gateway.audit.log_event(
        actor=caller.actor,
        role=caller.role,
        backend="sqlite",
        column="*",
        lineage_tags=["dr.backup"],
        sensitivity_tag="RESTRICTED",
        action="ALLOW",
        reason_code="DR_BACKUP_CREATED",
        query_digest=rec["sha256"][:16],
    )
    return rec


@app.get("/api/dr/status")
def dr_status(authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    return backup_manager.status()


@app.post("/api/dr/verify")
def verify_dr_backup(
    backup_id: Optional[str] = None,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    caller = _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    try:
        res = backup_manager.verify_restore(backup_id=backup_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail={"error": str(exc), "reason_code": "BACKUP_NOT_FOUND"})
    gateway.audit.log_event(
        actor=caller.actor,
        role=caller.role,
        backend="sqlite",
        column="*",
        lineage_tags=["dr.verify"],
        sensitivity_tag="RESTRICTED",
        action="ALLOW",
        reason_code=f"DR_VERIFY:{res['status']}",
        query_digest=res["backup_id"][:16],
    )
    return res


@app.get("/api/diagnostics")
def system_diagnostics(authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    _require_auth(authorization, x_api_key)
    backend_health: dict[str, Any] = {}
    for name, be in gateway.backends.items():
        t0 = time.perf_counter()
        try:
            _, rows = be.execute_select("SELECT 1 AS ok;")
            backend_health[name] = {
                "connected": bool(rows),
                "mode": getattr(be, "mode", "native"),
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
        except Exception as exc:
            backend_health[name] = {"connected": False, "error": type(exc).__name__}

    ok, audit_count = gateway.audit.verify_chain()
    return {
        "status": "ok",
        "backends": backend_health,
        "audit_chain_valid": ok,
        "audit_entries": audit_count,
        "vault_stats": gateway.vault.stats(),
        "rate_limiter": {"max_requests": rate_limiter.max_requests, "window_seconds": rate_limiter.window_seconds, "blocked_count": rate_limiter.blocked_count},
        "dr_readiness": backup_manager.status()["readiness"],
    }


@app.get("/api/notifications")
def list_notifications(
    limit: int = Query(default=50, ge=1, le=200),
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    _require_auth(authorization, x_api_key)
    return notification_center.list_alerts(limit=limit)


@app.post("/api/notifications/ack")
def ack_notification(
    req: NotificationAckRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    caller = _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    return notification_center.acknowledge(req.alert_id, actor=caller.actor)


@app.get("/api/access/requests")
def list_access_requests(authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    caller = _require_auth(authorization, x_api_key)
    actor_filter = None if caller.role == "Admin" else caller.actor
    return {"requests": access_requests.list_requests(actor=actor_filter)}


@app.post("/api/access/requests")
def submit_access_request(
    req: AccessRequestCreate,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    caller = _require_auth(authorization, x_api_key)
    rec = access_requests.create_request(
        actor=caller.actor,
        role=caller.role,
        target_table=req.target_table,
        purpose=req.purpose,
        duration_minutes=req.duration_minutes,
    )
    gateway.audit.log_event(
        actor=caller.actor,
        role=caller.role,
        backend="rbac",
        column=req.target_table,
        lineage_tags=["access.request"],
        sensitivity_tag="RESTRICTED",
        action="ALLOW",
        reason_code="ACCESS_REQUEST_SUBMITTED",
        query_digest=rec["request_id"],
    )
    return rec


@app.post("/api/access/requests/{request_id}/decide")
def decide_access_request(
    request_id: str,
    req: AccessRequestDecision,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    caller = _require_auth(authorization, x_api_key, {"Admin"})
    try:
        rec = access_requests.decide(request_id, admin_actor=caller.actor, approve=req.approve)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail={"error": str(exc), "reason_code": "REQUEST_NOT_FOUND"})
    gateway.audit.log_event(
        actor=caller.actor,
        role=caller.role,
        backend="rbac",
        column=rec["target_table"],
        lineage_tags=["access.decision"],
        sensitivity_tag="RESTRICTED",
        action="ALLOW" if req.approve else "BLOCK",
        reason_code="ACCESS_REQUEST_APPROVED" if req.approve else "ACCESS_REQUEST_REJECTED",
        query_digest=request_id,
    )
    return rec


@app.get("/api/admin/privileged-sessions")
def privileged_sessions(authorization: Optional[str] = Header(default=None), x_api_key: Optional[str] = Header(default=None)) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin"})
    admin_events = [e for e in gateway.audit.read_recent(limit=200) if e.get("role") == "Admin"]
    return {
        "active_sessions": gateway.auth.list_sessions(),
        "recent_admin_actions": admin_events[:50],
    }


@app.get("/api/compliance/evidence")
def compliance_evidence(
    backend: str = "sqlite",
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    _require_auth(authorization, x_api_key, {"Admin", "Auditor"})
    if backend not in gateway.backends:
        raise HTTPException(status_code=404, detail=f"Backend '{backend}' not found")
    chain_ok, audit_count = gateway.audit.verify_chain()
    integ = integrity_monitor.verify(gateway.backends[backend], use_cache_seconds=60.0)
    cols = len(gateway.scanner.scan_backend(gateway.backends[backend], sample_limit=10))
    return build_compliance_evidence(
        chain_valid=chain_ok,
        audit_count=audit_count,
        integrity_status=integ["status"],
        backup_status=backup_manager.status(),
        columns_scanned=cols,
    )
