# b1gate — Saffron Bank Zero-Trust PII Masking Gateway (`BFSI-01`)

> **TL;DR for Reviewers:** `b1gate` is a **deterministic, zero-trust SQL data boundary** for **Saffron Bank** (9 tables) across **SQLite**, **PostgreSQL**, and **MySQL**. Core PII tagging, AST column-lineage enforcement, and role-based masking are **100% rule-based and offline** (`sqlglot` + regex + local NER). The optional agentic AI layer runs under a **capped `agent` role** (never `Admin`), defaults to an **offline deterministic stub** (`B1_AI_PROVIDER=stub`), and never receives raw PII.
>
> **Live Render Deployment:** `https://b1gate.onrender.com` (SQLite + managed PostgreSQL `b1gate-db` + MySQL dialect adapter).

---

## Submission package (`BFSI-01`)

The organisers' zip is built from a fresh clone of this repository:

```bash
python scripts/package_submission.py --team-id <TeamID> --usecase-id BFSI01 --verify
```

```text
<TeamID>_BFSI01.zip
├── README.md          # this file
├── .gitignore
└── FULL_CODE/         # every tracked file: b1gate/, tests/, config/, data/, docs/, reports/
```

`FULL_CODE/` is self-contained: `pip install -r FULL_CODE/requirements.txt`, then
`python FULL_CODE/cli.py selftest` and `uvicorn b1gate.app:app` from inside that folder.
No credentials are shipped — `config/users.json` names the environment variables
(`B1_KEY_ADMIN`, …) that hold them; copy `.env.example` to `.env` to set your own.

---

## 1. Problem Statement & Core Guarantee

Financial teams (`Admin`, `Support`, `Analyst`, `Auditor`) query the same interconnected customer database (`customers`, `kyc_records`, `international_customers`, `accounts`, `cards`, `transactions`, `support_tickets`, `loan_applications`, `branches`). Copying or mutating production tables is unsafe, and naive output-column masking fails when queries rename (`AS x`), slice (`substr()`), concatenate (`||`), nest, or `UNION` protected columns.

`b1gate` guarantees:
1. **Zero Data Mutation:** Read-only SQLite (`mode=ro`, `PRAGMA query_only=ON`, 5s `progress_handler` timeout), PostgreSQL (`readonly=True`), and MySQL (`SET SESSION TRANSACTION READ ONLY`) connections + streaming SHA-256 table checksums before/after queries.
2. **AST Column-Lineage Enforcement:** Every projected expression inherits the strictest sensitivity tag from all ancestor `(table, column)` sources.
3. **Zero Raw PII in Prompts, Exports, or Logs:** Hash-chained JSONL audit trail (`prev_hash -> entry_hash`), `PromptScrubber`, and outbound leak sweep ensure no raw PII leaks.
4. **4-Role Server-Side Auth & Hardening:** Signed HMAC-SHA256 `b1.<payload>.<sig>` tokens with `jti` revocation (`/api/auth/logout`, `/api/auth/revoke`), optional RFC 6238 TOTP MFA (`B1_MFA_SECRET_*`), failed-login lockout, and sliding-window API rate limiting.

---

## 2. Repository Structure

```text
b1-pii-masking-gateway/
├── b1gate/
│   ├── app.py                   # FastAPI server, rate-limiter & security headers, 35+ endpoints
│   ├── auth.py                  # Server-side identity, HMAC tokens, jti revocation, TOTP MFA, lockout
│   ├── security.py              # Thread-safe SlidingWindowRateLimiter
│   ├── lineage.py               # sqlglot AST parser: SELECT/UNION allowlist, lineage, probe guard
│   ├── scanner.py               # Schema + sample auto-scanner (120 cols) + LocalNER integration
│   ├── ner.py                   # Lightweight deterministic NER (PERSON, ADDRESS) for free text
│   ├── crypto.py                # Keyed HMAC-SHA256, 96-bit scoped RAM TokenVault, partial/bucket/scrub
│   ├── audit.py                 # Tamper-evident hash-chained JSONL audit log (zero raw PII)
│   ├── integrity.py             # 9-table SHA-256 Digital Integrity Vault + non-destructive tamper drill
│   ├── policy_history.py        # Policy version snapshots & rollback for masking_policy.json
│   ├── backup.py                # Online SQLite backup & isolated restore verification
│   ├── enterprise.py            # Real audit notifications, access request workflow, compliance evidence
│   ├── observability.py         # Prometheus /metrics exporter & non-blocking webhook alerts
│   ├── bootstrap.py             # Auto-bootstrap 9-table schema in SQLite and empty PostgreSQL DBs
│   ├── gateway.py               # Zero-trust orchestrator, pagination, history, burst & purpose-drift guard
│   ├── backends/
│   │   ├── base.py              # Approved 9-table list, dialect normalization, streaming SHA-256
│   │   ├── sqlite_backend.py    # Read-only SQLite URI backend with query timeout
│   │   ├── postgres_backend.py  # Read-only PostgreSQL backend (quoted "CARD_REF", JSONB, Decimal)
│   │   ├── mysql_backend.py     # Read-only MySQL 8.0 backend (utf8mb4)
│   │   └── dialect_adapter.py   # Zero-config sqlglot Postgres/MySQL dialect adapter when external DSN absent
│   └── ai/
│       ├── llm_client.py        # LLMClient interface (offline DeterministicStubLLM + opt-in hosted)
│       ├── prompt_guard.py      # PromptScrubber blocking raw PII from leaving trust boundary
│       ├── copilot.py           # Agentic GatewayCopilot (self-heal) & PolicyTwistCopilot
│       └── audit_analyst.py     # Statistical anomaly detector over the audit hash chain
├── config/
│   ├── pii_patterns.json        # Synthetic-aware regexes (PAN, Aadhaar, SSN, Card, IFSC, UPI, GSTIN, Passport, Voter ID, DL)
│   ├── masking_policy.json      # Role/tag/column policies + burst/purpose rules (hot-reloadable)
│   └── users.json               # Server-side actor/role mappings (keys read from env vars)
├── static/index.html            # 4-Role Login, Session Splash, Cmd+K Palette, Demo Tour, 6 Signature Features & Admin Console
├── tests/                       # 63 automated tests (security, signature features, Tracks A-D, AI/NER, 3-backend parity)
├── cli.py                       # Headless CLI (scan, query, compare, copilot, twist, integrity, verify-audit)
├── postman_collection.json      # Importable Postman v2.1 API suite
├── .env.example                 # Template env configuration (no committed secrets)
├── pyproject.toml               # Package metadata & Vercel FastAPI entrypoint
└── requirements.txt             # Python dependencies (including gunicorn, psycopg2-binary, PyMySQL, sqlglot)
```

---

## 3. Role Policy Matrix

| Sensitivity Tag | `Admin` | `Support` | `Analyst` | `Auditor` | `agent` (Capped AI Role) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`PII_HIGH`** (`pan_no`, `aadhaar_no`, `ssn`, `CARD_NO`, `col_7`) | `ALLOW` | `REDACT` (`CARD_NO`: `PARTIAL`) | `TOKENIZE` (`TOK_...`) | `REDACT` | `REDACT` |
| **`PII_MODERATE`** (`cust_nm`, `mob_no`, `emailid`, `us_addr`) | `ALLOW` | `PARTIAL` (`******1234`) | `REDACT` | `REDACT` | `REDACT` |
| **`FINANCIAL_CONFIDENTIAL`** (`curr_bal`, `CREDIT_LIMIT`, `declared_income_inr`) | `ALLOW` | `REDACT` | `BUCKET` (`100K - 500K`) | `REDACT` | `REDACT` |
| **`JOIN_KEY`** (`customer_id`, `account_no`, `LINKED_ACCT`) | `ALLOW` | `PARTIAL` / `ALLOW` | `HASH` (Keyed `HMAC-SHA256`) | `HASH` | `TOKENIZE` |
| **`FREE_TEXT`** (`ticket_text`, `notes`, `remarks`, `extra_info`, `kyc_meta`) | `ALLOW` | `FREE_TEXT_SCRUB` (+ NER) | `FREE_TEXT_SCRUB` (+ NER) | `REDACT` | `FREE_TEXT_SCRUB` (+ NER) |

---

## 4. Setup, Environment & Database Configuration

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Key environment variables (never commit `.env` or real secrets):
- `B1_DB_PATH`: Path to SQLite DB (default `./data/saffron_bank.db`, auto-bootstrapped if absent).
- `B1_PG_DSN` / `SAFFRON_PG_DSN` / `DATABASE_URL`: PostgreSQL DSN. If the target PostgreSQL database is empty, `ensure_postgres_db()` automatically creates all 9 tables and seeds synthetic records. If no external PostgreSQL DSN is reachable, `SQLiteDialectAdapter` (`mode: embedded_dialect_adapter`) maintains dialect parity.
- `B1_MYSQL_DSN` / `MYSQL_URL`: Optional MySQL 8.0 DSN (`mysql://user:pass@host:3306/saffron_bank`). Falls back to `SQLiteDialectAdapter` (`mode: embedded_dialect_adapter`) when no external MySQL server is configured.
- `B1_AUTH_SECRET`, `B1_HMAC_PEPPER`, `B1_KEY_*`, `B1_PASSCODE_*`, `B1_MFA_SECRET_*`: Server-side signing/pepper/API/passcode/TOTP secrets.
- `B1_RATE_LIMIT_MAX` / `B1_RATE_LIMIT_WINDOW`: Per-endpoint sliding-window rate limit (default `240` req / `60s`).
- `B1_ALERT_WEBHOOK_URL`: Optional webhook URL for non-blocking `POLICY_DENIED` alerts.
- `B1_AI_PROVIDER`: `stub` (default, offline) or `hosted`.

### Run Locally
```bash
B1_PG_DSN="dbname=saffron_bank" .venv/bin/uvicorn b1gate.app:app --port 8000
```

### Render Production Command
- **Build:** `pip install -r requirements.txt`
- **Start:** `gunicorn b1gate.app:app -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:$PORT`

---

## 5. API Endpoints Reference

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /api/health` | Public | Engine status, active backends, and `backend_modes` (`native` vs `embedded_dialect_adapter`) |
| `POST /api/auth/login` | Passcode/MFA/Demo | Issues signed `b1.<payload>.<sig>` token for `Admin`, `Support`, `Analyst`, or `Auditor` |
| `POST /api/auth/logout` | `Bearer` / `X-API-Key` | Revokes caller's `jti` token immediately and logs logout |
| `GET /api/auth/sessions` / `POST /api/auth/revoke` | `Admin` | List active sessions & revoke tokens |
| `GET /api/analytics/overview` | Authenticated | Role-scoped sensitivity counts, 9-table counts, and role tasks |
| `GET /api/scan` | `Bearer` / `X-API-Key` | Auto-tag all 9 tables (`120` columns) from schema metadata, samples, and NER. Gated: the report carries up to 3 sampled raw values per column, so an anonymous call was a PII sample feed |
| `POST /api/query` | `Bearer` / `X-API-Key` | Execute read-only SQL with AST lineage, pagination (`page`, `page_size`), timeout & audit |
| `GET /api/query/history` | Authenticated | Caller-scoped (or all for `Admin`) recent query execution history |
| `POST /api/export` | `Admin`/`Analyst`/`Auditor` | Permission-gated masked CSV/JSON export (`403` for `Support`) |
| `POST /api/compare` | Tokens / Keys | Run same SQL across all 4 roles with before/after DB checksums |
| `POST /api/journey` | `Bearer` / `X-API-Key` | 6-stage Live Data Protection Journey trace with per-stage latency |
| `POST /api/lineage` | `Bearer` / `X-API-Key` | Interactive AST column-lineage graph & 4-role policy actions (gated: it echoes the parsed query and its tags) |
| `POST /api/threats/simulate` | `Bearer` / `X-API-Key` | 5 controlled adversarial scenarios (`alias_bypass`, `metadata_probe`, `where_inference`, `role_escalation`, `dml_mutation`) |
| `GET /api/integrity` / `POST /api/integrity/baseline` / `POST /api/integrity/tamper-demo` | `Bearer` / `Admin` | 9-table SHA-256 verification, baseline capture, and non-destructive 1-byte tamper drill |
| `GET /api/audit` / `GET /api/audit/verify` / `GET /api/vault/stats` | `Admin`+`Auditor` | Recent audit entries + tamper-evident hash-chain verification. Gated: the feed names the actor, role, backend and reason code of every blocked probe, which is a free oracle for timing the next attempt |
| `GET /api/policies` / `GET /api/policies/history` / `POST /api/policies/test` / `POST /api/policies/rollback` / `POST /api/policies/reload` | `Admin` / `Auditor` | Policy inspection, dry-run rule testing, version history, rollback, and hot-reload |
| `POST /api/dr/backup` / `GET /api/dr/status` / `POST /api/dr/verify` | `Admin` / `Auditor` | Online SQLite backup + isolated restore & `PRAGMA integrity_check` verification |
| `GET /api/notifications` / `POST /api/notifications/ack` | Authenticated / `Admin`+`Auditor` | Real audit-derived security alerts & acknowledgement |
| `GET /api/access/requests` / `POST /api/access/requests` / `POST /api/access/requests/{id}/decide` | Authenticated / `Admin` | Temporary elevated access request & approval workflow |
| `GET /api/diagnostics` / `GET /api/compliance/evidence` | Authenticated / `Admin`+`Auditor` | Live backend latency/connectivity diagnostics & ISO 27001 / SOC 2 / PCI DSS technical evidence |
| `POST /api/ai/copilot` / `GET /api/ai/intelligence` | Authenticated / Public | Keyless Agentic Copilot (capped `agent` role + self-heal) & aggregated security brief |
| `GET /metrics` | Public | Prometheus `0.0.4` metrics (`b1gate_audit_events_total`, `b1gate_audit_chain_valid`, `b1gate_vault_active_tokens`) |

---

## 6. Verification & Test Suite

```bash
B1_PG_DSN="dbname=saffron_bank" .venv/bin/pytest -q
```

**423 automated tests**, all offline (no network, no API key). 400 pass on a sqlite-only
checkout; the other 23 need `B1_PG_DSN` / `B1_MYSQL_DSN` and run in CI, which brings
`b1gate` to **99.0% line coverage (3027/3058)** — 90.8% without a database server. The 31
lines that remain uncovered are PostgreSQL connection-loss handlers, `__main__` guards and
defensive `return` branches that only a corrupted install can reach.

- `tests/test_api_endpoints.py`: every HTTP route through `TestClient` — auth (passcode, MFA, lockout, demo switch), `/api/audit` + `/api/vault/stats` gating, scan, query/journey/compare/export, threat arena, policy twist + history, tamper drill.
- `tests/test_offline_paths.py`: masking actions and partial-mask shapes, token vault TTL/purge, integrity baseline drift, the hosted LLM client against a real TLS server (and its stub fallback), self-test reporting on a broken chain.
- `tests/test_b1gate_security.py`: AST alias/slice/concat/`UNION` lineage, misnamed `col_7` & `extra_info`, `403` metadata/`WHERE` probes, `401`/`403` auth & role-override checks, 5,500-row collision-free token vault, SQLite vs. PostgreSQL parity.
- `tests/test_enterprise_hardening.py`: Token revocation, RFC 6238 TOTP MFA, failed-login lockout, rate limiter, pagination, permission-gated CSV export, policy versioning/rollback, DR backup/restore verification, diagnostics, real notifications, access request workflow, and compliance evidence.
- `tests/test_signature_features.py`: 4-role login, analytics overview, 6-stage journey, interactive lineage, threat simulation arena, non-destructive tamper drill, and security intelligence.
- `tests/test_tracks_abcd.py`: Persistent PG audit/baseline hooks, expanded Indian PII patterns (`GSTIN`, `VOTER_ID`, `DRIVING_LICENCE`), Hindi/Telugu NER cues, `/metrics`, webhook no-op, and UI smoke checks.
- `tests/test_route_contract.py`: the HTTP contract of every route — anonymous, forged and wrong-role matrices for all gated endpoints, the exact `401` vs `403` split, error codes, and response shapes.
- `tests/test_failure_paths.py`: corrupt audit seal, unreachable Postgres/MySQL at boot, missing and tampered backups, policy rollback, a checkpoint that cannot be written, and an app import with the database down.
- `tests/test_engine_edges.py`: CTE/star/subquery lineage, a write hidden inside a `SELECT`, junit and coverage inputs, self-test denial reporting, self-heal heuristics, and the SQLite dialect fallback.
- `tests/test_ai_and_ner.py`, `tests/test_backend_parity.py`, `tests/test_sql_guard.py`, `tests/test_synthetic_pii.py`, `tests/test_masking_roles.py`, `tests/test_security_controls.py`.

---

## 7. Repeatable Hackathon Demo Sequence (Live URL)

1. Open `https://b1gate.onrender.com` and sign in via **Lead Security Admin (Separate Demo Mode)** (`admin_anita`).
2. Switch backend dropdown to **POSTGRES** (`b1gate-db`) and run the **Cards (`"CARD_NO"` & `"CUSTOMER_ID"`)** preset across all 4 roles (`Admin`, `Support`, `Analyst`, `Auditor`) to show live role-specific masking.
3. Click **Trace Journey** (`Protection Journey`) and **Analyze Query Lineage** (`Data Lineage`) to show AST ancestor tracking.
4. Click **Twist: Redact card_no** and re-run to demonstrate hot-reloadable policy updates in 2 seconds, then click **Reset: Partial card_no**.
5. In **Threat Arena**, trigger **WHERE Point-Probing** and **Forged JWT Role Spoof** (`HTTP 403`), then inspect **Audit Trail** (`Zero Raw PII`) and **Digital Integrity Vault** (**Tamper Drill** + **Re-Verify**).
6. Click **Switch Role** → sign in as **Support** or **Analyst** to prove non-Admin sessions are strictly scoped to their own role and cannot access Admin demo controls.

---

## 8. Known Limitations

- Managed MySQL (`B1_MYSQL_DSN`) is not hosted on the free Render tier; when `B1_MYSQL_DSN` is unset, `mysql` operates via `SQLiteDialectAdapter` (`mode: embedded_dialect_adapter`) for dialect transpilation parity.
- `compliance/evidence` produces technical control evidence from live gateway telemetry and does not constitute formal ISO 27001, SOC 2, or PCI DSS certification.
- On serverless deployments (Vercel `/tmp`), `vercel.json` proxies `/api/*` directly to Render (`https://b1gate.onrender.com`) so all API calls share Render's managed PostgreSQL (`b1gate-db`).

---

## 9. BFSI-01 Deliverables & Requirements Checklist

| Requirement | Status | Implementation / Evidence |
| :--- | :--- | :--- |
| **Auto-tag PII (`PII_HIGH`, `FINANCIAL_CONFIDENTIAL`, `PII_MODERATE`, `FREE_TEXT`)** | Done | `b1gate/scanner.py`, `b1gate/ner.py`, `config/pii_patterns.json`, `GET /api/scan` |
| **Role-based dynamic masking (`ALLOW`, `PARTIAL`, `HASH`, `TOKENIZE`, `BUCKET`, `REDACT`, `FREE_TEXT_SCRUB`)** | Done | `b1gate/crypto.py`, `b1gate/lineage.py`, `config/masking_policy.json`, `POST /api/query` |
| **Zero mutation of underlying raw database tables** | Done | Read-only SQLite/Postgres/MySQL sessions + `b1gate/integrity.py` (`GET /api/integrity`) |
| **Multi-backend parity (`>= 2` backends)** | Done | Native SQLite + Native PostgreSQL (`b1gate-db` on Render) + MySQL dialect adapter |
| **Complete tamper-evident audit trail (zero raw PII)** | Done | `b1gate/audit.py` (JSONL + PG `b1gate_audit_events` hash chain, `GET /api/audit/verify`) |
| **UI Role Switcher + CLI + Postman suite** | Done | `static/index.html` (4-Role Login, 90s Demo Tour, Cmd+K), `cli.py`, `postman_collection.json` |
