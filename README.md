# b1-pii-masking-gateway (`b1gate` — Saffron Bank BFSI-01)

Zero-trust SQL data boundary and dynamic PII masking gateway for **Saffron Bank** across **SQLite**, **PostgreSQL**, and **MySQL**.

## 1. Purpose & Core Design

Banks store sensitive PII (`pan_no`, `aadhaar_no`, `ssn`, `CARD_NO`) and `FINANCIAL_CONFIDENTIAL` records (`curr_bal`, `CREDIT_LIMIT`, `declared_income_inr`) across interconnected tables. `b1gate` lets `Admin`, `Support`, and `Analyst` roles query the same database without mutating underlying tables or leaking raw PII.

- **Rule-based core by design:** Sensitivity tagging and masking are 100% deterministic (`sqlglot` AST lineage + regex/column-hint rules). **Any AI/NER layer is strictly optional and off by default**; all baseline functionality and tests pass offline with zero AI keys.

## 2. How to Run

1. Copy `.env.example` to `.env` and set your local values (never commit `.env` or real secrets; previously committed demo keys were revoked and replaced with env-backed keys):

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. Place the Saffron Bank SQLite DB at `B1_DB_PATH` (default `./data/saffron_bank.db`) and optionally configure PostgreSQL (`B1_PG_DSN`) or MySQL (`B1_MYSQL_DSN`).
3. Start the FastAPI server and Role Switcher UI:

```bash
B1_PG_DSN="dbname=saffron_bank" uvicorn b1gate.app:app --port 8000
```

4. Use the CLI (`python cli.py scan`, `python cli.py query`, `python cli.py compare`, `python cli.py integrity`, `python cli.py verify-audit`) or import `postman_collection.json`.

## 3. How to Run Tests (No AI Key Required)

```bash
B1_PG_DSN="dbname=saffron_bank" .venv/bin/pytest -v
```

All tests run offline without any LLM/AI API key.

## 4. Architecture & Main Components

- **AST Lineage & Probe Guard (`b1gate/lineage.py`):** `sqlglot` AST allowlist (`SELECT`/`UNION` only) tracing aliases (`AS x`), slices (`substr()`), concatenations (`||`), CTEs, subqueries, and `UNION`s; blocks catalog/metadata probes (`PRAGMA`, `sqlite_master`, `information_schema`, `pg_catalog`) and `WHERE`/`HAVING` point-probing on `PII_HIGH` columns (`403`).
- **Server-Side Auth (`b1gate/auth.py`, `config/users.json`):** Resolves `actor`, `role`, and `tenant_id` from env-backed API keys or HMAC-signed Bearer tokens; rejects unauthenticated requests (`401`) and `claimed_role` overrides (`403`). Includes a capped `agent` policy role stricter than every human role.
- **Evidence Scanner (`b1gate/scanner.py`):** Auto-tags all 9 tables (`GET /api/scan`) using schema hints + sample inspection (catching misnamed columns like `loan_applications.col_7` and synthetic `0000` PANs / Verhoeff-failing Aadhaars / `900–999` SSNs), with an optional pluggable `ner_scorer` hook (off by default).
- **Crypto & Scoped Token Vault (`b1gate/crypto.py`):** Keyed `HMAC-SHA256` join keys (`B1_HMAC_PEPPER`), collision-free `secrets.token_urlsafe(12)` RAM-only TTL tokens, partial formatters, financial bucketing, Hinglish/emoji free-text scrubbing, and outbound leak sweep.
- **Multi-Backend Layer (`b1gate/backends/`):** Read-only `SQLiteBackend`, `PostgresBackend`, and `MySQLBackend` with streaming SHA-256 table integrity snapshots.
- **Tamper-Evident Audit Chain (`b1gate/audit.py`):** Append-only `prev_hash -> entry_hash` JSONL (`GET /api/audit/verify`) recording zero raw PII.

## 5. AI Usage & Coding Assistants

- **Runtime AI:** None enabled by default (`B1_AI_PROVIDER=stub`). Core tagging, AST lineage, and masking are deterministic and rule-based. An optional `ner_scorer` hook in `b1gate/scanner.py` is disabled by default.
- **Development Coding Assistants:** Google Antigravity (Gemini) was used during development for scaffolding, refactoring, test generation, and debugging; all generated code was reviewed and verified against the test suite.

## 6. Open-Source Libraries & Originality

- **Libraries & Licences:** `FastAPI` (MIT), `Uvicorn` (BSD-3-Clause), `sqlglot` (MIT), `PyMySQL` (MIT), `psycopg2-binary` (LGPL-3.0), `pytest` (MIT), `httpx` (BSD-3-Clause).
- **Originality Statement:** All application code in `b1gate/`, `config/`, `static/`, `tests/`, and `cli.py` was written specifically for ZENITH ’26 BFSI-01; no code was copied from past projects or other teams.

## 7. Limitations & Known Issues

- MySQL parity is implemented in `b1gate/backends/mysql_backend.py` and verified structurally, but requires a running MySQL 8.0 instance (`B1_MYSQL_DSN`) for live execution.
- Free-text PII scrubbing relies on pattern rules when the optional NER hook is off, so unformatted person names or street addresses without pattern markers are not scrubbed in arbitrary prose.
