# b1gate — Saffron Bank Zero-Trust PII Masking Gateway (`BFSI-01`)

> **TL;DR for Reviewers:** `b1gate` is a **deterministic, zero-trust SQL data boundary** for **Saffron Bank** (9 tables, 129,260 rows) across **SQLite**, **PostgreSQL**, and **MySQL**. Core PII tagging, AST column-lineage enforcement, and role-based masking are **100% rule-based and offline** (`sqlglot` + regex + local NER). The optional agentic AI layer runs under a **capped `agent` role** (never `Admin`), defaults to an **offline deterministic stub** (`B1_AI_PROVIDER=stub`), and never receives raw PII.

---

## 1. Problem Statement & Core Guarantee

Financial teams (`Admin`, `Support`, `Analyst`) query the same interconnected customer database (`customers`, `kyc_records`, `international_customers`, `accounts`, `cards`, `transactions`, `support_tickets`, `loan_applications`, `branches`). Copying or mutating production tables is unsafe, and naive output-column masking fails when queries rename (`AS x`), slice (`substr()`), concatenate (`||`), nest, or `UNION` protected columns.

`b1gate` guarantees:
1. **Zero Data Mutation:** Read-only SQLite (`mode=ro`, `PRAGMA query_only=ON`), PostgreSQL (`readonly=True`), and MySQL (`SET SESSION TRANSACTION READ ONLY`) connections + streaming SHA-256 table checksums before/after queries.
2. **AST Column-Lineage Enforcement:** Every projected expression inherits the strictest sensitivity tag from all ancestor `(table, column)` sources.
3. **Zero Raw PII in Prompts or Logs:** Hash-chained JSONL audit trail (`prev_hash -> entry_hash`) and `PromptScrubber` ensure no raw PII ever appears in logs or LLM prompts.

---

## 2. Repository Structure

```text
b1-pii-masking-gateway/
├── b1gate/
│   ├── app.py                   # FastAPI server (restricted CORS, input limits, Role Switcher UI)
│   ├── auth.py                  # Server-side identity & role resolver (env API keys + HMAC tokens)
│   ├── lineage.py               # sqlglot AST parser: SELECT/UNION allowlist, lineage, probe guard
│   ├── scanner.py               # Schema + sample auto-scanner (120 cols) + LocalNER integration
│   ├── ner.py                   # Lightweight deterministic NER (PERSON, ADDRESS) for free text
│   ├── crypto.py                # Keyed HMAC-SHA256, 96-bit scoped RAM TokenVault, partial/bucket/scrub
│   ├── audit.py                 # Tamper-evident hash-chained JSONL audit log (zero raw PII)
│   ├── gateway.py               # Zero-trust orchestrator + burst & purpose-drift guard
│   ├── backends/
│   │   ├── base.py              # Approved 9-table list, dialect normalization, streaming SHA-256
│   │   ├── sqlite_backend.py    # Read-only SQLite URI backend
│   │   ├── postgres_backend.py  # Read-only PostgreSQL backend (quoted "CARD_REF", JSONB, Decimal)
│   │   └── mysql_backend.py     # Read-only MySQL 8.0 backend (utf8mb4)
│   └── ai/
│       ├── llm_client.py        # LLMClient interface (offline DeterministicStubLLM + opt-in hosted)
│       ├── prompt_guard.py      # PromptScrubber blocking raw PII from leaving trust boundary
│       ├── copilot.py           # Agentic GatewayCopilot (self-heal) & PolicyTwistCopilot
│       └── audit_analyst.py     # Statistical anomaly detector over the audit hash chain
├── config/
│   ├── pii_patterns.json        # Synthetic-aware regexes (0000 PAN, Verhoeff-fail Aadhaar, 900-999 SSN)
│   ├── masking_policy.json      # Role/tag/column policies + burst/purpose security rules (hot-reloadable)
│   └── users.json               # Server-side actor/role mappings (keys read from env vars)
├── static/index.html            # Side-by-side Role Switcher UI, Integrity Proof, Audit Trail, Scanner, Copilot
├── tests/                       # 46 automated tests (AST lineage, auth, NER, AI, 129k Postgres parity)
├── cli.py                       # Headless CLI (scan, query, compare, copilot, twist, integrity, verify-audit)
├── postman_collection.json      # Importable Postman v2.1 API suite
├── .env.example                 # Template env configuration (no committed secrets)
├── pyproject.toml               # Package metadata
└── requirements.txt             # Python dependencies
```

---

## 3. Architecture & Request Flow

```mermaid
flowchart LR
    Caller["User / Client"] --> Auth["b1gate/auth.py\nServer-Side Role Resolution"]
    Auth --> AST["b1gate/lineage.py\nsqlglot AST + Lineage + Probe Guard"]
    AST -->|"403 BLOCK (PRAGMA / WHERE probe)"| Audit["b1gate/audit.py\nHash-Chained JSONL"]
    AST -->|"SELECT / UNION"| DB["Read-Only Backend\nSQLite / PostgreSQL / MySQL"]
    DB --> Scan["b1gate/scanner.py + ner.py\nLineage Tag + Synthetic Patterns + NER"]
    Scan --> Mask["b1gate/crypto.py\nHMAC / Scoped Token / Partial / Scrub"]
    Mask --> Sweep["Outbound Leak Sweep"]
    Sweep --> Audit
    Sweep --> Out["Masked Response + Reason Badges"]
```

### Role Policy Matrix

| Sensitivity Tag | `Admin` | `Support` | `Analyst` | `agent` (Capped AI Role) |
| :--- | :--- | :--- | :--- | :--- |
| **`PII_HIGH`** (`pan_no`, `aadhaar_no`, `ssn`, `CARD_NO`, `col_7`) | `ALLOW` | `REDACT` (`CARD_NO`: `PARTIAL`) | `TOKENIZE` (`TOK_...`) | `REDACT` |
| **`PII_MODERATE`** (`cust_nm`, `mob_no`, `emailid`, `us_addr`) | `ALLOW` | `PARTIAL` (`******1234`) | `REDACT` | `REDACT` |
| **`FINANCIAL_CONFIDENTIAL`** (`curr_bal`, `CREDIT_LIMIT`, `declared_income_inr`) | `ALLOW` | `REDACT` | `BUCKET` (`100K - 500K`) | `REDACT` |
| **`JOIN_KEY`** (`customer_id`, `account_no`, `LINKED_ACCT`) | `ALLOW` | `PARTIAL` / `ALLOW` | `HASH` (Keyed `HMAC-SHA256`) | `TOKENIZE` |
| **`FREE_TEXT`** (`ticket_text`, `notes`, `remarks`, `extra_info`, `kyc_meta`) | `ALLOW` | `FREE_TEXT_SCRUB` (+ NER) | `FREE_TEXT_SCRUB` (+ NER) | `FREE_TEXT_SCRUB` (+ NER) |

---

## 4. Setup & Running

### Prerequisites & Environment

1. Copy `.env.example` to `.env` and configure secrets/backends (all committed demo secrets were revoked and moved to env vars):

```bash
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. Key environment variables:
   - `B1_DB_PATH`: Path to SQLite DB (default `./data/saffron_bank.db`)
   - `B1_PG_DSN`: Optional PostgreSQL DSN (e.g. `dbname=saffron_bank`)
   - `B1_MYSQL_DSN`: Optional MySQL DSN (e.g. `mysql://user:pass@127.0.0.1:3306/saffron_bank`)
   - `B1_AUTH_SECRET`, `B1_HMAC_PEPPER`, `B1_KEY_*`: Server-side signing/pepper/API keys (ephemeral CSPRNG fallback in memory if unset in local dev)
   - `B1_CORS_ORIGINS`: Comma-separated allowed origins
   - `B1_AI_PROVIDER`: `stub` (default, offline) or `hosted` (opt-in with `B1_AI_API_KEY` and `B1_AI_MODEL`)

### Option A: Browser Demo UI

```bash
B1_PG_DSN="dbname=saffron_bank" .venv/bin/uvicorn b1gate.app:app --port 8000
```
Open `http://127.0.0.1:8000` for:
- **Side-by-Side Role Switcher** (`Admin` vs `Support` vs `Analyst` on identical SQL, including AST alias/slice/concat and `403` probe traps)
- **9-Table DB Integrity Proof** (row counts + SHA-256 checksums)
- **Live Tamper-Evident Audit Trail** (`prev_hash -> entry_hash`, zero raw PII)
- **Auto-Tagging Catalog** (`GET /api/scan`, 120 columns)
- **Agentic Gateway Copilot** (capped `agent` role + `agent_trace` + `AuditAnalyst`)

### Option B: Headless CLI & Postman (No Browser Required)

```bash
# Auto-scan all 9 tables (120 columns)
.venv/bin/python cli.py scan --backend sqlite

# Compare all 3 roles on quoted UPPER-CASE PostgreSQL/SQLite identifiers
.venv/bin/python cli.py compare --sql 'SELECT "CARD_REF", "CARD_NO", "CREDIT_LIMIT" FROM cards LIMIT 3;'

# Run keyless agentic Copilot (self-heals a blocked WHERE probe)
.venv/bin/python cli.py copilot --question "Search where pan is ABCDE0000F" --role Support

# Verify table checksums and audit hash chain
.venv/bin/python cli.py integrity
.venv/bin/python cli.py verify-audit
.venv/bin/python cli.py audit-summary
```

You can also import `postman_collection.json` into Postman.

---

## 5. API Endpoints Reference

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /api/health` | Public | Engine status & active backends |
| `GET /api/scan` | Public | Auto-tag all 9 tables from schema metadata, samples, and NER |
| `POST /api/query` | `Bearer` / `X-API-Key` | Execute read-only SQL under server-resolved role (`401`/`403` on probe or role override) |
| `POST /api/compare` | Tokens / Keys | Run same SQL across `Admin`, `Support`, `Analyst` with before/after DB checksums |
| `GET /api/integrity` | Public | 9-table row counts + SHA-256 checksums |
| `GET /api/audit` | Public | Recent audit entries + hash-chain status |
| `GET /api/audit/verify` | Public | Verify full tamper-evident hash chain |
| `POST /api/policies/reload` | `Admin` | Hot-reload `config/*.json` without downtime |
| `POST /api/twist/apply` | `Admin` | Live policy override twist + hot-reload |
| `POST /api/ai/copilot` | `Bearer` / `X-API-Key` | Keyless agentic Copilot (capped `agent` role + self-heal + UI re-run) |
| `POST /api/ai/twist/propose` | `Admin` | Propose JSON policy diff + flag weakening changes |
| `POST /api/ai/twist/apply` | `Admin` | Apply approved twist (`confirm_weaken=True` required if weakening) |
| `GET /api/ai/audit-summary` | Public | Statistical `AuditAnalyst` summary of blocks, bursts, and probes |

---

## 6. Verification & Test Suite (No AI Key Required)

```bash
B1_PG_DSN="dbname=saffron_bank" .venv/bin/pytest -v
```

**46 automated tests** pass offline with zero external AI keys:
- `tests/test_b1gate_security.py`: AST alias/slice/concat/`UNION` lineage, misnamed `col_7` & `extra_info`, `403` metadata/`WHERE` probes, `401`/`403` auth & role-override checks, 5,500-row collision-free token vault, **129,260-row** SQLite vs. PostgreSQL parity across all 9 tables.
- `tests/test_ai_and_ner.py`: Full `LocalNER` (`PERSON`, `ADDRESS`), zero-PII `PromptScrubber`, capped-`agent` Copilot, multi-step `agent_self_heal_retry`, `PolicyTwistCopilot` weakening confirmation, `AuditAnalyst`.
- `tests/test_sql_guard.py`, `tests/test_synthetic_pii.py`, `tests/test_masking_roles.py`, `tests/test_security_controls.py`, `tests/test_backend_parity.py`.

---

## 7. AI Usage, Open-Source Licences & Originality

- **Runtime AI:** Deterministic `DeterministicStubLLM` is active by default (`B1_AI_PROVIDER=stub`). Hosted models are strictly opt-in (`B1_AI_PROVIDER=hosted` + `B1_AI_API_KEY`). `LocalNER` uses deterministic context rules with zero external model downloads.
- **Development Coding Assistants:** Google Antigravity (Gemini) was used during development for scaffolding, refactoring, test generation, and debugging; all code was reviewed and verified via the automated test suite.
- **Open-Source Libraries & Licences:** `FastAPI` (MIT), `Uvicorn` (BSD-3-Clause), `sqlglot` (MIT), `PyMySQL` (MIT), `psycopg2-binary` (LGPL-3.0), `pytest` (MIT), `httpx` (BSD-3-Clause).
- **Originality Statement:** All code in `b1gate/`, `config/`, `static/`, `tests/`, `cli.py`, and `postman_collection.json` was created specifically for ZENITH ’26 BFSI-01; no code was taken from past projects or other teams.
- **Limitations:** Live MySQL 8.0 parity requires a running MySQL server configured via `B1_MYSQL_DSN`; `LocalNER` targets English/Hinglish context-cued person names and street/city addresses rather than arbitrary unformatted prose.
