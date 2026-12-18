# b1-pii-masking-gateway (`b1gate` — Saffron Bank BFSI-01)

Zero-trust SQL data boundary and dynamic PII masking gateway for **Saffron Bank** across **SQLite** and **PostgreSQL**.

## Key Capabilities

- **AST Column-Level Lineage & Probe Guard (`b1gate/lineage.py`):** Uses `sqlglot` to enforce a strict read-only `SELECT`/`UNION` allowlist on approved tables (`branches`, `customers`, `kyc_records`, `international_customers`, `accounts`, `cards`, `transactions`, `support_tickets`, `loan_applications`). Traces aliases, `substr()`, `||` concatenations, CTEs, subqueries, and `UNION`s, and blocks metadata (`PRAGMA`, `sqlite_master`, `information_schema`, `pg_catalog`) and `WHERE`/`HAVING` point-probing on `PII_HIGH` columns (`403`).
- **Server-Side Auth (`b1gate/auth.py`):** Resolves `actor`, `role`, and `tenant_id` strictly from API keys (`config/users.json`) or HMAC-signed Bearer tokens; rejects unauthenticated requests (`401`) and bare `claimed_role` overrides (`403`).
- **Synthetic-Aware Evidence Scanner (`b1gate/scanner.py`):** Combines column hints with value-pattern inspection (catching misnamed columns such as `loan_applications.col_7` and synthetic `0000` PANs, Verhoeff-failing 12-digit Aadhaars, `900–999` SSNs, Luhn/test cards, `90000`/`99999` Indian mobiles, and `SAFF` IFSCs).
- **Hardened Crypto & Scoped Token Vault (`b1gate/crypto.py`):** Keyed `HMAC-SHA256` join keys with server-side `B1_HMAC_PEPPER`, collision-free `secrets.token_urlsafe(12)` RAM-only TTL tokens, partial formatters, financial bucketing, Hinglish/emoji free-text scrubbing, and final outbound leak sweep.
- **Tamper-Evident Audit Log (`b1gate/audit.py`):** Append-only hash-chained JSONL (`prev_hash -> entry_hash`) with zero raw PII.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run the FastAPI gateway + side-by-side role comparison UI
B1_PG_DSN="dbname=saffron_bank" uvicorn b1gate.app:app --reload --port 8000
```

## Environment Variables

- `B1_DATA_DIR`: Data directory (default: `./data`)
- `B1_DB_PATH`: SQLite database path (default: `./data/saffron_bank.db`)
- `B1_PG_DSN`: Optional PostgreSQL DSN (e.g. `dbname=saffron_bank`)
- `B1_CONFIG_DIR`: Policy/pattern/users config directory (default: `./config`)
- `B1_AUDIT_LOG`: Audit JSONL output path (default: `./logs/b1gate_audit.jsonl`)
- `B1_HMAC_PEPPER` / `B1_AUTH_SECRET`: Server-side secrets for HMAC hashing and signed tokens

## Verification

```bash
B1_PG_DSN="dbname=saffron_bank" .venv/bin/pytest -v
```
