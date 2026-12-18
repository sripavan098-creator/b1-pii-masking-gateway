# b1-pii-masking-gateway — Saffron Bank Smart Data Masking System

Pre-inference, database-agnostic PII scanner, role-aware dynamic masking engine, and ephemeral token vault for Saffron Bank Ltd.

## Architecture
- **Automated Schema & Text PII Scanner (`src/scanner.py`, `src/detector.py`):** Scans all 9 tables (`branches`, `customers`, `kyc_records`, `international_customers`, `accounts`, `cards`, `transactions`, `support_tickets`, `loan_applications`) using column-name heuristics + regex + Luhn card validation to tag fields (`PII_HIGH`, `PII_MODERATE`, `FINANCIAL_CONFIDENTIAL`, `PUBLIC_INTERNAL`).
- **Pre-Inference Role-Aware Gateway (`src/gateway.py`):** Enforces `users.csv` roles (`Admin`, `Support`, `Analyst`) from `config/masking_policy.json` before data enters prompts, APIs, or logs (`SafeLogger` scrubs all log lines).
- **Ephemeral RAM Token Vault (`src/token_vault.py`):** In-memory TTL-expiring tokenization (`TOK_<TYPE>_<HEX>`) with zero disk persistence.
- **Database Abstraction (`src/db_adapter.py`):** Read-only SQLite built-in + PostgreSQL/MySQL adapters.

## Quick Start
```bash
# 1. Run schema-wide PII inventory
python3 src/cli.py --db ../B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db --users ../B1_Smart_Data_Masking_PII/data/users.csv scan --limit 200

# 2. Run live role-toggle demo (Admin vs Support vs Analyst)
python3 src/cli.py --db ../B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db --users ../B1_Smart_Data_Masking_PII/data/users.csv demo

# 3. Run automated test suite
python3 -m unittest discover -s tests -v
```

## Adapting for On-Site Hackathon Twists
- **New user role (e.g. `Auditor`, `Underwriter`):** Add a role block under `roles` in `config/masking_policy.json`.
- **New PII regex or sensitive column:** Add a pattern or column hint in `config/pii_patterns.json`.
- **Switch DB backend:** Pass `backend="postgres"` or `backend="mysql"` to `DatabaseAdapter` in `src/db_adapter.py`.
