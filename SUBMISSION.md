# Submission notes — ZENITH'26 · BFSI-01

This file is for the evaluator. It is not the project README (that is `README.md`).

## Evaluate in three commands

```bash
python -m pip install -r requirements.txt

python cli.py selftest      # 27 end-to-end checks, exit code 0 only if all pass
python -m pytest -q         # 64 passed, 2 skipped
```

Optional, no configuration needed: `python cli.py demo` (same query, four roles),
`python -m uvicorn b1gate.app:app --port 8000` (API + web UI).
No database server, API key or network access is required.

## Requirement → implementation → proof

| Requirement (BFSI-01) | Implementation | Proof |
|---|---|---|
| Auto-tag PII from schema metadata **and sample rows** | `b1gate/scanner.py` — column-name hints plus regex evidence over 25 sampled rows per column; misnamed columns such as `loan_applications.col_7` are caught by value | `reports/DATA_PROFILE.md` (120 columns with tag, hint, pattern); `python cli.py scan` |
| `PII_HIGH` / `FINANCIAL_CONFIDENTIAL` tags | 10 identifier patterns plus financial column hints | `python cli.py scan` |
| Role-based masking: redaction, partial (`4111-XXXX-XXXX-1111`), hashing | `b1gate/crypto.py` — redact, partial, HMAC pseudo-hash, scoped tokens, numeric buckets, free-text scrub | `python cli.py demo`; `reports/SECURITY_VERIFICATION.md` |
| Works on at least two database backends | SQLite, PostgreSQL and MySQL backends behind one interface (`b1gate/backends/`); dialect-aware parsing | `tests/test_backend_parity.py`; run with `B1_PG_DSN` / `B1_MYSQL_DSN` for real servers |
| Raw tables remain intact | SELECT-only guard; per-table SHA-256 before and after every comparison | `python cli.py integrity`; `integrity_preserved=True` |
| Complete audit trail of access and masking | Hash-chained JSONL with actor, role, column, tag, action, reason and query digest | `python cli.py audit`; `GET /api/audit/verify` |
| CLI tool / API suite / dashboard | All three share one gateway | `cli.py`, `/api/*`, `static/index.html`, `postman/` |

## What is in this repository

| Path | Contents |
|---|---|
| `b1gate/` | Gateway: guard, lineage, scanner, masking, audit, integrity, backends, copilot |
| `cli.py` | Terminal interface — the product works without a browser |
| `data/sample/` | 3,048-row, 9-table sample dataset (deterministic, seed 42) |
| `scripts/generate_dataset.py` | Regenerate the sample at any scale (e.g. `--transactions 100000`) |
| `scripts/load_csv.py` | Load the organizers' own CSV directory into SQLite |
| `tests/` | 66 tests (64 passed, 2 skipped without external DSNs) |
| `reports/` | Generated test report, security verification, data profile, JUnit XML |
| `config/` | Masking policy, PII patterns, users/roles, security limits |

## Data

- The demo database is built at startup from `b1gate/schema.py` plus `data/sample/`.
- The official BFSI-01 dump (~129,260 rows) is not required to run anything; point the
  gateway at it with `B1_DB_PATH=/path/to/saffron_bank.db`, or load CSV files with
  `python scripts/load_csv.py --src <dir> --db data/official.db`.
- No database file, dump, audit log or `.env` is committed.

## Tests and reports

`./scripts/run_reports.sh` runs pytest with a JUnit XML file and regenerates `reports/`
from live code paths:

- `TEST_REPORT.md` — totals per module, environment, skipped tests and why
- `SECURITY_VERIFICATION.md` — 27 checks with expected vs observed values
- `DATA_PROFILE.md` — per-table row counts, SHA-256 prefixes, 120-column tag catalog
- `selftest.json`, `pytest-junit.xml` — machine-readable results

## Security model in one paragraph

Authentication resolves an API key or login session to an actor, role and tenant on the
server. Every query is authorised by role and purpose, then parsed: only a single
`SELECT`/`UNION` over the nine approved tables is executed. Column lineage is resolved
from the AST, so aliases, expressions, CTEs and unions cannot change the mask. A masked
column compared with a literal in `WHERE`, `HAVING` or `JOIN … ON` is refused
(`FILTER_PROBE_BLOCKED`), which closes equality, prefix, range and blind-boolean
oracles. Each released column is written to a hash-chained audit log, and per-table
SHA-256 snapshots prove the raw data never changed.

## AI usage declaration

- Runtime AI is optional and off by default (`B1_AI_PROVIDER=stub`): the copilot is
  deterministic and rule-based, and runs in a capped `agent` role that is masked more
  strictly than Support.
- Development assistance: parts of the implementation were written with an AI coding
  agent (OpenHands) under human review. All code was reviewed, tested and committed by
  the team. No application code was copied from another team or a previous hackathon.
- Third-party libraries (permissive licences): FastAPI, Starlette, Uvicorn, sqlglot,
  psycopg2-binary, PyMySQL, pytest, httpx. Versions are pinned in `requirements.txt`.

A criterion-by-criterion walkthrough with the exact commands is in
[`docs/EVALUATION.md`](docs/EVALUATION.md).

## Limitations and known issues

1. The hosted demo runs on SQLite. PostgreSQL and MySQL run in CI (`postgres:16` and
   `mysql:8.0` services, `tests/test_postgres_bootstrap.py` +
   `tests/test_mysql_parity.py`), and `ensure_postgres_db` / `ensure_mysql_db` load the
   official 129,260-row dump into either. Locally a live cross-server run needs
   `B1_PG_DSN` / `B1_MYSQL_DSN`. With
   no DSN, `/api/health` still lists `postgres` and `mysql` because the gateway exposes
   dialect adapters that translate those dialects onto the SQLite file; this demonstrates
   dialect parity, not a second server.
2. The official 129k-row dump is not committed; the repo ships a 3,048-row sample of the
   same schema plus a loader for the official CSVs.
3. The audit log is a file. On a serverless host it is per-instance and resets on cold
   start; production would write to durable storage.
4. The token vault is in memory, so tokens do not survive a restart (TTL 300 s).
5. Free-text NER is heuristic (context-cued English/Hinglish names and addresses);
   identifier formats are always removed by regex, but unformatted prose may keep a name.
6. Masked columns cannot be filtered by value — deliberate, to close inference oracles.

## Packaging

```bash
./scripts/run_reports.sh                    # refresh reports/
python scripts/package_submission.py        # dist/b1gate-zenith26-<timestamp>.zip
```

The archive excludes `.git`, virtualenvs, caches, logs and database files, and includes
the source, sample data, tests and reports.
