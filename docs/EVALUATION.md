# Evaluation guide

Everything here runs from a terminal. No account, no dataset download, no network
access required.

```bash
python -m pip install -r requirements.txt   # Python 3.11+
python cli.py selftest                      # 27 end-to-end checks
python -m pytest -q                         # 77 passed, 3 skipped (skips need PostgreSQL)
./scripts/run_reports.sh                    # regenerates reports/
```

To look at the UI instead: `python -m uvicorn b1gate.app:app --port 8000` and open
<http://127.0.0.1:8000>, then pick a role on the sign-in screen.

## Criterion map

| Criterion | Where it lives | Proof |
|---|---|---|
| Easy to build, working code | `requirements.txt`, `cli.py`, `b1gate/` | `python cli.py selftest` → `27 passed, 0 failed` |
| Runs from the terminal | `cli.py` subcommands | `python cli.py demo`, `query`, `scan`, `audit`, `integrity` |
| Sample data included | `data/saffron_bank.db` (129,260 rows), `data/sample/` (3,048 rows, 9 CSVs) | `python cli.py integrity` |
| Test cases | `tests/` — 80 tests across masking, roles, guard, audit, backends, UI | `python -m pytest -q` |
| Test reports | `reports/TEST_REPORT.md`, `SECURITY_VERIFICATION.md`, `DATA_PROFILE.md`, `selftest.json`, `pytest-junit.xml` | `./scripts/run_reports.sh` |
| Auto-tagging `PII_HIGH` / `FINANCIAL_CONFIDENTIAL` | `b1gate/tagging.py`, tags in `config/masking_policy.json` | `python cli.py scan --backend sqlite` |
| Role-based dynamic masking | `b1gate/masking.py` + role policies | `python cli.py demo` |
| Deny-by-default policies | `b1gate/guard.py` (allow-list per role, probe blocking) | selftest checks `guard.*` |
| Tamper-evident audit | `b1gate/audit.py` (SHA-256 hash chain) | `python cli.py audit`, `python cli.py integrity` |

## The four roles, on the same row

`python cli.py demo` prints the same `cards` rows for every role:

| Role | `CARD_NO` | `CUSTOMER_ID` | `CREDIT_LIMIT` |
|---|---|---|---|
| Admin | `5105105114116791` | `CIF-NF3WDDNM` | `110000` |
| Support | `5105-****-****-6791` | `CIF-NF3WDDNM` | `[REDACTED]` |
| Analyst | `TOK_cUWl9TIJXz9daid_` | `PSEUDO_30B10DA52C2E46654C3C` | `100K - 500K` |
| Auditor | `[REDACTED]` | `PSEUDO_30B10DA52C2E46654C3C` | `[REDACTED]` |

Six actions in one screen: `ALLOW`, `PARTIAL`, `TOKENIZE`, `HASH`, `BUCKET`, `REDACT`.
The run ends with `integrity_preserved=True`, which is a live comparison of the
source tables before and after the masking.

## What the checks actually assert

`python cli.py selftest` runs 27 checks. The interesting ones:

- **Schema** — all 9 tables exist with the expected column counts.
- **Tagging** — `cards.card_no` is `PII_HIGH`, `accounts.balance` is `FINANCIAL_CONFIDENTIAL`.
- **Masking per role** — the table above, asserted cell by cell.
- **Free text** — a support ticket containing a PAN and a card number comes back
  with `[PAN_REDACTED]` / `[CARD_REDACTED]`, and JSON-style keys
  (`{"father_name": "…"}`) are scrubbed too.
- **Guard** — `WHERE pan_no = …`, `UNION SELECT pan_no`, `SELECT * FROM users`,
  `DROP TABLE`, and `PRAGMA` are all denied with a reason code.
- **Audit** — the hash chain verifies, every denied query is recorded, and deleting the
  newest entry from a copy of the log is caught by the seal.
- **Integrity** — a per-table row count and streaming SHA-256 over all rows, so the
  "masking never mutates the source data" claim is measurable.
- **Runtime twist** — a policy change applies live, survives a reload, and leaves
  the packaged `config/` untouched.
- **Pagination** — page 2 of 3 returns exactly one row and a stable total.

## CI

`.github/workflows/ci.yml` runs four jobs on every push and PR:

| Job | What it proves |
|---|---|
| `test` (Python 3.11, 3.12) | pytest + selftest against SQLite **and a real `postgres:16` service**; 103 tests, 0 skipped in CI |
| `ui` | Playwright drives the shipped UI: sign in as Support, run a query, assert the card number is masked |
| `security` | `bandit -ll` (zero medium+ findings) and a gitleaks secret scan |
| `package` | `scripts/package_submission.py` builds the submission zip |

## Tamper evidence, proven by breaking it

`tests/test_audit_tamper.py` edits the log the way an attacker would and asserts the
verifier notices every time:

| Attack | Result |
|---|---|
| Change a field in an entry | `verify_chain()` returns `False` at that index |
| Delete a middle entry | `False` at the first orphaned link |
| Reorder two entries | `False` at the first `prev_hash` mismatch |
| Write a truncated JSON line | `False` at that line, not an exception |
| Edit an entry and recompute its own hash | `False` at the **next** entry |
| **Delete the newest entry** | `False` — the sealed checkpoint counts one more entry than the log holds |
| **Append a forged entry** | `False` — the checkpoint's hash is no longer the log's tail |
| **Rewrite the checkpoint itself** | `False` — the seal is an HMAC the log does not carry the key for |

The chain alone cannot see truncation: every remaining link still verifies. So each
append also writes `logs/b1gate_audit.jsonl.seal`, an HMAC over
`(medium, entries, last_hash)` keyed by `B1_AUDIT_SEAL_KEY`, then `B1_HMAC_PEPPER`,
then a 0600 key file beside the log. `GET /api/audit/verify` reports
`truncation_protected` so a reviewer can see the seal is live.

The same file asserts that no raw card number or CIF ever reaches the log, and that
`GET /api/audit/verify` reports `chain_valid: false` once a record is edited.

`tests/test_postgres_bootstrap.py` repeats the chain check against PostgreSQL JSONB
and confirms the bootstrap loads all 129,260 rows, table by table, matching the
official SQLite dump count for count.

## Performance

`make bench` writes `reports/PERFORMANCE.md` from the real gateway on the official
129,260-row dump. Two numbers matter:

| Workload | p50 |
|---|---|
| Support lookup with `LIMIT 100` | 8 ms |
| Analyst page, 500 masked rows | 26 ms |
| Full transaction scan (129k rows fetched, 500 returned) | 374 ms |

Masking used to run over the entire result set before the page was cut, and the token
vault rescanned itself once per masked cell. Both are fixed: a 500-row Analyst page
went from 1,049 ms to 26 ms. The remaining 374 ms is the row fetch that an exact
`total_rows` requires; a query that carries its own `LIMIT` stays in single digits.

## Backend parity

MySQL was the one backend without a server in CI, and it had drifted in three ways that
no test could see. All three are fixed and covered by `tests/test_mysql_parity.py`
(10 tests, `mysql:8.0` service in CI):

- `bootstrap` could not create the schema at all: MySQL rejects `TEXT` primary keys
  without a prefix length, so keys are `VARCHAR(64)` there.
- the scanner sampled rows with ANSI `"table"` quoting, which MySQL reads as a *string
  literal* — `SELECT * FROM "cards"` returned the constant `cards`, so every sampled
  column looked empty and tagging silently degraded.
- sampling was `LIMIT 25` with no `ORDER BY`, so the rows (and therefore the sensitivity
  tag) depended on the engine's storage order: `transactions.counterparty` came out
  `PUBLIC` on SQLite and `PII_MODERATE` on MySQL from the same data. Sampling is now
  `ORDER BY 1`, which makes tags reproducible across engines.

The parity tests assert equal masked rows, equal tags for all 120 columns, equal row
counts, that the guard denies the same probes on both engines, and that the MySQL
session really is read-only.

## Limits, stated plainly

- Tokens, sessions and the audit chain live in process memory or a local file. There
  is no KMS/HSM integration; that is the next production step.
- The demo sign-in screen is a demo: passwords come from `B1_PASSCODE_<ROLE>` when
  set, otherwise the role button signs in directly. Real deployments use the
  `X-API-Key` path with keys issued out of band.
- PostgreSQL and MySQL are wired and tested, but only SQLite is auto-seeded on
  startup. Use `b1gate.bootstrap.ensure_postgres_db` / `ensure_mysql_db` (see the CI
  workflow) to load the official dump into either server; both take ~3 s for 129,260
  rows.
- The AI copilot falls back to a deterministic stub when `B1_AI_ENDPOINT` is not
  configured. It never sees unmasked data either way.
- The 39 MB evaluation pack is a release asset
  ([`zenith26-pack`](https://github.com/sripavan098-creator/b1-pii-masking-gateway/releases/tag/zenith26-pack)),
  not part of the checkout.
- The seal key sits beside the log when no env key is set, so an attacker with write
  access to *both* files can still forge history. Production puts that key in a KMS and
  ships the checkpoint to append-only storage; that is the honest boundary of the claim.
- Line coverage of `b1gate` is **99.0% (3027/3058)** in CI, where the PostgreSQL and MySQL
  servers are real, and 90.8% in a sqlite-only checkout — the difference is the
  server-specific code paths (`bootstrap.py`, the PG branch of `audit.py`, the parity
  backends) that only run when a server answers. The HTTP surface is covered end to end:
  `app.py` 99% through `TestClient`, `auth.py` 99%, `crypto.py`, `policy_history.py` and
  `sqlite_backend.py` 100%. The 31 lines still uncovered are PostgreSQL connection-loss
  handlers, `__main__` guards, and defensive `return` branches that the guard rejects
  before they execute.
