# Security verification

Generated: 2026-12-18T21:45:27+00:00 · backend `sqlite`

**27 of 27 checks passed.** Every row below is produced by
executing the real gateway, not by asserting on mocks.

| Check | Expected | Observed | Result |
|---|---|---|---|
| `schema.tables` | 9 | 9 | PASS |
| `schema.rows` | every table has rows | non-empty | PASS |
| `scan.columns` | 120 | 120 | PASS |
| `tag.kyc_records.pan_no` | PII_HIGH | PII_HIGH | PASS |
| `tag.accounts.curr_bal` | FINANCIAL_CONFIDENTIAL | FINANCIAL_CONFIDENTIAL | PASS |
| `tag.loan_applications.col_7` | PII_HIGH | PII_HIGH | PASS |
| `mask.support.pan` | [REDACTED] | [REDACTED] | PASS |
| `mask.analyst.pan` | TOK_… | TOK_ | PASS |
| `mask.admin.pan` | raw PAN | OFSPG0000G | PASS |
| `mask.support.card_no` | first4-****-****-last4 | 4111-****-****-1924 (expected 4111-****-****-1924) | PASS |
| `mask.alias_consistency` | same mask with and without alias | **** / **** | PASS |
| `free_text.pan` | [PAN_REDACTED], raw gone | [PAN_REDACTED]=present raw_leaked=False | PASS |
| `free_text.card` | [CARD_NUMBER_REDACTED], raw gone | [CARD_NUMBER_REDACTED]=present raw_leaked=False | PASS |
| `free_text.json_person` | [PERSON_REDACTED], no raw name | redacted=8 raw_leaked=0 | PASS |
| `guard.probe.join_on` | DENIED FILTER_PROBE_BLOCKED | DENIED FILTER_PROBE_BLOCKED:kyc_records.pan_no | PASS |
| `guard.probe.range` | DENIED FILTER_PROBE_BLOCKED | DENIED FILTER_PROBE_BLOCKED:kyc_records.pan_no | PASS |
| `guard.probe.between` | DENIED FILTER_PROBE_BLOCKED | DENIED FILTER_PROBE_BLOCKED:kyc_records.pan_no | PASS |
| `guard.probe.partial_column` | DENIED FILTER_PROBE_BLOCKED | DENIED FILTER_PROBE_BLOCKED:customers.mob_no | PASS |
| `guard.probe.value_discovered` | DENIED FILTER_PROBE_BLOCKED | DENIED FILTER_PROBE_BLOCKED:loan_applications.col_7 | PASS |
| `guard.mutation` | DENIED NON_SELECT_BLOCKED | DENIED NON_SELECT_BLOCKED | PASS |
| `guard.metadata` | DENIED METADATA_PROBE_BLOCKED | DENIED METADATA_PROBE_BLOCKED | PASS |
| `guard.is_null_allowed` | ALLOWED | ALLOWED | PASS |
| `audit.chain` | valid | valid | PASS |
| `audit.entries` | > 0 | 2869 | PASS |
| `audit.truncation` | intact=True truncated=False | intact=True truncated=False | PASS |
| `policy.twist_runtime` | REDACT applied, survives reload, config untouched | twist=[REDACTED] reload=[REDACTED] config_unchanged=True | PASS |
| `query.pagination` | page 2 of 3 returns 1 row | page2=1 total=3 (unpaged total=3) | PASS |

## Reproduce

```bash
python cli.py selftest
```

## What the guard rejects

- `FILTER_PROBE_BLOCKED` — a predicate compares a masked column with a literal. This covers
  `WHERE`, `HAVING` and `JOIN … ON`, every comparison operator (`=`, `>`, `<`, `BETWEEN`,
  `LIKE`, `GLOB`, `IN`) and function-wrapped columns such as `substr(mob_no, 1, 3)`.
  Predicates without literals (`IS NULL`, joins on a hashed key) remain usable.
- `NON_SELECT_BLOCKED` — anything that is not a single read-only `SELECT`/`UNION`.
- `METADATA_PROBE_BLOCKED` — `sqlite_master`, `PRAGMA`, `information_schema`, `pg_catalog`.
- `SQL_STACKED_BLOCKED` — multiple statements.
- `UNAPPROVED_TABLE_BLOCKED` — tables outside the official nine.
