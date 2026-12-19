# Test report

Generated: 2026-12-18T23:15:09+00:00

## Environment

| Item | Value |
|---|---|
| Python | 3.12.16 |
| Platform | Linux-7.0.0-1024-azure-x86_64-with-glibc2.43 |
| sqlglot | 30.41.0 |
| fastapi | 0.168.3 |

## Result

| Total | Passed | Failed | Errors | Skipped | Duration (s) |
|---|---|---|---|---|---|
| 227 | 226 | 0 | 0 | 1 | 52.654 |

## Per test file

| Test module | Passed | Failed | Skipped |
|---|---|---|---|
|  | 0 | 0 | 1 |
| tests.test_ai_and_ner | 6 | 0 | 0 |
| tests.test_api_endpoints | 53 | 0 | 0 |
| tests.test_audit_tamper | 14 | 0 | 0 |
| tests.test_b1gate_security | 13 | 0 | 0 |
| tests.test_backend_parity | 5 | 0 | 0 |
| tests.test_dataset_and_selftest | 6 | 0 | 0 |
| tests.test_enterprise_hardening | 6 | 0 | 0 |
| tests.test_lineage_bypass | 7 | 0 | 0 |
| tests.test_masking_roles | 4 | 0 | 0 |
| tests.test_mysql_parity | 10 | 0 | 0 |
| tests.test_observability | 6 | 0 | 0 |
| tests.test_offline_paths | 47 | 0 | 0 |
| tests.test_postgres_bootstrap | 5 | 0 | 0 |
| tests.test_reporting | 4 | 0 | 0 |
| tests.test_security_controls | 4 | 0 | 0 |
| tests.test_signature_features | 6 | 0 | 0 |
| tests.test_sql_guard | 14 | 0 | 0 |
| tests.test_sql_identifiers | 10 | 0 | 0 |
| tests.test_synthetic_pii | 3 | 0 | 0 |
| tests.test_tracks_abcd | 3 | 0 | 0 |

## Line coverage

| Scope | Lines | Covered | Percent |
|---|---|---|---|
| `b1gate` | 3002 | 2725 | 90.8% |

Measured in CI, where the PostgreSQL and MySQL services are real. A sqlite-only checkout
reports 83.7% (2513/3002): the gap is `bootstrap.py` (53%), the PostgreSQL branch of
`audit.py` and the parity backends, which only execute when a server answers.

## Skipped tests and why

- `::tests.test_ui_smoke` — requires an external Postgres/MySQL DSN (see README).
