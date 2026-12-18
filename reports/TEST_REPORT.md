# Test report

Generated: 2026-12-18T20:47:22+00:00

## Environment

| Item | Value |
|---|---|
| Python | 3.13.15 |
| Platform | Linux-6.8.0-1055-gke-x86_64-with-glibc2.41 |
| sqlglot | 30.41.0 |
| fastapi | 0.168.3 |

## Result

| Total | Passed | Failed | Errors | Skipped | Duration (s) |
|---|---|---|---|---|---|
| 80 | 77 | 0 | 0 | 3 | 39.035 |

## Per test file

| Test module | Passed | Failed | Skipped |
|---|---|---|---|
| tests.test_ai_and_ner | 6 | 0 | 0 |
| tests.test_b1gate_security | 11 | 0 | 2 |
| tests.test_backend_parity | 4 | 0 | 0 |
| tests.test_dataset_and_selftest | 6 | 0 | 0 |
| tests.test_enterprise_hardening | 6 | 0 | 0 |
| tests.test_masking_roles | 4 | 0 | 0 |
| tests.test_security_controls | 4 | 0 | 0 |
| tests.test_signature_features | 6 | 0 | 0 |
| tests.test_sql_guard | 14 | 0 | 0 |
| tests.test_sql_identifiers | 9 | 0 | 1 |
| tests.test_synthetic_pii | 3 | 0 | 0 |
| tests.test_tracks_abcd | 3 | 0 | 0 |
| tests.test_ui_smoke | 1 | 0 | 0 |

## Skipped tests and why

- `tests.test_b1gate_security::test_official_129k_sqlite_and_postgres_parity` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_b1gate_security::test_official_use_cases_across_all_9_tables_and_both_backends` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_sql_identifiers::test_lowercase_sql_matches_on_official_postgres` — requires an external Postgres/MySQL DSN (see README).
