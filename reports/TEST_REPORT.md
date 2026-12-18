# Test report

Generated: 2026-12-18T21:54:53+00:00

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
| 120 | 120 | 0 | 0 | 0 | 58.406 |

## Per test file

| Test module | Passed | Failed | Skipped |
|---|---|---|---|
| tests.test_ai_and_ner | 6 | 0 | 0 |
| tests.test_audit_tamper | 14 | 0 | 0 |
| tests.test_b1gate_security | 13 | 0 | 0 |
| tests.test_backend_parity | 5 | 0 | 0 |
| tests.test_dataset_and_selftest | 6 | 0 | 0 |
| tests.test_enterprise_hardening | 6 | 0 | 0 |
| tests.test_masking_roles | 4 | 0 | 0 |
| tests.test_mysql_parity | 10 | 0 | 0 |
| tests.test_observability | 6 | 0 | 0 |
| tests.test_postgres_bootstrap | 5 | 0 | 0 |
| tests.test_reporting | 4 | 0 | 0 |
| tests.test_security_controls | 4 | 0 | 0 |
| tests.test_signature_features | 6 | 0 | 0 |
| tests.test_sql_guard | 14 | 0 | 0 |
| tests.test_sql_identifiers | 10 | 0 | 0 |
| tests.test_synthetic_pii | 3 | 0 | 0 |
| tests.test_tracks_abcd | 3 | 0 | 0 |
| tests.test_ui_smoke | 1 | 0 | 0 |

## Line coverage

| Scope | Lines | Covered | Percent |
|---|---|---|---|
| `b1gate` | 2992 | 2559 | 85.5% |

`tests/test_postgres_bootstrap.py` skips without `B1_PG_DSN`, so a local run is a
little lower than the CI run, which starts a real `postgres:16` service.
