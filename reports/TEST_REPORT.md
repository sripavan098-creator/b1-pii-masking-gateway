# Test report

Generated: 2026-12-18T23:12:05+00:00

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
| 227 | 208 | 0 | 0 | 19 | 36.272 |

## Per test file

| Test module | Passed | Failed | Skipped |
|---|---|---|---|
|  | 0 | 0 | 1 |
| tests.test_ai_and_ner | 6 | 0 | 0 |
| tests.test_api_endpoints | 53 | 0 | 0 |
| tests.test_audit_tamper | 14 | 0 | 0 |
| tests.test_b1gate_security | 11 | 0 | 2 |
| tests.test_backend_parity | 5 | 0 | 0 |
| tests.test_dataset_and_selftest | 6 | 0 | 0 |
| tests.test_enterprise_hardening | 6 | 0 | 0 |
| tests.test_lineage_bypass | 7 | 0 | 0 |
| tests.test_masking_roles | 4 | 0 | 0 |
| tests.test_mysql_parity | 0 | 0 | 10 |
| tests.test_observability | 6 | 0 | 0 |
| tests.test_offline_paths | 47 | 0 | 0 |
| tests.test_postgres_bootstrap | 0 | 0 | 5 |
| tests.test_reporting | 4 | 0 | 0 |
| tests.test_security_controls | 4 | 0 | 0 |
| tests.test_signature_features | 6 | 0 | 0 |
| tests.test_sql_guard | 14 | 0 | 0 |
| tests.test_sql_identifiers | 9 | 0 | 1 |
| tests.test_synthetic_pii | 3 | 0 | 0 |
| tests.test_tracks_abcd | 3 | 0 | 0 |

## Line coverage

| Scope | Lines | Covered | Percent |
|---|---|---|---|
| `b1gate` | 3002 | 2513 | 83.7% |

`tests/test_postgres_bootstrap.py` skips without `B1_PG_DSN`, so a local run is a
little lower than the CI run, which starts a real `postgres:16` service.

## Skipped tests and why

- `::tests.test_ui_smoke` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_b1gate_security::test_official_129k_sqlite_and_postgres_parity` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_b1gate_security::test_official_use_cases_across_all_9_tables_and_both_backends` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_bootstrap_loads_every_row_of_the_official_dump` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_schema_map_exposes_all_120_columns` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_integrity_snapshot_matches_sqlite` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_masking_matches_between_sqlite_and_mysql` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_scanner_tags_mysql_columns_like_sqlite` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_free_text_scrub_runs_on_mysql` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_guard_denies_the_same_probes_on_mysql` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_mysql_session_is_read_only` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_identifier_quoting_follows_the_dialect` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_mysql_parity::test_all_caps_names_are_detected` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_postgres_bootstrap::test_bootstrap_loads_every_row_of_the_official_dump` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_postgres_bootstrap::test_masking_matches_between_sqlite_and_postgres` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_postgres_bootstrap::test_pg_audit_chain_is_hash_linked_and_verifies` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_postgres_bootstrap::test_pg_audit_chain_detects_an_edited_row` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_postgres_bootstrap::test_gateway_uses_postgres_when_asked` — requires an external Postgres/MySQL DSN (see README).
- `tests.test_sql_identifiers::test_lowercase_sql_matches_on_official_postgres` — requires an external Postgres/MySQL DSN (see README).
