# Performance

Every number below comes from executing the real gateway against the official
129,260-row SQLite dump. Nothing is estimated.

## Environment

| Item | Value |
|---|---|
| Python | 3.13.15 |
| Platform | Linux-6.8.0-1055-gke-x86_64-with-glibc2.41 |
| sqlglot | 30.41.0 |
| Iterations per workload | 15 (+2 warm-up) |

## Latency (includes parsing, guard, masking, audit append)

| Role | Workload | Rows | p50 | p95 | Min | Max | Masked rows/s |
|---|---|---|---|---|---|---|---|
| Support | card lookup, 100 rows | 100 | 9.1 ms | 10.4 ms | 8.7 ms | 10.5 ms | 11,025 |
| Analyst | customer page, 500 rows | 500 | 26.5 ms | 26.8 ms | 26.1 ms | 27.0 ms | 18,858 |
| Admin | transaction scan, 2000 rows | 500 | 379.4 ms | 434.3 ms | 368.3 ms | 438.6 ms | 1,317 |

## Reading the table

The gateway reports an exact `total_rows` for every query, so a statement without
its own `LIMIT` still materialises the full result set before the page is cut. That is
why the unfiltered transaction scan costs hundreds of milliseconds while a lookup that
carries `LIMIT 100` stays in single digits: the difference is the row fetch, not the
masking. Masking is applied only to the rows the page returns.

## Reproduce

```bash
python scripts/benchmark.py --iterations 15
```

The gateway is rebuilt per run with a throw-away config copy, so the benchmark never
touches `config/` or the tracked audit log.
