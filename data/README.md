# Data

No database file is committed. The demo database is built at startup from
`b1gate/bootstrap.py` (schema + two demo customers) plus the committed sample
dataset in `data/sample/` when `B1_DB_PATH` is not set.

## Official schema (9 tables)

| Table | Rows in `data/sample` | What it holds | Sensitive columns |
|---|---|---|---|
| `branches` | 12 | Branch master | `branch_phone`, `branch_email`, `addr` |
| `customers` | 200 | Customer master | `cust_nm`, `dob_dt`, `mob_no`, `emailid`, `addr_line1`, `pita_nm`, `pincode` |
| `kyc_records` | 200 | KYC / OVD documents | `pan_no`, `aadhaar_no`, `kyc_meta` (father's name) |
| `international_customers` | 16 | NRI / FATCA records | `ssn`, `us_addr`, `us_phone` |
| `accounts` | 304 | Deposit accounts | `curr_bal`, `nominee_nm`, `od_limit_inr` |
| `cards` | 160 | Credit / debit cards | `CARD_NO`, `NAME_ON_CARD`, `CREDIT_LIMIT`, `OUTSTANDING_AMT` |
| `transactions` | 2,000 | Transaction ledger | `amount_inr`, `bal_after`, `narration` |
| `support_tickets` | 113 | Free-text support messages | `ticket_text`, `notes` (PAN, Aadhaar, card, phone, email, names) |
| `loan_applications` | 43 | Loan applications | `declared_income_inr`, `amt_requested_inr`, `col_7` (PAN in a misnamed column) |

`data/sample` totals **3,048 rows**. The official BFSI-01 dump is larger
(~129,260 rows across the same nine tables); nothing in the code depends on a
specific row count.

## Regenerate the sample

```bash
python scripts/generate_dataset.py                     # seed 42, 200 customers, 2,000 transactions
python scripts/generate_dataset.py --customers 2000 --transactions 100000
python scripts/generate_dataset.py --db data/saffron_bank.db --force   # also build a SQLite DB
```

The generator is deterministic: the same `--seed` always produces byte-identical
CSVs. Values are synthetic but format-correct: PAN (`ABCDE1234F`), Aadhaar
(12 digits, grouped), Luhn-valid card numbers, IFSC, UPI handles, Indian and US
phone numbers, and Hinglish free-text tickets that contain PII.

## Load your own data (the organizers' dataset)

Any directory of `<table>.csv` files with the official column names works:

```bash
python scripts/load_csv.py --src /path/to/official_csvs --db data/official.db
B1_DB_PATH=data/official.db python cli.py selftest
B1_DB_PATH=data/official.db python cli.py demo
B1_DB_PATH=data/official.db python -m uvicorn b1gate.app:app --port 8000
```

The loader creates the schema, inserts every row it finds, prints per-table
counts, and reports tables that were not provided. It never writes to the source
CSVs.

## Where data lives at runtime

| Variable | Default | Meaning |
|---|---|---|
| `B1_DB_PATH` | `data/saffron_bank.db` | SQLite database used by the gateway |
| `B1_PG_DSN` | unset | PostgreSQL DSN; enables the real PostgreSQL backend |
| `B1_MYSQL_DSN` | unset | MySQL DSN; enables the real MySQL backend |
| `B1_AUDIT_LOG` | `logs/b1gate_audit.jsonl` | Append-only hash-chained audit log |

`.gitignore` excludes `*.db`, `data/backups/` and `logs/`, so no data dump or
audit log is ever committed.
