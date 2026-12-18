#!/usr/bin/env python3
"""Load a directory of official 9-table CSVs into a SQLite database.

Use this for the organizers' BFSI-01 dataset (or any dataset that follows the same
schema). Column names are matched after trimming; missing columns are reported
instead of being silently dropped.

    python scripts/load_csv.py --src /path/to/official_csvs --db data/official.db
    B1_DB_PATH=data/official.db python cli.py selftest
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from b1gate.schema import TABLES, create_schema, load_csv_dir  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--src", type=Path, required=True, help="directory containing <table>.csv files")
    parser.add_argument("--db", type=Path, required=True, help="SQLite database to create")
    parser.add_argument("--force", action="store_true", help="replace the database if it exists")
    args = parser.parse_args()

    if not args.src.is_dir():
        raise SystemExit(f"{args.src} is not a directory")
    missing = [t for t in TABLES if not (args.src / f"{t}.csv").exists()]
    if len(missing) == len(TABLES):
        raise SystemExit(f"No <table>.csv files found in {args.src}")
    if args.db.exists():
        if not args.force:
            raise SystemExit(f"{args.db} exists — pass --force to replace it")
        args.db.unlink()

    args.db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(args.db)
    try:
        create_schema(conn)
        counts = load_csv_dir(conn, args.src)
        conn.commit()
    finally:
        conn.close()

    total = sum(counts.values())
    for table in TABLES:
        state = f"{counts[table]:>8}" if table in counts else "   (absent)"
        print(f"  {table:<26} {state}")
    print(f"  {'TOTAL':<26} {total:>8}")
    if missing:
        print(f"\nNot provided (left empty): {', '.join(missing)}")
    print(f"\nDatabase written to {args.db}")
    print(f"Use it with: B1_DB_PATH={args.db} python cli.py selftest")


if __name__ == "__main__":
    main()
