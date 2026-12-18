#!/usr/bin/env python3
"""Generate a deterministic synthetic Saffron Bank dataset for the official 9-table schema.

The organizers' BFSI-01 dataset is drop-in compatible: this generator mirrors the same
tables and columns, and ``scripts/load_csv.py`` loads any directory of official CSVs.

Examples
--------
    python scripts/generate_dataset.py                    # 200 customers, 2000 transactions
    python scripts/generate_dataset.py --customers 2000 --transactions 100000
    python scripts/generate_dataset.py --db data/saffron_bank.db --force
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sqlite3
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from b1gate.schema import TABLE_COLUMNS, TABLES, create_schema, insert_rows  # noqa: E402

FIRST_NAMES = [
    "Aarav", "Vivaan", "Aditya", "Arjun", "Reyansh", "Krishna", "Ishaan", "Rohan",
    "Kabir", "Ananya", "Diya", "Aadhya", "Saanvi", "Pari", "Ira", "Meera", "Priya",
    "Kavya", "Sneha", "Neha", "Rahul", "Vikram", "Sanjay", "Deepak", "Manish",
    "Pooja", "Divya", "Ritu", "Shruti", "Nikhil", "Amit", "Harish", "Lalit",
]
LAST_NAMES = [
    "Sharma", "Verma", "Nair", "Reddy", "Iyer", "Menon", "Gupta", "Patel", "Joshi",
    "Rao", "Kulkarni", "Chatterjee", "Bose", "Singh", "Kaur", "Mehta", "Shah",
    "Pillai", "Naidu", "Desai", "Mishra", "Banerjee", "Krishnan", "Subramanian",
]
CITIES = [
    ("Bengaluru", "KA", "560038"), ("Mumbai", "MH", "400020"), ("Pune", "MH", "411001"),
    ("Chennai", "TN", "600001"), ("Hyderabad", "TS", "500001"), ("Kochi", "KL", "682031"),
    ("Delhi", "DL", "110001"), ("Ahmedabad", "GJ", "380001"), ("Jaipur", "RJ", "302001"),
    ("Kolkata", "WB", "700001"), ("Lucknow", "UP", "226001"), ("Coimbatore", "TN", "641001"),
]
US_CITIES = [
    ("San Jose", "CA", "95112"), ("Fremont", "CA", "94538"), ("Jersey City", "NJ", "07302"),
    ("Austin", "TX", "73301"), ("Seattle", "WA", "98101"), ("Edison", "NJ", "08817"),
]
OCCUPATIONS = ["Engineer", "Doctor", "Teacher", "Business Owner", "Analyst", "Nurse", "Lawyer", "Retired", "Student", "Driver"]
SEGMENTS = ["RETAIL", "HNI", "SME", "CORPORATE"]
CHANNELS = ["UPI", "NEFT", "IMPS", "ATM", "POS", "NETBANKING", "CHEQUE"]
TICKET_CHANNELS = ["WHATSAPP", "EMAIL", "CALL", "APP", "BRANCH"]
TICKET_CATEGORIES = ["CARD", "UPI", "KYC", "LOAN", "NETBANKING", "ACCOUNT"]
PRIORITIES = ["HIGH", "MED", "LOW"]
LOAN_TYPES = ["PERSONAL", "HOME", "AUTO", "EDUCATION", "GOLD"]
EMP_TYPES = ["SALARIED", "SELF_EMPLOYED", "BUSINESS"]
DECISIONS = ["APPROVED", "APPROVED", "APPROVED", "REVIEW", "REJECTED"]
CARD_VARIANTS = ["CLASSIC", "GOLD", "PLATINUM", "BUSINESS", "SIGNATURE"]

TICKET_TEMPLATES = [
    "Sir card {card} block ho gaya, PAN {pan} verify kar dijiye please",
    "UPI {upi} se payment fail ho raha hai, alternate number {phone} hai",
    "Aadhaar {aadhaar} update karna hai, document {email} pe bheja hai",
    "Statement chahiye email {email} par, account {account}",
    "ATM se cash nahi nikla, card {card}, branch IFSC {ifsc}",
    "KYC rejected dikha raha hai, PAN {pan}, dob mismatch",
    "Loan EMI auto-debit fail, call {phone} after 6pm",
    "Cheque bounce ho gaya, beneficiary account {account}, contact {phone}",
    "Nominee change karna hai, name {name}, aadhaar {aadhaar}",
    "Net banking locked, reset link {email} pe nahi aaya",
]
NARRATION_TEMPLATES = [
    "UPI/{upi}/{counterparty}",
    "NEFT/{ifsc}/{counterparty}",
    "IMPS/{counterparty}/ref {ref}",
    "POS/{counterparty}/CARD {card_last4}",
    "ATM WDL",
    "Salary credit {counterparty}",
    "EMI debit {counterparty}",
]


def luhn_complete(prefix: str, rng: random.Random, length: int = 16) -> str:
    body = prefix + "".join(str(rng.randint(0, 9)) for _ in range(length - 1 - len(prefix)))
    total = 0
    for idx, char in enumerate(reversed(body)):
        digit = int(char)
        if idx % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return body + str((10 - total % 10) % 10)


def pan_number(rng: random.Random) -> str:
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return (
        "".join(rng.choice(letters) for _ in range(5))
        + "".join(str(rng.randint(0, 9)) for _ in range(4))
        + rng.choice(letters)
    )


def aadhaar_number(rng: random.Random) -> str:
    digits = f"{rng.randint(2, 9)}" + "".join(str(rng.randint(0, 9)) for _ in range(11))
    return f"{digits[:4]} {digits[4:8]} {digits[8:]}"


def phone(rng: random.Random) -> str:
    return f"+91-{rng.choice('6789')}{''.join(str(rng.randint(0, 9)) for _ in range(9))}"


def email_for(first: str, last: str, rng: random.Random) -> str:
    domains = ["saffronbank.example", "webmail.example", "mailbox.example"]
    return f"{first.lower()}.{last.lower()}{rng.randint(1, 99)}@{rng.choice(domains)}"


def build(seed: int, customers_n: int, transactions_n: int) -> dict[str, list[dict]]:
    rng = random.Random(seed)
    data: dict[str, list[dict]] = {t: [] for t in TABLES}

    branches = []
    for idx in range(1, 13):
        city, state, pin = CITIES[idx % len(CITIES)]
        branches.append(
            {
                "branch_code": f"{idx:04d}",
                "ifsc": f"SAFF0{idx:06d}",
                "branch_nm": f"{city} Main",
                "addr": f"{rng.randint(1, 200)} {city} Road",
                "city": city,
                "state": state,
                "pincode": pin,
                "branch_phone": f"+91-80-{rng.randint(2000000, 2999999)}",
                "branch_email": f"br{idx:04d}@saffronbank.example",
                "region": ["SOUTH", "WEST", "NORTH", "EAST"][idx % 4],
                "opened_on": (date(2010, 1, 1) + timedelta(days=rng.randint(0, 5000))).isoformat(),
            }
        )
    data["branches"] = branches

    accounts: list[dict] = []
    cards: list[dict] = []
    kyc_rows: list[dict] = []
    intl_rows: list[dict] = []
    loan_rows: list[dict] = []
    ticket_rows: list[dict] = []

    for idx in range(1, customers_n + 1):
        first, last = rng.choice(FIRST_NAMES), rng.choice(LAST_NAMES)
        name = f"{first} {last}"
        city, state, pin = rng.choice(CITIES)
        branch = rng.choice(branches)
        cust_id = f"CUST{idx:05d}"
        cust_phone = phone(rng)
        cust_email = email_for(first, last, rng)
        data["customers"].append(
            {
                "customer_id": cust_id,
                "cust_nm": name,
                "gender": rng.choice(["M", "F"]),
                "dob_dt": (date(1955, 1, 1) + timedelta(days=rng.randint(0, 20000))).isoformat(),
                "mob_no": cust_phone,
                "emailid": None if rng.random() < 0.05 else cust_email,
                "addr_line1": f"{rng.randint(1, 300)} {rng.choice(['MG', 'Park', 'Lake', 'Hill', 'Market'])} Road",
                "addr_line2": None if rng.random() < 0.6 else f"Flat {rng.randint(1, 40)}{rng.choice('ABC')}",
                "city": city,
                "state": state,
                "pincode": pin,
                "pita_nm": f"{rng.choice(FIRST_NAMES)} {last}",
                "alt_mob": None if rng.random() < 0.5 else phone(rng),
                "occupation": rng.choice(OCCUPATIONS),
                "segment": rng.choice(SEGMENTS),
                "risk_cat": rng.choice(["LOW", "LOW", "MED", "HIGH"]),
                "home_branch": branch["branch_code"],
                "customer_since": (date(2015, 1, 1) + timedelta(days=rng.randint(0, 3800))).isoformat(),
                "preferred_lang": rng.choice(["EN", "HI", "TA", "TE", "KN"]),
                "last_login_ts": (datetime(2026, 9, 1) + timedelta(minutes=rng.randint(0, 100000))).isoformat(),
            }
        )

        pan = pan_number(rng)
        aadhaar = aadhaar_number(rng)
        kyc_rows.append(
            {
                "kyc_id": f"KYC{idx:05d}",
                "customer_id": cust_id,
                "pan_no": None if rng.random() < 0.02 else pan,
                "aadhaar_no": aadhaar,
                "ovd_type": rng.choice(["Aadhaar", "PAN", "Passport", "Voter ID"]),
                "kyc_status": rng.choice(["VERIFIED", "VERIFIED", "VERIFIED", "PENDING", "RE_KYC"]),
                "kyc_mode": rng.choice(["IN-PERSON", "E-KYC", "VIDEO"]),
                "verified_on": (date(2019, 1, 1) + timedelta(days=rng.randint(0, 2400))).isoformat(),
                "verified_by": f"E{rng.randint(100, 999)}",
                "next_review_dt": (date(2027, 1, 1) + timedelta(days=rng.randint(0, 900))).isoformat(),
                "kyc_meta": json.dumps(
                    {"ovd": "Aadhaar", "father_name": f"{rng.choice(FIRST_NAMES)} {last}", "name_match": rng.randint(80, 100)}
                ),
            }
        )

        if rng.random() < 0.08:
            us_city, us_state, us_zip = rng.choice(US_CITIES)
            intl_rows.append(
                {
                    "customer_id": cust_id,
                    "ssn": f"{rng.randint(100, 999)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}",
                    "us_addr": f"{rng.randint(1, 900)} {rng.choice(['Evergreen', 'Maple', 'Cedar', 'Sunset'])} Ter",
                    "us_city": us_city,
                    "us_state": us_state,
                    "us_zip": us_zip,
                    "us_phone": f"+1-{rng.randint(200, 999)}-555-{rng.randint(1000, 9999)}",
                    "residency_status": rng.choice(["NRI", "PIO", "OCI"]),
                    "fatca_flag": rng.choice(["Y", "N"]),
                    "tax_form": rng.choice(["W-8BEN", "W-9", "W-8ECI"]),
                    "tin_country": "US",
                    "fatca_reported_on": (date(2026, 1, 1) + timedelta(days=rng.randint(0, 300))).isoformat(),
                }
            )

        for _ in range(rng.randint(1, 2)):
            account_no = f"9{rng.randint(0, 9):01d}{rng.randint(0, 9999999999):010d}"
            balance = round(rng.choice([rng.uniform(5_000, 200_000), rng.uniform(200_000, 5_000_000)]), 2)
            opened = date(2016, 1, 1) + timedelta(days=rng.randint(0, 3400))
            accounts.append(
                {
                    "account_no": account_no,
                    "customer_id": cust_id,
                    "branch_code": branch["branch_code"],
                    "ifsc": branch["ifsc"],
                    "acct_type": rng.choice(["SAVINGS", "CURRENT", "SALARY", "NRE"]),
                    "curr_bal": balance,
                    "open_dt": opened.isoformat(),
                    "acct_status": rng.choice(["ACTIVE", "ACTIVE", "ACTIVE", "DORMANT"]),
                    "nominee_nm": f"{rng.choice(FIRST_NAMES)} {last}",
                    "nominee_rel": rng.choice(["SPOUSE", "FATHER", "MOTHER", "SON", "DAUGHTER"]),
                    "od_limit_inr": rng.choice([0, 0, 50_000, 250_000]),
                    "int_rate_pct": rng.choice([0.0, 2.5, 3.0, 3.5]),
                    "extra_info": rng.choice(
                        [
                            "Passbook re-issued",
                            f"Cust alt email {cust_email}",
                            f"Callback on {cust_phone}",
                            "KYC pending re-verification",
                        ]
                    ),
                    "last_txn_dt": (datetime(2026, 9, 1) + timedelta(minutes=rng.randint(0, 100000))).isoformat(),
                }
            )

            if rng.random() < 0.55:
                network = rng.choice(["VISA", "MASTERCARD", "RUPAY"])
                prefix = {"VISA": "4111", "MASTERCARD": "5500", "RUPAY": "6011"}[network]
                card_digits = luhn_complete(prefix, rng)
                card_no = f"{card_digits[:4]}-{card_digits[4:8]}-{card_digits[8:12]}-{card_digits[12:]}"
                cards.append(
                    {
                        "CARD_REF": f"CRD{len(cards) + 1:05d}",
                        "CUSTOMER_ID": cust_id,
                        "LINKED_ACCT": account_no,
                        "CARD_NO": card_no,
                        "CARD_NETWORK": network,
                        "CARD_TYPE": rng.choice(["CREDIT", "DEBIT"]),
                        "CARD_VARIANT": rng.choice(CARD_VARIANTS),
                        "NAME_ON_CARD": name.upper(),
                        "EXP_MM": rng.randint(1, 12),
                        "EXP_YYYY": rng.randint(2027, 2032),
                        "CREDIT_LIMIT": rng.choice([50_000, 100_000, 300_000, 500_000, 1_200_000]),
                        "OUTSTANDING_AMT": round(rng.uniform(0, 150_000), 2),
                        "CARD_STATUS": rng.choice(["ACTIVE", "ACTIVE", "ACTIVE", "BLOCKED"]),
                        "ISSUED_ON": (date(2021, 1, 1) + timedelta(days=rng.randint(0, 1800))).isoformat(),
                    }
                )

            if rng.random() < 0.12:
                loan_rows.append(
                    {
                        "app_id": f"APP{len(loan_rows) + 1:05d}",
                        "customer_id": cust_id,
                        "loan_type": rng.choice(LOAN_TYPES),
                        "applied_on": (date(2024, 1, 1) + timedelta(days=rng.randint(0, 900))).isoformat(),
                        "amt_requested_inr": rng.choice([100_000, 250_000, 500_000, 1_500_000, 5_000_000]),
                        "tenure_mths": rng.choice([12, 24, 36, 60, 240]),
                        "declared_income_inr": rng.choice([300_000, 600_000, 1_200_000, 1_800_000, 3_600_000]),
                        "employer_nm": rng.choice(["TechCorp", "Self", "State Hospital", "Retail Mart", "Consulting LLP"]),
                        "emp_type": rng.choice(EMP_TYPES),
                        "credit_score": rng.randint(550, 820),
                        "decision": rng.choice(DECISIONS),
                        "sanctioned_amt_inr": rng.choice([0, 90_000, 450_000, 1_400_000]),
                        "roi_pct": round(rng.uniform(8.5, 16.0), 2),
                        "col_7": pan_number(rng),
                        "remarks": rng.choice(
                            [f"Call {cust_phone} for EMI", f"Docs to {cust_email}", "Income proof pending", "Co-applicant father"]
                        ),
                    }
                )

        for _ in range(rng.choices([0, 1, 2], weights=[0.55, 0.35, 0.10])[0]):
            ticket_rows.append(
                {
                    "ticket_id": f"TKT{len(ticket_rows) + 1:06d}",
                    "customer_id": cust_id,
                    "created_ts": (datetime(2026, 6, 1) + timedelta(minutes=rng.randint(0, 150000))).isoformat(),
                    "channel": rng.choice(TICKET_CHANNELS),
                    "category": rng.choice(TICKET_CATEGORIES),
                    "priority": rng.choice(PRIORITIES),
                    "ticket_text": rng.choice(TICKET_TEMPLATES).format(
                        card=f"{rng.choice(['4111', '5500', '6011'])}-{rng.randint(1000, 9999)}-{rng.randint(1000, 9999)}-{rng.randint(1000, 9999)}",
                        pan=pan,
                        aadhaar=aadhaar,
                        upi=f"{first.lower()}{rng.randint(1, 99)}@saffronupi",
                        phone=cust_phone,
                        email=cust_email,
                        account=account_no,
                        ifsc=branch["ifsc"],
                        name=name,
                    ),
                    "notes": rng.choice(
                        [f"Aadhaar {aadhaar} shared", "Verified last-4", f"Callback {cust_phone}", "Escalated to branch"]
                    ),
                    "status": rng.choice(["OPEN", "OPEN", "RESOLVED", "PENDING"]),
                    "resolved_ts": None,
                    "assigned_to": f"support_{rng.choice(['ravi', 'neha', 'arun', 'divya'])}",
                }
            )

    data["accounts"] = accounts
    data["cards"] = cards
    data["kyc_records"] = kyc_rows
    data["international_customers"] = intl_rows
    data["loan_applications"] = loan_rows
    data["support_tickets"] = ticket_rows

    txn_rows: list[dict] = []
    for idx in range(1, transactions_n + 1):
        acct = accounts[rng.randrange(len(accounts))]
        channel = rng.choice(CHANNELS)
        amount = round(rng.choice([rng.uniform(50, 5_000), rng.uniform(5_000, 250_000)]), 2)
        dr_cr = rng.choice(["DR", "CR"])
        counterparty = rng.choice(
            ["BigBasket", "Vendor", "Salary", "Saffron UPI", "Amazon", "Reliance", "IRCTC", "LIC", "Zomato", "Fuel Station"]
        )
        narration = rng.choice(NARRATION_TEMPLATES).format(
            upi=f"{rng.choice(FIRST_NAMES).lower()}{rng.randint(1, 99)}@saffronupi",
            ifsc=acct["ifsc"],
            counterparty=counterparty,
            ref=f"REF{rng.randint(1000, 9999)}",
            card_last4=f"{rng.randint(1000, 9999)}",
        )
        txn_rows.append(
            {
                "txn_id": f"TXN{idx:08d}",
                "account_no": acct["account_no"],
                "txn_ts": (datetime(2025, 1, 1) + timedelta(minutes=rng.randint(0, 1000000))).isoformat(),
                "amount_inr": amount,
                "dr_cr": dr_cr,
                "channel": channel,
                "counterparty": counterparty,
                "narration": narration,
                "ref_no": f"REF{rng.randint(100000, 999999)}",
                "rrn": f"{rng.randint(10**11, 10**12 - 1)}",
                "bal_after": round(max(0.0, acct["curr_bal"] + (amount if dr_cr == "CR" else -amount)), 2),
                "txn_status": rng.choices(["SUCCESS", "FAILED", "PENDING"], weights=[0.94, 0.04, 0.02])[0],
            }
        )
    data["transactions"] = txn_rows
    return data


def write_csvs(data: dict[str, list[dict]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for table in TABLES:
        path = out_dir / f"{table}.csv"
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=TABLE_COLUMNS[table])
            writer.writeheader()
            for row in data[table]:
                writer.writerow({c: ("" if row.get(c) is None else row.get(c)) for c in TABLE_COLUMNS[table]})


def write_db(data: dict[str, list[dict]], db_path: Path, force: bool) -> dict[str, int]:
    if db_path.exists():
        if not force:
            raise SystemExit(f"{db_path} already exists — pass --force to replace it.")
        db_path.unlink()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        create_schema(conn)
        counts = {table: insert_rows(conn, table, data[table]) for table in TABLES}
        conn.commit()
    finally:
        conn.close()
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--customers", type=int, default=200)
    parser.add_argument("--transactions", type=int, default=2000)
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "data" / "sample", help="CSV output directory")
    parser.add_argument("--db", type=Path, default=None, help="also write a SQLite database at this path")
    parser.add_argument("--force", action="store_true", help="replace an existing database file")
    parser.add_argument("--no-csv", action="store_true", help="skip CSV output")
    args = parser.parse_args()

    data = build(seed=args.seed, customers_n=args.customers, transactions_n=args.transactions)

    if not args.no_csv:
        write_csvs(data, args.out)
        print(f"CSV written to {args.out}")
    if args.db:
        counts = write_db(data, args.db, force=args.force)
        print(f"SQLite written to {args.db}")
    else:
        counts = {t: len(rows) for t, rows in data.items()}

    total = sum(counts.values())
    for table in TABLES:
        print(f"  {table:<26} {counts[table]:>8}")
    print(f"  {'TOTAL':<26} {total:>8}")


if __name__ == "__main__":
    main()
