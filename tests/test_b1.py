"""Automated tests for b1-pii-masking-gateway (roles, free-text, token TTL, zero-leakage logs)."""

from __future__ import annotations

import io
import json
import logging
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
B1_KIT = Path("/Users/ksruzanroy/.gemini/antigravity/scratch/B1_Smart_Data_Masking_PII")

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from db_adapter import DatabaseAdapter, validate_readonly_sql  # noqa: E402
from gateway import MaskingGateway  # noqa: E402
from scanner import scan_database  # noqa: E402
from token_vault import EphemeralTokenVault  # noqa: E402
from verhoeff import verhoeff_validate  # noqa: E402


class TestB1MaskingGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gw = MaskingGateway(
            policy_path=ROOT / "config" / "masking_policy.json",
            patterns_path=ROOT / "config" / "pii_patterns.json",
            users_csv=B1_KIT / "data" / "users.csv",
        )
        cls.db = DatabaseAdapter("sqlite", B1_KIT / "sql" / "sqlite" / "saffron_bank.db")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.db.close()

    def test_schema_wide_scanner_covers_all_9_tables(self) -> None:
        inv = scan_database(self.db, self.gw.detector, sample_limit=25)
        self.assertEqual(len(inv["tables"]), 9)
        self.assertEqual(inv["tables"]["kyc_records"]["columns"]["aadhaar_no"]["sensitivity"], "PII_HIGH")
        self.assertEqual(inv["tables"]["international_customers"]["columns"]["ssn"]["sensitivity"], "PII_HIGH")
        self.assertEqual(inv["tables"]["cards"]["columns"]["CARD_NO"]["sensitivity"], "PII_HIGH")

    def test_role_based_masking_admin_vs_support_vs_analyst(self) -> None:
        sql = (
            "SELECT c.cust_nm, c.mob_no, k.pan_no, k.aadhaar_no, ic.ssn, a.curr_bal "
            "FROM customers c "
            "JOIN kyc_records k ON c.customer_id = k.customer_id "
            "JOIN international_customers ic ON c.customer_id = ic.customer_id "
            "JOIN accounts a ON c.customer_id = a.customer_id LIMIT 1"
        )
        admin_row = self.gw.execute_query(self.db, "admin_anita", sql)["rows"][0]
        sup_row = self.gw.execute_query(self.db, "support_ravi", sql)["rows"][0]
        ana_row = self.gw.execute_query(self.db, "analyst_kavya", sql)["rows"][0]

        # Admin sees raw unmasked PAN/SSN/mobile
        self.assertFalse(str(admin_row["pan_no"]).startswith("XXXXX"))
        self.assertNotEqual(admin_row["ssn"], "[REDACTED]")
        self.assertFalse(str(admin_row["mob_no"]).startswith("XXXXXX"))

        # Support gets partial masking + SSN redacted
        self.assertTrue(str(sup_row["aadhaar_no"]).startswith("XXXX-XXXX-"))
        self.assertTrue(str(sup_row["pan_no"]).startswith("XXXXX"))
        self.assertEqual(sup_row["ssn"], "[REDACTED]")

        # Analyst gets redacted PII_HIGH, tokenized name, bucketed balance
        self.assertEqual(ana_row["aadhaar_no"], "[REDACTED]")
        self.assertEqual(ana_row["pan_no"], "[REDACTED]")
        self.assertTrue(str(ana_row["cust_nm"]).startswith("TOK_CUST_NM_"))
        self.assertIn(ana_row["curr_bal"], {"<10k", "10k-100k", "100k-1M", "1M+"})

    def test_free_text_and_pre_inference_prompt_masking(self) -> None:
        ctx = self.gw.build_safe_prompt_context(
            self.db,
            "analyst_arnab",
            "SELECT ticket_id, ticket_text FROM support_tickets LIMIT 3",
            "Check Aadhaar 2511 2909 9946 and PAN OFSPG0000G for this customer",
        )
        self.assertNotIn("2511 2909 9946", ctx["safe_question"])
        self.assertNotIn("OFSPG0000G", ctx["safe_question"])
        self.assertIn("TOK_AADHAAR_", ctx["safe_question"])
        self.assertIn("TOK_PAN_", ctx["safe_question"])

    def test_ephemeral_vault_ttl_expiration(self) -> None:
        vault = EphemeralTokenVault(ttl_seconds=10)
        tok = vault.tokenize("PAN", "OFSPG0000G", now=100.0)
        self.assertEqual(vault.detokenize(tok, now=105.0), "OFSPG0000G")
        self.assertIsNone(vault.detokenize(tok, now=111.0))

    def test_zero_leakage_logger(self) -> None:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        self.gw.logger.logger.addHandler(handler)
        try:
            self.gw.logger.info("Customer PAN OFSPG0000G SSN 935-22-8793 Aadhaar 2511 2909 9946")
        finally:
            self.gw.logger.logger.removeHandler(handler)
        logged = stream.getvalue()
        self.assertNotIn("OFSPG0000G", logged)
        self.assertNotIn("935-22-8793", logged)
        self.assertNotIn("2511 2909 9946", logged)

    def test_verhoeff_checksum_distinguishes_synthetic_aadhaar(self) -> None:
        # Saffron Bank synthetic Aadhaar deliberately fails Verhoeff
        self.assertFalse(verhoeff_validate("2511 2909 9946"))
        # Valid Verhoeff 12-digit test number passes
        self.assertTrue(verhoeff_validate("234567890124"))

    def test_blast_radius_and_purpose_drift_guard(self) -> None:
        # Support querying KYC pan_no/aadhaar_no with purpose='general' (no active ticket) downgrades to Analyst
        res = self.gw.execute_query(
            self.db,
            "support_neha",
            "SELECT pan_no, aadhaar_no FROM kyc_records LIMIT 2",
            purpose="general",
        )
        self.assertEqual(res["role"], "Analyst")
        self.assertIn("PURPOSE_DRIFT_NO_TICKET_CONTEXT", res["policy_reasons"])
        self.assertEqual(res["rows"][0]["aadhaar_no"], "[REDACTED]")

    def test_readonly_sql_blocks_writes(self) -> None:
        with self.assertRaises(ValueError):
            validate_readonly_sql("DROP TABLE customers")


if __name__ == "__main__":
    unittest.main()
