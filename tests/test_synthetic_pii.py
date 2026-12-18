"""Tests for Saffron Bank synthetic PII formats, Hinglish/emoji scrub, and optional NER hook."""

from pathlib import Path

from b1gate.crypto import CryptoMasker, ScopedTokenVault
from b1gate.scanner import PolicyScanner

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def test_synthetic_formats_tagged_without_checksum_drop() -> None:
    scanner = PolicyScanner(CONFIG_DIR)
    assert scanner.scan_lineage("legacy_x", set(), ["ABCDE0000F"]).sensitivity_tag == "PII_HIGH"
    assert scanner.scan_lineage("legacy_x", set(), ["1234 5678 9012"]).sensitivity_tag == "PII_HIGH"
    assert scanner.scan_lineage("legacy_x", set(), ["999988887777"]).sensitivity_tag == "PII_HIGH"
    assert scanner.scan_lineage("legacy_x", set(), ["912-45-6789"]).sensitivity_tag == "PII_HIGH"
    assert scanner.scan_lineage("legacy_x", set(), ["4111-1111-1111-4242"]).sensitivity_tag == "PII_HIGH"
    assert scanner.scan_lineage("legacy_x", set(), ["+91-9000012345"]).sensitivity_tag == "PII_MODERATE"
    assert scanner.scan_lineage("legacy_x", set(), ["SAFF0001234"]).sensitivity_tag == "PII_MODERATE"


def test_free_text_hinglish_emoji_multiline_scrub() -> None:
    scanner = PolicyScanner(CONFIG_DIR)
    masker = CryptoMasker(scanner, ScopedTokenVault(ttl_seconds=60))
    raw = (
        "Sir mera card 4111-1111-1111-4242 block ho gaya 💳\n"
        "PAN ABCDE0000F, Aadhaar 1234 5678 9012, SSN 999-00-1234, "
        "UPI aarav@saffronupi, IFSC SAFF0001234, phone 9999900001 🙏"
    )
    scrubbed = masker.scrub_free_text(raw)
    for secret in [
        "4111-1111-1111-4242",
        "ABCDE0000F",
        "1234 5678 9012",
        "999-00-1234",
        "aarav@saffronupi",
        "SAFF0001234",
        "9999900001",
    ]:
        assert secret not in scrubbed
    assert "Sir mera card" in scrubbed
    assert "🙏" in scrubbed


def test_optional_ner_hook_raises_only_never_lowers() -> None:
    scanner = PolicyScanner(CONFIG_DIR, ner_scorer=lambda txt: ["PERSON"] if "Ramesh" in txt else [])
    ev_public = scanner.scan_lineage("notes_misc", set(), ["Met Ramesh at branch"])
    assert ev_public.sensitivity_tag == "PII_MODERATE"
    assert ev_public.pattern_id == "NER:PERSON"

    # Must never lower a PII_HIGH rule
    ev_high = scanner.scan_lineage("pan_no", {("kyc_records", "pan_no")}, ["Met Ramesh"])
    assert ev_high.sensitivity_tag == "PII_HIGH"
