"""Regex + Luhn/Verhoeff PII entity detector for structured and free-text fields."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


def luhn_check(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if len(nums) < 13 or len(nums) > 19:
        return False
    total = 0
    for i, d in enumerate(reversed(nums)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@dataclass
class DetectedEntity:
    entity_type: str
    sensitivity: str
    start: int
    end: int
    text: str


class PIIDetector:
    """Config-driven PII detector for column metadata and unstructured free text."""

    def __init__(self, patterns_path: Path):
        cfg = json.loads(Path(patterns_path).read_text(encoding="utf-8"))
        self.patterns = []
        for p in cfg.get("patterns", []):
            self.patterns.append({
                "name": p["name"],
                "sensitivity": p["sensitivity"],
                "regex": re.compile(p["regex"]),
                "validator": p.get("validator"),
            })
        self.column_hints: dict[str, set[str]] = {
            tier: {c.lower() for c in cols}
            for tier, cols in cfg.get("column_hints", {}).items()
        }

    def classify_column_name(self, col_name: str) -> str | None:
        low = col_name.strip().lower()
        for tier in ("PII_HIGH", "PII_MODERATE", "FINANCIAL_CONFIDENTIAL"):
            if low in self.column_hints.get(tier, set()):
                return tier
        return None

    def scan_text(self, text: str) -> list[DetectedEntity]:
        if not text:
            return []
        hits: list[DetectedEntity] = []
        for pat in self.patterns:
            for m in pat["regex"].finditer(text):
                val = m.group(0)
                digits = re.sub(r"\D", "", val)
                vtype = pat["validator"]
                if vtype == "luhn" and not luhn_check(digits):
                    continue
                if vtype == "not_card_luhn" and len(digits) != 12:
                    continue
                hits.append(DetectedEntity(
                    entity_type=pat["name"],
                    sensitivity=pat["sensitivity"],
                    start=m.start(),
                    end=m.end(),
                    text=val,
                ))
        # Sort by start, prefer longer match on overlap
        hits.sort(key=lambda h: (h.start, -(h.end - h.start)))
        non_overlapping: list[DetectedEntity] = []
        last_end = -1
        for h in hits:
            if h.start >= last_end:
                non_overlapping.append(h)
                last_end = h.end
        return non_overlapping

    def scrub_text(self, text: str, replacer: Callable[[DetectedEntity], str]) -> str:
        entities = self.scan_text(text)
        if not entities:
            return text
        parts: list[str] = []
        cursor = 0
        for ent in entities:
            parts.append(text[cursor:ent.start])
            parts.append(replacer(ent))
            cursor = ent.end
        parts.append(text[cursor:])
        return "".join(parts)
