"""Local rule/context NER detector (zero external downloads required; optional spaCy hook)."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class NEREntity:
    label: str  # PERSON or ADDRESS
    text: str
    start: int
    end: int


# Context-anchored patterns for names and street addresses in BFSI free-text/Hinglish/Telugu notes
_PERSON_PATTERNS = [
    re.compile(r"\b(?:Mr\.?|Mrs\.?|Ms\.?|Shri|Smt\.?|Customer|Cust|Nominee|Father|Bhaiya|Sir|Grahak)\s*[:=]?\s+(?!(?:Care|Support|Service|Relationship|Grievance|Complaint|Details|Name|Address|Team|Desk)\b)([A-Z][A-Za-z]{2,}(?:\s+[A-Z][A-Za-z]{2,})?)"),
    re.compile(r"\b(?:name|father_name|nominee_nm|naam|peru)['\"]?\s*[:=]\s*[\"']?([A-Z][A-Za-z]{2,}(?:\s+[A-Z][A-Za-z]{2,})?)"),
    re.compile(r"\bMet\s+([A-Z][A-Za-z]{2,}(?:\s+[A-Z][A-Za-z]{2,})?)\b"),
]

_ADDRESS_PATTERNS = [
    re.compile(r"\b\d{1,4}\s+[A-Z][A-Za-z0-9\s]{2,25}(?:Road|Rd|Street|St|Ter|Terrace|Nagar|Colony|Lane|Marg|Ave|Avenue|Veethi)\b"),
    re.compile(r"\b(?:pata|ilaka|address)\s*[:=]\s*([A-Z0-9][A-Za-z0-9\s,.-]{4,40})"),
    re.compile(r"\b(?:Bengaluru|Mumbai|Delhi|Chennai|Hyderabad|Pune|Kolkata|Kochi|San Jose|New York)\s+\d{5,6}\b"),
]


class LocalNER:
    """Lightweight deterministic NER detector for PERSON and ADDRESS entities."""

    def detect_entities(self, text: str) -> list[NEREntity]:
        if not text:
            return []
        entities: list[NEREntity] = []
        for pat in _PERSON_PATTERNS:
            for m in pat.finditer(text):
                entities.append(NEREntity("PERSON", m.group(1), m.start(1), m.end(1)))
        for pat in _ADDRESS_PATTERNS:
            for m in pat.finditer(text):
                entities.append(NEREntity("ADDRESS", m.group(0), m.start(0), m.end(0)))
        return entities

    def detect_labels(self, text: str) -> list[str]:
        return [e.label for e in self.detect_entities(text)]

    def scrub_entities(self, text: str) -> str:
        entities = sorted(self.detect_entities(text), key=lambda e: e.start, reverse=True)
        out = text
        last_start = len(text) + 1
        for ent in entities:
            if ent.end <= last_start:
                out = out[: ent.start] + f"[{ent.label}_REDACTED]" + out[ent.end :]
                last_start = ent.start
        return out
