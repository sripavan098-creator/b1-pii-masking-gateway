"""Ephemeral in-memory short-TTL token vault (never persisted to disk)."""

from __future__ import annotations

import secrets
import threading
"""Ephemeral in-memory RAM token vault with TTL auto-expiration."""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass


@dataclass
class _VaultEntry:
    raw_value: str
    entity_type: str
    expires_at: float


class EphemeralTokenVault:
    """Short-lived in-memory token store; never writes raw PII to disk."""

    def __init__(self, ttl_seconds: int = 60):
        self.ttl_seconds = ttl_seconds
        self._salt = secrets.token_hex(8)
        self._tok_to_entry: dict[str, _VaultEntry] = {}
        self._val_to_tok: dict[tuple[str, str], str] = {}

    def purge_expired(self, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        expired = [t for t, e in self._tok_to_entry.items() if e.expires_at <= ts]
        for t in expired:
            entry = self._tok_to_entry.pop(t)
            self._val_to_tok.pop((entry.entity_type, entry.raw_value), None)
        return len(expired)

    def tokenize(self, entity_type: str, raw_value: str, now: float | None = None) -> str:
        ts = time.monotonic() if now is None else now
        self.purge_expired(ts)
        key = (entity_type, raw_value)
        if key in self._val_to_tok:
            tok = self._val_to_tok[key]
            self._tok_to_entry[tok].expires_at = ts + self.ttl_seconds
            return tok
        digest = hashlib.sha256(f"{self._salt}:{entity_type}:{raw_value}".encode("utf-8")).hexdigest()[:6].upper()
        tok = f"TOK_{entity_type}_{digest}"
        self._val_to_tok[key] = tok
        self._tok_to_entry[tok] = _VaultEntry(
            raw_value=raw_value,
            entity_type=entity_type,
            expires_at=ts + self.ttl_seconds,
        )
        return tok

    def detokenize(self, token: str, now: float | None = None) -> str | None:
        ts = time.monotonic() if now is None else now
        self.purge_expired(ts)
        entry = self._tok_to_entry.get(token)
        return entry.raw_value if entry else None

    def active_count(self) -> int:
        self.purge_expired()
        return len(self._tok_to_entry)
