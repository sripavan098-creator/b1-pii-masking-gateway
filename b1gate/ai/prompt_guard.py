"""Prompt scrubber ensuring zero raw PII ever reaches an LLM prompt."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..scanner import PolicyScanner


@dataclass
class PromptScrubber:
    """Scrubs outgoing prompt strings and retains captured prompts for adversarial verification."""

    scanner: PolicyScanner
    captured_prompts: list[str] = field(default_factory=list)

    def scrub_and_capture(self, text: str) -> str:
        scrubbed = text
        for pat in self.scanner.compiled_patterns:
            scrubbed = pat.regex.sub(f"[{pat.name}_REDACTED]", scrubbed)
        if getattr(self.scanner, "ner", None) is not None:
            scrubbed = self.scanner.ner.scrub_entities(scrubbed)
        self.captured_prompts.append(scrubbed)
        return scrubbed
