"""Hot-reloadable policy and pattern configuration loader."""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CompiledPattern:
    name: str
    sensitivity_tag: str
    regex: re.Pattern[str]


class PolicyEngine:
    """Loads and hot-reloads masking_policy.json and pii_patterns.json."""

    def __init__(self, config_dir: Path | str) -> None:
        self.config_dir = Path(config_dir)
        self._lock = threading.RLock()
        self.patterns_config: dict[str, Any] = {}
        self.policy_config: dict[str, Any] = {}
        self.compiled_patterns: list[CompiledPattern] = []
        self.column_to_tag: dict[str, str] = {}
        self.reload()

    def reload(self) -> dict[str, Any]:
        """Reload both JSON config files from disk and recompile regexes."""
        patterns_path = self.config_dir / "pii_patterns.json"
        policy_path = self.config_dir / "masking_policy.json"

        with patterns_path.open("r", encoding="utf-8") as f:
            patterns_data = json.load(f)
        with policy_path.open("r", encoding="utf-8") as f:
            policy_data = json.load(f)

        compiled = [
            CompiledPattern(
                name=p["name"],
                sensitivity_tag=p["sensitivity_tag"],
                regex=re.compile(p["regex"]),
            )
            for p in patterns_data.get("patterns", [])
        ]

        col_map: dict[str, str] = {}
        for tag, cols in patterns_data.get("column_hints", {}).items():
            for col in cols:
                col_map[col.lower()] = tag

        with self._lock:
            self.patterns_config = patterns_data
            self.policy_config = policy_data
            self.compiled_patterns = compiled
            self.column_to_tag = col_map

        return {
            "patterns_version": patterns_data.get("version", "unknown"),
            "policy_version": policy_data.get("version", "unknown"),
            "pattern_count": len(compiled),
            "column_hint_count": len(col_map),
            "roles": list(policy_data.get("roles", {}).keys()),
        }

    def get_role_policy(self, role: str) -> dict[str, Any]:
        with self._lock:
            roles = self.policy_config.get("roles", {})
            if role not in roles:
                raise ValueError(f"Unknown role '{role}'. Allowed: {list(roles.keys())}")
            return roles[role]

    def get_security_config(self) -> dict[str, Any]:
        with self._lock:
            return dict(self.policy_config.get("security", {}))

    def resolve_action(self, role: str, column_name: str, sensitivity_tag: str) -> tuple[str, str]:
        """Resolve (policy_action, reason_code) for a given role, column, and sensitivity tag."""
        role_cfg = self.get_role_policy(role)
        col_key = column_name.strip('"').lower()
        overrides = {k.lower(): v for k, v in role_cfg.get("column_overrides", {}).items()}

        if col_key in overrides:
            action = overrides[col_key]
        else:
            action = role_cfg.get("tag_actions", {}).get(
                sensitivity_tag, role_cfg.get("default_action", "ALLOW")
            )

        reason_code = self._derive_reason_code(action, sensitivity_tag)
        return action, reason_code

    @staticmethod
    def _derive_reason_code(action: str, sensitivity_tag: str) -> str:
        if action == "ALLOW":
            return "POLICY_ALLOW"
        if action == "FREE_TEXT_SCRUB":
            return "FREE_TEXT_SCRUB"
        if sensitivity_tag in {"PII_HIGH", "FINANCIAL_CONFIDENTIAL"}:
            return sensitivity_tag
        return "ROLE_RESTRICTED"
"""Declarative OPA-style role & purpose policy evaluator for Saffron Bank."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


class PolicyEngine:
    """Evaluates (role, purpose, column, sensitivity) + blast-radius / purpose-drift guard."""

    def __init__(self, policy: dict[str, Any]):
        self.policy = policy
        self._query_counts: dict[str, int] = defaultdict(int)

    def check_blast_radius_and_drift(
        self,
        session_user: str,
        role: str,
        purpose: str,
        columns: list[str],
        row_count: int,
    ) -> tuple[str, list[str]]:
        """Return (effective_role, policy_reasons); downgrades Support -> Analyst on drift/spike."""
        if role == "Admin":
            return role, []
        self._query_counts[session_user] += 1
        br = self.policy.get("blast_radius", {})
        max_q = int(br.get("max_queries_per_session", 20))
        max_r = int(br.get("max_rows_per_query_non_admin", 50))
        restricted = {c.lower() for c in br.get("purpose_restricted_columns", [])}
        reasons: list[str] = []

        if self._query_counts[session_user] > max_q:
            reasons.append("BLAST_RADIUS_QUERY_SPIKE")
        if row_count > max_r:
            reasons.append("BLAST_RADIUS_BULK_ROWS")
        if role == "Support" and purpose == "general" and any(c.lower() in restricted for c in columns):
            reasons.append("PURPOSE_DRIFT_NO_TICKET_CONTEXT")

        if reasons:
            return "Analyst", reasons
        return role, []

    def decide_action(
        self,
        role: str,
        column: str,
        sensitivity: str | None,
        purpose: str = "general",
    ) -> str:
        role_cfg = self.policy["roles"].get(role)
        if role_cfg is None:
            raise PermissionError(f"Role {role!r} is not defined in masking_policy.json")

        # Purpose-specific overrides (e.g. loan_underwriting)
        purpose_cfg = role_cfg.get("purpose_overrides", {}).get(purpose, {})
        low_col = column.lower()
        if low_col in purpose_cfg:
            return purpose_cfg[low_col]

        overrides = {k.lower(): v for k, v in role_cfg.get("column_overrides", {}).items()}
        if low_col in overrides:
            return overrides[low_col]

        tier_actions = role_cfg.get("tier_actions", {})
        if sensitivity and sensitivity in tier_actions:
            return tier_actions[sensitivity]
        return role_cfg.get("default_action", "raw")
