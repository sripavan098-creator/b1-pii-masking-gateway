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
