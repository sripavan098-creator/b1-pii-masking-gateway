"""Declarative OPA-style role & purpose policy evaluator for Saffron Bank."""

from __future__ import annotations

from typing import Any


class PolicyEngine:
    """Evaluates (role, purpose, column, sensitivity) -> masking action."""

    def __init__(self, policy: dict[str, Any]):
        self.policy = policy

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
