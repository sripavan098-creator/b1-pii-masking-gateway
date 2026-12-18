"""Agentic Gateway Copilot & Policy Twist Copilot (zero API keys required)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..auth import AuthenticatedCaller
from ..gateway import B1Gateway, PolicyDeniedError
from .llm_client import LLMClient, build_llm_client
from .prompt_guard import PromptScrubber

ACTION_RANK = {
    "ALLOW": 0,
    "BUCKET": 1,
    "HASH": 2,
    "PARTIAL": 3,
    "FREE_TEXT_SCRUB": 4,
    "TOKENIZE": 5,
    "REDACT": 6,
    "BLOCK": 7,
}


class GatewayCopilot:
    """Multi-step agentic Copilot: plans, runs under capped `agent` role, self-heals on block, re-runs for UI."""

    def __init__(self, gateway: B1Gateway, llm: LLMClient | None = None) -> None:
        self.gateway = gateway
        self.llm = llm or build_llm_client()
        self.scrubber = PromptScrubber(gateway.scanner)

    @staticmethod
    def _self_heal_sql(failed_sql: str, reason_code: str) -> str | None:
        """Autonomously rewrite a blocked query into a compliant non-probing SELECT."""
        if "FILTER_PROBE_BLOCKED" in reason_code:
            # Drop the direct PII WHERE filter and return a safe limited cohort instead
            return "SELECT kyc_id, customer_id, kyc_status, kyc_mode FROM kyc_records LIMIT 5;"
        if "METADATA_PROBE_BLOCKED" in reason_code:
            return "SELECT customer_id, segment, risk_cat, home_branch FROM customers LIMIT 5;"
        if "UNAPPROVED_TABLE_BLOCKED" in reason_code:
            return "SELECT customer_id, cust_nm, segment FROM customers LIMIT 5;"
        return None

    def ask(
        self,
        *,
        invoker: AuthenticatedCaller,
        question: str,
        backend_name: str = "sqlite",
        auto_heal: bool = False,
    ) -> dict[str, Any]:
        backend = self.gateway.backends[backend_name]
        schema_map = backend.get_schema_map()
        schema_summary = "\n".join(f"{t}: {', '.join(cols)}" for t, cols in schema_map.items())

        agent_trace: list[dict[str, Any]] = []
        safe_question = self.scrubber.scrub_and_capture(question)
        agent_trace.append({"step": 1, "action": "plan_and_scrub_prompt", "status": "OK"})

        drafted_sql = self.llm.draft_sql(safe_question, schema_summary)
        agent_trace.append({"step": 2, "action": "draft_sql", "sql": drafted_sql})

        agent_caller = AuthenticatedCaller(
            actor=f"agent_for_{invoker.actor}",
            role="agent",
            tenant_id=invoker.tenant_id,
            auth_method="agent_capped",
        )

        agent_res = None
        block_reason: str | None = None
        try:
            agent_res = self.gateway.execute_query(
                caller=agent_caller,
                sql=drafted_sql,
                backend_name=backend_name,
                purpose="copilot_query",
            )
            agent_trace.append({"step": 3, "action": "execute_as_agent", "status": "OK", "rows": agent_res.row_count})
        except PolicyDeniedError as exc:
            block_reason = exc.reason_code
            agent_trace.append({"step": 3, "action": "execute_as_agent", "status": "BLOCKED", "reason_code": block_reason})

        if block_reason and auto_heal:
            healed_sql = self._self_heal_sql(drafted_sql, block_reason)
            if healed_sql:
                try:
                    agent_res = self.gateway.execute_query(
                        caller=agent_caller,
                        sql=healed_sql,
                        backend_name=backend_name,
                        purpose="copilot_self_heal",
                    )
                    drafted_sql = healed_sql
                    block_reason = None
                    agent_trace.append({"step": 4, "action": "agent_self_heal_retry", "status": "OK", "sql": healed_sql})
                except PolicyDeniedError as exc2:
                    block_reason = exc2.reason_code
                    agent_trace.append({"step": 4, "action": "agent_self_heal_retry", "status": "BLOCKED", "reason_code": block_reason})

        if block_reason:
            explanation = self.llm.explain_result(
                safe_question,
                f"Query blocked by zero-trust policy: {block_reason}.",
                [block_reason],
            )
            return {
                "blocked": True,
                "reason_code": block_reason,
                "drafted_sql": drafted_sql,
                "explanation": explanation,
                "agent_row_count": 0,
                "agent_trace": agent_trace,
                "invoker_result": None,
                "provider": self.llm.provider_name,
            }

        assert agent_res is not None
        masked_preview = json.dumps(agent_res.rows[:3], ensure_ascii=False, default=str)
        safe_preview = self.scrubber.scrub_and_capture(masked_preview)
        reason_codes = [m["reason_code"] for m in agent_res.column_metadata.values()]
        explanation = self.llm.explain_result(
            safe_question,
            f"Returned {agent_res.row_count} rows (agent-masked preview: {safe_preview}).",
            reason_codes,
        )

        # Re-run final SQL under the invoker's own role for the UI (NEVER sent back to the model!)
        invoker_res = self.gateway.execute_query(
            caller=invoker,
            sql=drafted_sql,
            backend_name=backend_name,
        )
        agent_trace.append({"step": len(agent_trace) + 1, "action": "render_for_invoker", "role": invoker.role, "status": "OK"})

        return {
            "blocked": False,
            "reason_code": "OK",
            "drafted_sql": drafted_sql,
            "explanation": explanation,
            "agent_row_count": agent_res.row_count,
            "agent_trace": agent_trace,
            "invoker_result": invoker_res.to_dict(),
            "provider": self.llm.provider_name,
        }


class PolicyTwistCopilot:
    """Proposes JSON policy diffs, dry-runs across all roles, and flags weakening diffs."""

    def __init__(self, gateway: B1Gateway, llm: LLMClient | None = None) -> None:
        self.gateway = gateway
        self.llm = llm or build_llm_client()

    def propose(self, instruction: str, backend_name: str = "sqlite") -> dict[str, Any]:
        diff = self.llm.draft_twist_diff(instruction)
        role = diff["role"]
        column = diff["column"].lower()
        new_action = diff["action"].upper()

        role_cfg = self.gateway.scanner.get_role_policy(role)
        current_action = role_cfg.get("column_overrides", {}).get(column)
        if current_action is None:
            tag = self.gateway.scanner.column_to_tag.get(column, "PUBLIC")
            current_action = role_cfg.get("tag_actions", {}).get(tag, role_cfg.get("default_action", "ALLOW"))

        weakens = ACTION_RANK.get(new_action, 0) < ACTION_RANK.get(current_action, 0)

        return {
            "diff": {"role": role, "column": column, "action": new_action},
            "previous_action": current_action,
            "weakens_protection": weakens,
            "requires_second_confirmation": weakens,
            "provider": self.llm.provider_name,
        }

    def apply(
        self,
        *,
        role: str,
        column: str,
        action: str,
        approved: bool,
        confirm_weaken: bool = False,
    ) -> dict[str, Any]:
        if not approved:
            raise PermissionError("Policy diff must be explicitly approved before applying.")

        role_cfg = self.gateway.scanner.get_role_policy(role)
        current_action = role_cfg.get("column_overrides", {}).get(column.lower())
        if current_action is None:
            tag = self.gateway.scanner.column_to_tag.get(column.lower(), "PUBLIC")
            current_action = role_cfg.get("tag_actions", {}).get(tag, role_cfg.get("default_action", "ALLOW"))

        weakens = ACTION_RANK.get(action.upper(), 0) < ACTION_RANK.get(current_action, 0)
        if weakens and not confirm_weaken:
            raise PermissionError(
                f"Diff weakens protection for {role}.{column} ({current_action} -> {action}); confirm_weaken=True required."
            )

        policy_path = Path(self.gateway.config_dir) / "masking_policy.json"
        with policy_path.open("r", encoding="utf-8") as f:
            cfg = json.load(f)
        cfg["roles"][role].setdefault("column_overrides", {})[column.lower()] = action.upper()
        with policy_path.open("w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)

        info = self.gateway.reload_policies()
        return {"applied": True, "role": role, "column": column.lower(), "action": action.upper(), **info}
