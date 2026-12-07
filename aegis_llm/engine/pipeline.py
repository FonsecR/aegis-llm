"""Guardrail inspection pipeline for OpenAI-compatible chat completion requests and responses."""

from __future__ import annotations

import copy
import time
from typing import Any

from aegis_llm.engine.dlp import scan_and_redact_text
from aegis_llm.engine.injection import inspect_prompt_injection
from aegis_llm.engine.tool_guard import inspect_tool_calls
from aegis_llm.models import Decision, InspectionResult, PolicyConfig, RuleMatch


def _decide(matches: list[RuleMatch]) -> tuple[Decision, int]:
    if not matches:
        return "ALLOW", 0
    risk = min(100, max(m.score for m in matches) + max(0, (len(matches) - 1) * 5))
    if any(m.action == "BLOCK" for m in matches):
        return "BLOCKED", risk
    if any(m.action == "REDACT" for m in matches):
        return "REDACTED", risk
    return "AUDIT", risk


class GuardrailPipeline:
    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy

    def inspect_request(self, payload: dict[str, Any]) -> InspectionResult:
        t0 = time.perf_counter()
        sanitized = copy.deepcopy(payload)
        matches: list[RuleMatch] = []

        for msg in sanitized.get("messages") or []:
            if not isinstance(msg, dict):
                continue
            role = msg.get("role", "user")
            content = msg.get("content")
            if isinstance(content, str):
                # Inspect user/tool messages for prompt injection & indirect RAG injection
                if role in ("user", "tool"):
                    matches.extend(inspect_prompt_injection(content, self.policy.prompt_injection))
                # DLP on inbound content
                new_content, dlp_matches = scan_and_redact_text(content, self.policy.dlp, self.policy.dlp.request_action)
                msg["content"] = new_content
                matches.extend(dlp_matches)

        decision, risk = _decide(matches)
        latency = round((time.perf_counter() - t0) * 1000, 2)
        return InspectionResult(
            decision=decision,
            risk_score=risk,
            matches=matches,
            sanitized_payload=sanitized,
            latency_ms=latency,
        )

    def inspect_response(self, payload: dict[str, Any]) -> InspectionResult:
        t0 = time.perf_counter()
        sanitized = copy.deepcopy(payload)
        matches: list[RuleMatch] = []

        for choice in sanitized.get("choices") or []:
            msg = choice.get("message") if isinstance(choice, dict) else None
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                new_content, dlp_matches = scan_and_redact_text(content, self.policy.dlp, self.policy.dlp.response_action)
                msg["content"] = new_content
                matches.extend(dlp_matches)

            tool_calls = msg.get("tool_calls") or []
            if isinstance(tool_calls, list) and tool_calls:
                matches.extend(inspect_tool_calls(tool_calls, self.policy.tool_guard))

        decision, risk = _decide(matches)
        latency = round((time.perf_counter() - t0) * 1000, 2)
        return InspectionResult(
            decision=decision,
            risk_score=risk,
            matches=matches,
            sanitized_payload=sanitized,
            latency_ms=latency,
        )
