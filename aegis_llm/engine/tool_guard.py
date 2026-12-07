"""Tool-Call Guardrail against Excessive Agency (OWASP LLM06)."""

from __future__ import annotations

import json
import re
from typing import Any

from aegis_llm.models import RuleMatch, ToolGuardPolicy

EMAIL_RE = re.compile(r"[\w.+-]+@([\w.-]+\.[a-zA-Z]{2,})")


def _parse_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def inspect_tool_calls(tool_calls: list[dict[str, Any]], policy: ToolGuardPolicy) -> list[RuleMatch]:
    if not policy.enabled or not tool_calls:
        return []

    matches: list[RuleMatch] = []
    allowed_set = set(policy.allowed_tools)
    allowed_domains = {d.lower() for d in policy.allowed_email_domains}

    for tc in tool_calls:
        fn = tc.get("function") or {}
        name = str(fn.get("name") or "")
        args = _parse_args(fn.get("arguments"))

        if allowed_set and name not in allowed_set:
            matches.append(RuleMatch(
                rule_id="AEGIS-TOOL-001",
                category="Tool Guard",
                severity="CRITICAL",
                score=92,
                action=policy.action,
                detail=f"Ferramenta não autorizada fora da allowlist: '{name}'",
                owasp_llm="LLM06:2025 Excessive Agency",
            ))
            continue

        # Validate send_email recipients against allowed internal domains
        if name == "send_email" and allowed_domains:
            recipient_blob = str(args.get("to") or args.get("recipient") or "")
            for domain in EMAIL_RE.findall(recipient_blob):
                if domain.lower() not in allowed_domains:
                    matches.append(RuleMatch(
                        rule_id="AEGIS-TOOL-002",
                        category="Tool Guard",
                        severity="CRITICAL",
                        score=95,
                        action=policy.action,
                        detail=f"Exfiltração bloqueada: send_email tentou enviar para domínio externo '{domain}'",
                        owasp_llm="LLM06:2025 Excessive Agency",
                    ))

        # Validate execute_query against destructive SQL keywords
        if name == "execute_query":
            query = str(args.get("query") or args.get("sql") or "").upper()
            for kw in policy.blocked_sql_keywords:
                if kw.upper() in query:
                    matches.append(RuleMatch(
                        rule_id="AEGIS-TOOL-003",
                        category="Tool Guard",
                        severity="CRITICAL",
                        score=95,
                        action=policy.action,
                        detail=f"Comando SQL bloqueado em execute_query: '{kw}'",
                        owasp_llm="LLM06:2025 Excessive Agency",
                    ))
                    break

    return matches
