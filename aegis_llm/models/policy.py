"""Pydantic v2 schemas for security policies, guardrail matches, and SIEM telemetry."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

PolicyAction = Literal["BLOCK", "REDACT", "AUDIT"]
Decision = Literal["ALLOW", "REDACTED", "BLOCKED", "AUDIT"]


class PromptInjectionPolicy(BaseModel):
    enabled: bool = True
    action: Literal["BLOCK", "AUDIT"] = "BLOCK"
    semantic_enabled: bool = True
    semantic_threshold: float = Field(default=0.42, ge=0.1, le=0.99)


class DLPDetectorsConfig(BaseModel):
    aws_access_key: bool = True
    private_key: bool = True
    jwt_token: bool = True
    bearer_token: bool = True
    cpf: bool = True
    cnpj: bool = True


class DLPPolicy(BaseModel):
    enabled: bool = True
    request_action: PolicyAction = "REDACT"
    response_action: PolicyAction = "REDACT"
    detectors: DLPDetectorsConfig = Field(default_factory=DLPDetectorsConfig)


class ToolGuardPolicy(BaseModel):
    enabled: bool = True
    action: Literal["BLOCK", "AUDIT"] = "BLOCK"
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_email_domains: list[str] = Field(default_factory=list)
    blocked_sql_keywords: list[str] = Field(default_factory=lambda: ["DROP", "DELETE", "TRUNCATE", "ALTER"])


class PolicyConfig(BaseModel):
    version: str = "1.0"
    max_body_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=20 * 1024 * 1024)
    prompt_injection: PromptInjectionPolicy = Field(default_factory=PromptInjectionPolicy)
    dlp: DLPPolicy = Field(default_factory=DLPPolicy)
    tool_guard: ToolGuardPolicy = Field(default_factory=ToolGuardPolicy)


class RuleMatch(BaseModel):
    rule_id: str
    category: Literal["Prompt Injection", "Indirect Injection", "DLP", "Tool Guard"]
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    score: int = Field(ge=0, le=100)
    action: PolicyAction
    detail: str
    owasp_llm: str


class InspectionResult(BaseModel):
    decision: Decision = "ALLOW"
    risk_score: int = 0
    matches: list[RuleMatch] = Field(default_factory=list)
    sanitized_payload: dict[str, Any] = Field(default_factory=dict)
    latency_ms: float = 0.0


class TelemetryEvent(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    trace_id: str
    incident_id: str | None = None
    user_id: str = "anonymous"
    direction: Literal["request", "response"]
    model: str = "unknown"
    decision: Decision
    risk_score: int = 0
    triggered_rules: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    payload_sanitized: str = ""
