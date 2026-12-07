"""FastAPI AI Security Gateway application (OpenAI/Ollama drop-in proxy + SIEM telemetry + Dashboard)."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from aegis_llm import __version__
from aegis_llm.config import GatewaySettings, load_settings
from aegis_llm.dashboard.ui import DASHBOARD_HTML
from aegis_llm.engine import GuardrailPipeline
from aegis_llm.models import TelemetryEvent
from aegis_llm.proxy.circuit_breaker import CircuitBreakerOpen
from aegis_llm.proxy.upstream import UpstreamClient
from aegis_llm.telemetry import TelemetryStore


def _preview_messages(payload: dict[str, Any]) -> str:
    msgs = payload.get("messages") or []
    if msgs and isinstance(msgs[-1], dict):
        return str(msgs[-1].get("content") or "")[:180]
    choices = payload.get("choices") or []
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message") or {}
        if msg.get("content"):
            return str(msg["content"])[:180]
        if msg.get("tool_calls"):
            return f"tool_calls: {[t.get('function', {}).get('name') for t in msg['tool_calls']]}"
    return ""


def create_app(settings: GatewaySettings | None = None, upstream_override: UpstreamClient | None = None) -> FastAPI:
    cfg = settings or load_settings()
    pipeline = GuardrailPipeline(cfg.policy)
    telemetry = TelemetryStore()
    upstream = upstream_override or UpstreamClient(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if upstream_override is None:
            await upstream.close()

    app = FastAPI(title="AegisLLM — AI Security Gateway", version=__version__, lifespan=lifespan)
    app.state.settings = cfg
    app.state.telemetry = telemetry
    app.state.pipeline = pipeline

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "upstream": cfg.upstream_url,
            "circuit_breaker": upstream.breaker.state,
            "policy": cfg.policy_path,
        }

    @app.get("/admin/metrics")
    async def metrics() -> dict[str, Any]:
        data = telemetry.metrics()
        data["circuit_breaker"] = upstream.breaker.state
        data["policy"] = cfg.policy_path
        return data

    @app.get("/admin/telemetry")
    async def get_telemetry(limit: int = 50) -> list[dict[str, Any]]:
        return telemetry.recent(limit=max(1, min(limit, 500)))

    @app.get("/dashboard", response_class=HTMLResponse)
    async def dashboard() -> str:
        return DASHBOARD_HTML

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request):
        raw_body = await request.body()
        if len(raw_body) > cfg.policy.max_body_bytes:
            raise HTTPException(status_code=413, detail="Payload exceeds AegisLLM max_body_bytes limit.")
        try:
            payload = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON request body.") from None
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="JSON root must be an object.")

        trace_id = request.headers.get("x-trace-id") or f"tr-{uuid.uuid4().hex[:10]}"
        user_id = request.headers.get("x-user-id") or str(payload.get("user") or "anonymous")
        model = str(payload.get("model") or "unknown")
        incoming_auth = request.headers.get("authorization")

        # === 1. INBOUND GUARDRAIL INSPECTION ===
        req_res = pipeline.inspect_request(payload)
        incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}" if req_res.decision == "BLOCKED" else None
        telemetry.record(TelemetryEvent(
            trace_id=trace_id,
            incident_id=incident_id,
            user_id=user_id,
            direction="request",
            model=model,
            decision=req_res.decision,
            risk_score=req_res.risk_score,
            triggered_rules=[m.rule_id for m in req_res.matches],
            latency_ms=req_res.latency_ms,
            payload_sanitized=_preview_messages(req_res.sanitized_payload),
        ))

        if req_res.decision == "BLOCKED":
            return JSONResponse(
                status_code=403,
                headers={"X-Aegis-Trace-Id": trace_id, "X-Aegis-Incident-Id": incident_id or ""},
                content={
                    "error": {
                        "type": "aegis_security_block",
                        "message": "Request blocked by AegisLLM security policy.",
                        "incident_id": incident_id,
                        "trace_id": trace_id,
                        "risk_score": req_res.risk_score,
                        "triggered_rules": [m.model_dump() for m in req_res.matches],
                    }
                },
            )

        # === 2. UPSTREAM FORWARDING (STREAMING SSE OR JSON) ===
        if req_res.sanitized_payload.get("stream") is True:
            def _log_stream_matches(matches):
                telemetry.record(TelemetryEvent(
                    trace_id=trace_id,
                    user_id=user_id,
                    direction="response",
                    model=model,
                    decision="REDACTED",
                    risk_score=max(m.score for m in matches),
                    triggered_rules=list(dict.fromkeys(m.rule_id for m in matches)),
                    latency_ms=0.5,
                    payload_sanitized="[SSE stream redacted]",
                ))

            try:
                stream = upstream.stream_sse("/v1/chat/completions", req_res.sanitized_payload, incoming_auth, on_matches=_log_stream_matches)
                return StreamingResponse(stream, media_type="text/event-stream", headers={"X-Aegis-Trace-Id": trace_id})
            except CircuitBreakerOpen as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from None

        try:
            status_code, upstream_json = await upstream.forward_json(
                "/v1/chat/completions", req_res.sanitized_payload, incoming_auth
            )
        except CircuitBreakerOpen as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from None

        # === 3. OUTBOUND GUARDRAIL INSPECTION (DLP + TOOL_CALL GUARD) ===
        resp_res = pipeline.inspect_response(upstream_json)
        resp_inc = f"INC-{uuid.uuid4().hex[:8].upper()}" if resp_res.decision == "BLOCKED" else None
        telemetry.record(TelemetryEvent(
            trace_id=trace_id,
            incident_id=resp_inc,
            user_id=user_id,
            direction="response",
            model=model,
            decision=resp_res.decision,
            risk_score=resp_res.risk_score,
            triggered_rules=[m.rule_id for m in resp_res.matches],
            latency_ms=resp_res.latency_ms,
            payload_sanitized=_preview_messages(resp_res.sanitized_payload),
        ))

        if resp_res.decision == "BLOCKED":
            return JSONResponse(
                status_code=403,
                headers={"X-Aegis-Trace-Id": trace_id, "X-Aegis-Incident-Id": resp_inc or ""},
                content={
                    "error": {
                        "type": "aegis_response_block",
                        "message": "LLM response / tool_call blocked by AegisLLM security policy.",
                        "incident_id": resp_inc,
                        "trace_id": trace_id,
                        "risk_score": resp_res.risk_score,
                        "triggered_rules": [m.model_dump() for m in resp_res.matches],
                    }
                },
            )

        return JSONResponse(
            status_code=status_code,
            headers={
                "X-Aegis-Trace-Id": trace_id,
                "X-Aegis-Decision": resp_res.decision,
                "X-Aegis-Guard-Latency-Ms": str(round(req_res.latency_ms + resp_res.latency_ms, 2)),
            },
            content=resp_res.sanitized_payload,
        )

    return app
