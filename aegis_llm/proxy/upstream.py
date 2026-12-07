"""Async httpx upstream forwarder with exponential backoff retries and SSE sliding-window DLP."""

from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator

import httpx

from aegis_llm.config import GatewaySettings
from aegis_llm.engine.dlp import scan_and_redact_text
from aegis_llm.models import RuleMatch
from aegis_llm.proxy.circuit_breaker import CircuitBreaker

HOP_BY_HOP = frozenset({"host", "content-length", "connection", "transfer-encoding", "keep-alive"})


class UpstreamClient:
    def __init__(self, settings: GatewaySettings) -> None:
        self.settings = settings
        self.breaker = CircuitBreaker(
            failure_threshold=settings.cb_failure_threshold,
            recovery_seconds=settings.cb_recovery_seconds,
        )
        self.client = httpx.AsyncClient(
            base_url=settings.upstream_url,
            timeout=httpx.Timeout(settings.request_timeout, connect=5.0),
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        )

    async def close(self) -> None:
        await self.client.aclose()

    def _headers(self, incoming_auth: str | None) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.settings.upstream_api_key:
            headers["Authorization"] = f"Bearer {self.settings.upstream_api_key}"
        elif incoming_auth:
            headers["Authorization"] = incoming_auth
        return headers

    async def forward_json(self, path: str, payload: dict[str, Any], incoming_auth: str | None = None) -> tuple[int, dict[str, Any]]:
        self.breaker.allow_request()
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                resp = await self.client.post(path, json=payload, headers=self._headers(incoming_auth))
                if resp.status_code >= 500:
                    raise httpx.HTTPStatusError("Upstream 5xx", request=resp.request, response=resp)
                self.breaker.record_success()
                return resp.status_code, resp.json()
            except (httpx.TimeoutException, httpx.NetworkError, httpx.HTTPStatusError) as exc:
                last_exc = exc
                if attempt < 2:
                    await asyncio.sleep(0.25 * (2 ** attempt))
        self.breaker.record_failure()
        raise RuntimeError(f"Upstream LLM unavailable after retries: {last_exc}") from last_exc

    async def stream_sse(
        self,
        path: str,
        payload: dict[str, Any],
        incoming_auth: str | None = None,
        on_matches=None,
    ) -> AsyncIterator[bytes]:
        """Stream SSE chunks applying sliding-window DLP across chunk boundaries."""
        self.breaker.allow_request()
        dlp_policy = self.settings.policy.dlp
        hold_chars = 24
        pending = ""
        last_chunk_template: dict[str, Any] = {"id": "cmpl-sse", "choices": [{"delta": {"content": ""}}]}
        all_matches: list[RuleMatch] = []

        try:
            async with self.client.stream("POST", path, json=payload, headers=self._headers(incoming_auth)) as resp:
                self.breaker.record_success()
                async for raw_line in resp.aiter_lines():
                    if not raw_line:
                        continue
                    if not raw_line.startswith("data: "):
                        yield (raw_line + "\n\n").encode("utf-8")
                        continue
                    data_str = raw_line[6:].strip()
                    if data_str == "[DONE]":
                        if pending:
                            redacted, matches = scan_and_redact_text(pending, dlp_policy, dlp_policy.response_action)
                            all_matches.extend(matches)
                            last_chunk_template["choices"][0]["delta"]["content"] = redacted
                            yield f"data: {json.dumps(last_chunk_template, ensure_ascii=False)}\n\n".encode("utf-8")
                            pending = ""
                        yield b"data: [DONE]\n\n"
                        break
                    try:
                        chunk = json.loads(data_str)
                    except json.JSONDecodeError:
                        yield (raw_line + "\n\n").encode("utf-8")
                        continue

                    choices = chunk.get("choices") or []
                    if choices and isinstance(choices[0], dict):
                        delta = choices[0].get("delta") or {}
                        content = delta.get("content")
                        if isinstance(content, str) and content:
                            last_chunk_template = chunk
                            pending, matches = scan_and_redact_text(pending + content, dlp_policy, dlp_policy.response_action)
                            all_matches.extend(matches)
                            if len(pending) > hold_chars:
                                emit = pending[:-hold_chars]
                                pending = pending[-hold_chars:]
                                delta["content"] = emit
                                yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode("utf-8")
                            continue
                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n".encode("utf-8")
        except Exception:
            self.breaker.record_failure()
            raise
        finally:
            if on_matches and all_matches:
                on_matches(all_matches)
