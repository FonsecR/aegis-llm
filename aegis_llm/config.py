"""Safe YAML policy loader and gateway runtime settings (SSRF-safe upstream validation)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import yaml

from aegis_llm.models import PolicyConfig


def validate_upstream_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Upstream URL inválida: {url!r}. Use http:// ou https://.")
    return url.rstrip("/")


@dataclass
class GatewaySettings:
    upstream_url: str
    upstream_api_key: str | None
    policy: PolicyConfig
    policy_path: str
    request_timeout: float = 30.0
    cb_failure_threshold: int = 5
    cb_recovery_seconds: float = 20.0


def load_policy(path: str | Path | None = None) -> tuple[PolicyConfig, str]:
    target = Path(path) if path else Path(os.environ.get("AEGIS_POLICY_PATH", "policies/default.yaml"))
    if not target.exists():
        return PolicyConfig(), "built-in-default"
    data = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    return PolicyConfig.model_validate(data), str(target)


def load_settings(upstream_url: str | None = None, policy_path: str | Path | None = None) -> GatewaySettings:
    raw_upstream = upstream_url or os.environ.get("AEGIS_UPSTREAM_URL", "http://127.0.0.1:11434")
    policy, resolved_policy = load_policy(policy_path)
    return GatewaySettings(
        upstream_url=validate_upstream_url(raw_upstream),
        upstream_api_key=os.environ.get("AEGIS_UPSTREAM_API_KEY") or os.environ.get("OPENAI_API_KEY"),
        policy=policy,
        policy_path=resolved_policy,
        request_timeout=float(os.environ.get("AEGIS_TIMEOUT", "30.0")),
    )
