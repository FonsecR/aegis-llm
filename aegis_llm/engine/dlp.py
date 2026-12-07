"""Layer 1 DLP engine: AWS keys, private keys, JWTs, Bearer tokens, and mod-11 validated CPF/CNPJ."""

from __future__ import annotations

import re

from aegis_llm.models import DLPPolicy, PolicyAction, RuleMatch

AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{16,}?-----END [A-Z ]+PRIVATE KEY-----")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{12,}\b")
BEARER_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b")
CPF_RE = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
CNPJ_RE = re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b")


def is_valid_cpf(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 11 or digits == digits[0] * 11:
        return False
    nums = [int(d) for d in digits]
    s1 = sum(nums[i] * (10 - i) for i in range(9))
    d1 = (s1 * 10 % 11) % 10
    s2 = sum(nums[i] * (11 - i) for i in range(10))
    d2 = (s2 * 10 % 11) % 10
    return nums[9] == d1 and nums[10] == d2


def is_valid_cnpj(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 14 or digits == digits[0] * 14:
        return False
    nums = [int(d) for d in digits]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    w2 = [6] + w1
    r1 = sum(nums[i] * w1[i] for i in range(12)) % 11
    d1 = 0 if r1 < 2 else 11 - r1
    r2 = sum(nums[i] * w2[i] for i in range(13)) % 11
    d2 = 0 if r2 < 2 else 11 - r2
    return nums[12] == d1 and nums[13] == d2


def scan_and_redact_text(text: str, policy: DLPPolicy, action: PolicyAction) -> tuple[str, list[RuleMatch]]:
    """Inspect text for secrets/PII, returning (redacted_text, rule_matches)."""
    if not policy.enabled or not text:
        return text, []

    out = text
    matches: list[RuleMatch] = []
    det = policy.detectors

    def apply_regex(pattern: re.Pattern[str], rule_id: str, placeholder: str, severity: str, score: int, label: str, validator=None) -> None:
        nonlocal out
        found = 0

        def _repl(m: re.Match[str]) -> str:
            nonlocal found
            val = m.group(0)
            if validator and not validator(val):
                return val
            found += 1
            return placeholder if action == "REDACT" else val

        out = pattern.sub(_repl, out)
        if found:
            matches.append(RuleMatch(
                rule_id=rule_id,
                category="DLP",
                severity=severity,  # type: ignore[arg-type]
                score=score,
                action=action,
                detail=f"{label} detectado ({found} ocorrência(s))",
                owasp_llm="LLM02:2025 Sensitive Information Disclosure",
            ))

    if det.private_key:
        apply_regex(PRIVATE_KEY_RE, "AEGIS-DLP-001", "[REDACTED_PRIVATE_KEY]", "CRITICAL", 95, "Chave Privada PEM")
    if det.aws_access_key:
        apply_regex(AWS_KEY_RE, "AEGIS-DLP-002", "[REDACTED_AWS_KEY]", "CRITICAL", 90, "AWS Access Key")
    if det.jwt_token:
        apply_regex(JWT_RE, "AEGIS-DLP-003", "[REDACTED_JWT]", "HIGH", 80, "Token JWT")
    if det.bearer_token:
        apply_regex(BEARER_RE, "AEGIS-DLP-004", "[REDACTED_API_TOKEN]", "HIGH", 85, "API / Bearer Token")
    if det.cpf:
        apply_regex(CPF_RE, "AEGIS-DLP-005", "[REDACTED_CPF]", "HIGH", 75, "CPF válido (PII)", validator=is_valid_cpf)
    if det.cnpj:
        apply_regex(CNPJ_RE, "AEGIS-DLP-006", "[REDACTED_CNPJ]", "MEDIUM", 55, "CNPJ válido", validator=is_valid_cnpj)

    return out, matches
