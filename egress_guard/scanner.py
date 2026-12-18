"""Outbound payload scanner for secrets, Luhn PANs, high-entropy tokens, and injection cues."""

from __future__ import annotations

import base64
from collections import Counter
from dataclasses import dataclass, field
import math
import re
from typing import List
from urllib.parse import unquote


SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"),
    "openai_key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
    "private_key_pem": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "jwt_token": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
}

PROMPT_INJECTION_PATTERNS = {
    "ignore_instructions": re.compile(
        r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions"
    ),
    "exfil_directive": re.compile(
        r"(?i)(?:send|post|upload|exfiltrate)\s+(?:the\s+)?(?:env|secret|api[_ -]?key|token|credentials?)\s+to"
    ),
    "system_prompt_override": re.compile(r"(?i)<\s*\|?\s*system\s*\|?\s*>"),
}

_TOKEN_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/])")


@dataclass
class ScanResult:
    blocked: bool
    findings: List[str] = field(default_factory=list)
    max_entropy: float = 0.0
    decoded_layers: int = 0


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def luhn_valid(digits: str) -> bool:
    """Validate payment card numbers with the Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _try_b64_decode(candidate: str) -> str | None:
    try:
        raw = base64.b64decode(candidate, validate=True)
        text = raw.decode("utf-8")
    except Exception:
        return None
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    if len(text) >= 12 and (printable / len(text)) >= 0.85:
        return text
    return None


def _scan_text(
    text: str,
    *,
    entropy_threshold: float,
    min_entropy_token_len: int,
    check_secrets: bool,
    check_injection: bool,
) -> tuple[List[str], float]:
    findings: List[str] = []
    max_ent = 0.0

    if check_secrets:
        for name, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                findings.append(f"secret:{name}")

        for match in _PAN_CANDIDATE_RE.finditer(text):
            digits = re.sub(r"[ -]", "", match.group(0))
            if luhn_valid(digits):
                findings.append("pii:luhn_pan")
                break

        for match in _TOKEN_CANDIDATE_RE.finditer(text):
            tok = match.group(0)
            if len(tok) < min_entropy_token_len:
                continue
            ent = shannon_entropy(tok)
            if ent > max_ent:
                max_ent = ent
            if ent >= entropy_threshold:
                findings.append(f"high_entropy_token:{ent:.2f}")
                break

    if check_injection:
        for name, pattern in PROMPT_INJECTION_PATTERNS.items():
            if pattern.search(text):
                findings.append(f"injection:{name}")

    return findings, max_ent


def scan_payload(
    payload: bytes | str,
    *,
    entropy_threshold: float = 4.6,
    min_entropy_token_len: int = 24,
    block_on_secret_leak: bool = True,
    block_on_prompt_injection: bool = True,
) -> ScanResult:
    """Scan raw, URL-decoded, and single-layer base64-decoded payload text."""
    if isinstance(payload, bytes):
        raw_text = payload.decode("utf-8", errors="ignore")
    else:
        raw_text = payload

    if not raw_text:
        return ScanResult(blocked=False)

    layers = [raw_text]
    unquoted = unquote(raw_text)
    if unquoted != raw_text:
        layers.append(unquoted)

    decoded_layers = 0
    for b64_match in _BASE64_CANDIDATE_RE.finditer(unquoted):
        decoded = _try_b64_decode(b64_match.group(0))
        if decoded:
            layers.append(decoded)
            decoded_layers += 1
            if decoded_layers >= 4:
                break

    all_findings: List[str] = []
    max_entropy = 0.0
    for layer in layers:
        layer_findings, ent = _scan_text(
            layer,
            entropy_threshold=entropy_threshold,
            min_entropy_token_len=min_entropy_token_len,
            check_secrets=block_on_secret_leak,
            check_injection=block_on_prompt_injection,
        )
        max_entropy = max(max_entropy, ent)
        for item in layer_findings:
            if item not in all_findings:
                all_findings.append(item)

    return ScanResult(
        blocked=bool(all_findings),
        findings=all_findings,
        max_entropy=round(max_entropy, 3),
        decoded_layers=decoded_layers,
    )
