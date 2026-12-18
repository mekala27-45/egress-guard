"""Policy configuration and per-agent token-bucket rate limiting."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import threading
import time
from typing import Dict, List, Optional


@dataclass
class EgressPolicy:
    """Declarative outbound network policy for sandboxed agents."""

    allowed_ports: List[int] = field(default_factory=lambda: [80, 443])
    allowed_hosts: List[str] = field(default_factory=list)
    denied_hosts: List[str] = field(
        default_factory=lambda: ["metadata.google.internal", "localhost", "*.local"]
    )
    block_private_ips: bool = True
    block_metadata_ips: bool = True
    max_request_bytes: int = 256 * 1024
    rate_limit_rps: float = 20.0
    rate_limit_burst: float = 40.0
    entropy_threshold: float = 4.6
    min_entropy_token_len: int = 24
    block_on_secret_leak: bool = True
    block_on_prompt_injection: bool = True

    @classmethod
    def from_json(cls, path: str | Path) -> "EgressPolicy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(**data)

    def host_matches(self, hostname: str, patterns: List[str]) -> bool:
        host = hostname.lower().rstrip(".")
        for raw in patterns:
            pat = raw.lower().rstrip(".")
            if pat.startswith("*."):
                suffix = pat[1:]
                if host.endswith(suffix) or host == pat[2:]:
                    return True
            elif host == pat:
                return True
        return False

    def is_host_allowed(self, hostname: str) -> tuple[bool, str]:
        if self.host_matches(hostname, self.denied_hosts):
            return False, f"denied_host:{hostname}"
        if self.allowed_hosts and not self.host_matches(hostname, self.allowed_hosts):
            return False, f"host_not_in_allowlist:{hostname}"
        return True, "ok"

    def is_port_allowed(self, port: int) -> tuple[bool, str]:
        if port not in self.allowed_ports:
            return False, f"denied_port:{port}"
        return True, "ok"


class TokenBucket:
    """Thread-safe token bucket keyed by agent identifier."""

    def __init__(self, rate: float, burst: float) -> None:
        self.rate = max(0.1, float(rate))
        self.burst = max(1.0, float(burst))
        self._lock = threading.Lock()
        self._buckets: Dict[str, tuple[float, float]] = {}

    def allow(self, key: str, cost: float = 1.0, now: Optional[float] = None) -> tuple[bool, float]:
        ts = time.monotonic() if now is None else now
        with self._lock:
            tokens, last = self._buckets.get(key, (self.burst, ts))
            elapsed = max(0.0, ts - last)
            tokens = min(self.burst, tokens + elapsed * self.rate)
            if tokens >= cost:
                tokens -= cost
                self._buckets[key] = (tokens, ts)
                return True, tokens
            self._buckets[key] = (tokens, ts)
            return False, tokens
