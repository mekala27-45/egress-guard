"""Thread-safe telemetry ring buffer, latency percentiles, and anomaly scoring."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import threading
import time
from typing import Deque, Dict, List, Optional


@dataclass
class AuditEvent:
    ts: float
    agent_id: str
    method: str
    host: str
    port: int
    pinned_ip: Optional[str]
    decision: str  # "allow" | "block"
    reason: str
    findings: List[str]
    max_entropy: float
    request_bytes: int
    latency_ms: float
    anomaly_z: float


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(math.ceil((pct / 100.0) * len(ordered))) - 1))
    return round(ordered[idx], 3)


class TelemetryStore:
    """In-memory telemetry store with optional JSONL audit log persistence."""

    def __init__(self, maxlen: int = 500, audit_path: Optional[str | Path] = None) -> None:
        self._lock = threading.Lock()
        self._events: Deque[AuditEvent] = deque(maxlen=maxlen)
        self._bytes_history: Deque[float] = deque(maxlen=200)
        self._audit_path = Path(audit_path) if audit_path else None
        self.total_allowed = 0
        self.total_blocked = 0
        self.reason_counts: Counter[str] = Counter()

    def _compute_zscore(self, request_bytes: int) -> float:
        n = len(self._bytes_history)
        if n < 10:
            return 0.0
        mean = sum(self._bytes_history) / n
        var = sum((x - mean) ** 2 for x in self._bytes_history) / n
        std = math.sqrt(var)
        if std < 1e-6:
            return 0.0
        return round((request_bytes - mean) / std, 2)

    def record(
        self,
        *,
        agent_id: str,
        method: str,
        host: str,
        port: int,
        pinned_ip: Optional[str],
        decision: str,
        reason: str,
        findings: List[str],
        max_entropy: float,
        request_bytes: int,
        latency_ms: float,
    ) -> AuditEvent:
        with self._lock:
            z = self._compute_zscore(request_bytes)
            self._bytes_history.append(float(request_bytes))
            event = AuditEvent(
                ts=round(time.time(), 3),
                agent_id=agent_id,
                method=method,
                host=host,
                port=port,
                pinned_ip=pinned_ip,
                decision=decision,
                reason=reason,
                findings=list(findings),
                max_entropy=round(max_entropy, 3),
                request_bytes=request_bytes,
                latency_ms=round(latency_ms, 3),
                anomaly_z=z,
            )
            self._events.append(event)
            if decision == "allow":
                self.total_allowed += 1
            else:
                self.total_blocked += 1
            self.reason_counts[reason] += 1

        if self._audit_path is not None:
            with self._audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(event)) + "\n")

        return event

    def snapshot(self) -> Dict[str, object]:
        with self._lock:
            events = list(self._events)
            latencies = [e.latency_ms for e in events]
            total = self.total_allowed + self.total_blocked
            return {
                "total": total,
                "allowed": self.total_allowed,
                "blocked": self.total_blocked,
                "block_rate": round((self.total_blocked / total), 4) if total else 0.0,
                "latency_ms": {
                    "p50": percentile(latencies, 50),
                    "p95": percentile(latencies, 95),
                    "p99": percentile(latencies, 99),
                },
                "top_reasons": [
                    {"reason": k, "count": v}
                    for k, v in self.reason_counts.most_common(8)
                ],
                "events": [asdict(e) for e in reversed(events[-40:])],
            }
