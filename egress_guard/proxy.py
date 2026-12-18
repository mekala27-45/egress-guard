"""Async HTTP/HTTPS CONNECT egress proxy and live telemetry UI server."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
import time
from typing import Callable, Optional
from urllib.parse import urlsplit

from .policy import EgressPolicy, TokenBucket
from .scanner import scan_payload
from .ssrf import resolve_and_pin
from .telemetry import AuditEvent, TelemetryStore


@dataclass
class InspectionOutcome:
    allowed: bool
    status_code: int
    reason: str
    pinned_ip: Optional[str]
    findings: list[str]
    max_entropy: float
    latency_ms: float


class EgressGuardEngine:
    """Core decision engine decoupled from socket I/O for fast testing and benchmarking."""

    def __init__(
        self,
        policy: Optional[EgressPolicy] = None,
        telemetry: Optional[TelemetryStore] = None,
        resolver: Optional[Callable] = None,
    ) -> None:
        self.policy = policy or EgressPolicy()
        self.telemetry = telemetry or TelemetryStore()
        self.limiter = TokenBucket(self.policy.rate_limit_rps, self.policy.rate_limit_burst)
        self._resolver = resolver

    def inspect(
        self,
        *,
        agent_id: str,
        method: str,
        target: str,
        headers: Optional[dict[str, str]] = None,
        body: bytes = b"",
    ) -> InspectionOutcome:
        start = time.perf_counter()
        host, port = parse_target(method, target)
        req_bytes = len(body) + sum(len(k) + len(v) for k, v in (headers or {}).items())

        def finish(
            allowed: bool,
            status_code: int,
            reason: str,
            pinned_ip: Optional[str] = None,
            findings: Optional[list[str]] = None,
            max_entropy: float = 0.0,
        ) -> InspectionOutcome:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self.telemetry.record(
                agent_id=agent_id,
                method=method,
                host=host,
                port=port,
                pinned_ip=pinned_ip,
                decision="allow" if allowed else "block",
                reason=reason,
                findings=findings or [],
                max_entropy=max_entropy,
                request_bytes=req_bytes,
                latency_ms=elapsed_ms,
            )
            return InspectionOutcome(
                allowed=allowed,
                status_code=status_code,
                reason=reason,
                pinned_ip=pinned_ip,
                findings=findings or [],
                max_entropy=max_entropy,
                latency_ms=elapsed_ms,
            )

        if not host:
            return finish(False, 400, "invalid_target")

        ok, _ = self.limiter.allow(agent_id)
        if not ok:
            return finish(False, 429, "rate_limit_exceeded")

        if req_bytes > self.policy.max_request_bytes:
            return finish(False, 413, "payload_too_large")

        ok, reason = self.policy.is_port_allowed(port)
        if not ok:
            return finish(False, 403, reason)

        ok, reason = self.policy.is_host_allowed(host)
        if not ok:
            return finish(False, 403, reason)

        res = resolve_and_pin(
            host,
            port,
            block_private=self.policy.block_private_ips,
            block_metadata=self.policy.block_metadata_ips,
            resolver=self._resolver,
        )
        if not res.allowed:
            return finish(False, 403, res.reason)

        header_blob = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
        scan_target = f"{target}\n{header_blob}\n".encode("utf-8", errors="ignore") + body
        scan = scan_payload(
            scan_target,
            entropy_threshold=self.policy.entropy_threshold,
            min_entropy_token_len=self.policy.min_entropy_token_len,
            block_on_secret_leak=self.policy.block_on_secret_leak,
            block_on_prompt_injection=self.policy.block_on_prompt_injection,
        )
        if scan.blocked:
            return finish(
                False,
                403,
                scan.findings[0],
                pinned_ip=res.pinned_ip,
                findings=scan.findings,
                max_entropy=scan.max_entropy,
            )

        return finish(True, 200, "ok", pinned_ip=res.pinned_ip, max_entropy=scan.max_entropy)


def parse_target(method: str, target: str) -> tuple[str, int]:
    """Extract (host, port) from CONNECT host:port or full HTTP URL."""
    method_u = method.upper()
    if method_u == "CONNECT":
        if target.startswith("["):
            end = target.find("]")
            if end == -1:
                return "", 0
            host = target[1:end]
            rest = target[end + 1 :]
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 443
            return host, port
        if ":" in target:
            host, port_str = target.rsplit(":", 1)
            return host, int(port_str) if port_str.isdigit() else 443
        return target, 443

    parsed = urlsplit(target if "://" in target else f"http://{target}")
    host = parsed.hostname or ""
    if parsed.port is not None:
        port = parsed.port
    else:
        port = 443 if parsed.scheme == "https" else 80
    return host, port


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _send_error(writer: asyncio.StreamWriter, code: int, reason: str) -> None:
    body = json.dumps({"blocked": True, "reason": reason}).encode("utf-8")
    resp = (
        f"HTTP/1.1 {code} Forbidden\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8") + body
    writer.write(resp)
    await writer.drain()
    writer.close()
    await writer.wait_closed()


async def handle_proxy_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    engine: EgressGuardEngine,
) -> None:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
    except Exception:
        writer.close()
        return

    lines = head.decode("utf-8", errors="ignore").split("\r\n")
    if not lines or len(lines[0].split(" ")) < 3:
        await _send_error(writer, 400, "malformed_request")
        return

    method, target, version = lines[0].split(" ", 2)
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()

    agent_id = headers.get("X-Agent-Id", "default-agent")
    content_length = int(headers.get("Content-Length", "0")) if headers.get("Content-Length", "0").isdigit() else 0
    body = b""
    if content_length > 0:
        if content_length > engine.policy.max_request_bytes:
            await _send_error(writer, 413, "payload_too_large")
            return
        body = await asyncio.wait_for(reader.readexactly(content_length), timeout=10.0)

    outcome = engine.inspect(
        agent_id=agent_id, method=method, target=target, headers=headers, body=body
    )
    if not outcome.allowed:
        await _send_error(writer, outcome.status_code, outcome.reason)
        return

    host, port = parse_target(method, target)
    try:
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(outcome.pinned_ip or host, port), timeout=10.0
        )
    except Exception:
        await _send_error(writer, 502, "upstream_connect_failed")
        return

    if method.upper() == "CONNECT":
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
        return

    parsed = urlsplit(target)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    rebuilt_headers = [f"{k}: {v}" for k, v in headers.items() if k.lower() != "proxy-connection"]
    req = (f"{method} {path} {version}\r\n" + "\r\n".join(rebuilt_headers) + "\r\n\r\n").encode(
        "utf-8"
    ) + body
    up_writer.write(req)
    await up_writer.drain()
    await _pipe(up_reader, writer)


async def handle_ui_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    engine: EgressGuardEngine,
    dashboard_html: bytes,
) -> None:
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
    except Exception:
        writer.close()
        return

    first_line = head.decode("utf-8", errors="ignore").split("\r\n", 1)[0]
    parts = first_line.split(" ")
    path = parts[1] if len(parts) >= 2 else "/"

    if path == "/api/stats":
        payload = json.dumps(engine.telemetry.snapshot()).encode("utf-8")
        ctype = "application/json"
    else:
        payload = dashboard_html
        ctype = "text/html; charset=utf-8"

    resp = (
        f"HTTP/1.1 200 OK\r\n"
        f"Content-Type: {ctype}\r\n"
        f"Cache-Control: no-store\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8") + payload
    writer.write(resp)
    await writer.drain()
    writer.close()
    await writer.wait_closed()


async def serve_all(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8088,
    ui_port: int = 8090,
    policy: Optional[EgressPolicy] = None,
    audit_path: Optional[str] = None,
) -> None:
    telemetry = TelemetryStore(audit_path=audit_path)
    engine = EgressGuardEngine(policy=policy, telemetry=telemetry)
    dash_path = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"
    dashboard_html = dash_path.read_bytes()

    proxy_srv = await asyncio.start_server(
        lambda r, w: handle_proxy_client(r, w, engine), proxy_host, proxy_port
    )
    ui_srv = await asyncio.start_server(
        lambda r, w: handle_ui_client(r, w, engine, dashboard_html), proxy_host, ui_port
    )
    print(f"egress-guard proxy listening on http://{proxy_host}:{proxy_port}")
    print(f"egress-guard dashboard listening on http://{proxy_host}:{ui_port}")
    async with proxy_srv, ui_srv:
        await asyncio.gather(proxy_srv.serve_forever(), ui_srv.serve_forever())
