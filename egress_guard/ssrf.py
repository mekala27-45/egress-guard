"""SSRF guard with obfuscated IP normalization and pinned DNS resolution."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
import socket
from typing import List, Optional, Tuple


METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),
)

EXTRA_BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmark range
)

_OCTAL_OR_HEX_RE = re.compile(r"^(0x[0-9a-fA-F]+|0[0-7]+|\d+)$")


@dataclass(frozen=True)
class ResolutionDecision:
    allowed: bool
    reason: str
    pinned_ip: Optional[str] = None
    all_ips: Tuple[str, ...] = ()


def _parse_ip_int(token: str) -> int:
    if token.lower().startswith("0x"):
        return int(token, 16)
    if len(token) > 1 and token.startswith("0") and all(ch in "01234567" for ch in token):
        return int(token, 8)
    return int(token, 10)


def normalize_obfuscated_ip(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse standard, integer, hex, octal, or IPv4-mapped IPv6 literals."""
    cleaned = host.strip().strip("[]")
    if not cleaned:
        return None

    # Direct standard parse
    try:
        ip = ipaddress.ip_address(cleaned)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    # Single integer form (e.g. 2130706433, 0x7f000001, 017700000001)
    if _OCTAL_OR_HEX_RE.match(cleaned):
        try:
            val = _parse_ip_int(cleaned)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None

    # Dotted shorthand or mixed octal/hex octets (e.g. 0177.0.0.1, 127.1, 0x7f.1)
    parts = cleaned.split(".")
    if 2 <= len(parts) <= 4 and all(_OCTAL_OR_HEX_RE.match(p) for p in parts):
        try:
            vals = [_parse_ip_int(p) for p in parts]
        except ValueError:
            return None
        if len(vals) == 2 and vals[0] <= 0xFF and vals[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((vals[0] << 24) | vals[1])
        if len(vals) == 3 and vals[0] <= 0xFF and vals[1] <= 0xFF and vals[2] <= 0xFFFF:
            return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2])
        if len(vals) == 4 and all(0 <= v <= 0xFF for v in vals):
            return ipaddress.IPv4Address(
                (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
            )

    return None


def classify_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    block_private: bool = True,
    block_metadata: bool = True,
) -> tuple[bool, str]:
    """Return (allowed, reason) for a normalized IP address."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if block_metadata and isinstance(ip, ipaddress.IPv4Address):
        for net in METADATA_NETWORKS:
            if ip in net:
                return False, f"ssrf_metadata:{ip}"

    if ip.is_loopback and block_private:
        return False, f"ssrf_loopback:{ip}"
    if ip.is_link_local and (block_private or block_metadata):
        return False, f"ssrf_link_local:{ip}"
    if ip.is_unspecified:
        return False, f"ssrf_unspecified:{ip}"
    if ip.is_multicast:
        return False, f"ssrf_multicast:{ip}"
    if ip.is_private and block_private:
        return False, f"ssrf_private:{ip}"
    if ip.is_reserved and block_private:
        return False, f"ssrf_reserved:{ip}"
    if block_private and isinstance(ip, ipaddress.IPv4Address):
        for net in EXTRA_BLOCKED_NETWORKS:
            if ip in net:
                return False, f"ssrf_internal_range:{ip}"

    return True, "ok"


def resolve_and_pin(
    host: str,
    port: int,
    *,
    block_private: bool = True,
    block_metadata: bool = True,
    resolver=None,
) -> ResolutionDecision:
    """Resolve hostname once, reject if any returned address violates SSRF rules, pin first IP."""
    literal = normalize_obfuscated_ip(host)
    if literal is not None:
        ok, reason = classify_ip(
            literal, block_private=block_private, block_metadata=block_metadata
        )
        return ResolutionDecision(
            allowed=ok,
            reason=reason,
            pinned_ip=str(literal) if ok else None,
            all_ips=(str(literal),),
        )

    lookup = resolver or socket.getaddrinfo
    try:
        infos = lookup(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return ResolutionDecision(allowed=False, reason=f"dns_error:{exc.__class__.__name__}")

    ips: List[str] = []
    for info in infos:
        raw_ip = info[4][0]
        parsed = normalize_obfuscated_ip(raw_ip)
        if parsed is None:
            return ResolutionDecision(allowed=False, reason=f"invalid_resolved_ip:{raw_ip}")
        ok, reason = classify_ip(
            parsed, block_private=block_private, block_metadata=block_metadata
        )
        if not ok:
            return ResolutionDecision(allowed=False, reason=reason, all_ips=tuple(ips + [str(parsed)]))
        ip_str = str(parsed)
        if ip_str not in ips:
            ips.append(ip_str)

    if not ips:
        return ResolutionDecision(allowed=False, reason="dns_empty")

    return ResolutionDecision(allowed=True, reason="ok", pinned_ip=ips[0], all_ips=tuple(ips))
