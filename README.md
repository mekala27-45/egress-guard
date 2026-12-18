# egress-guard

Zero-trust HTTP/HTTPS CONNECT egress proxy, SSRF firewall, and payload exfiltration detector for sandboxed AI agents. Zero external dependencies.

## What it protects against

- **Obfuscated SSRF bypasses**: Normalizes decimal (`2130706433`), hex (`0x7f000001`), C-style octal (`0177.0.0.1`), shorthand (`127.1`), and IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`) addresses before classification.
- **DNS rebinding**: Resolves once, rejects the host if any A/AAAA record lands in RFC1918, loopback, link-local, CGNAT, or cloud metadata ranges (`169.254.169.254`), and pins the upstream TCP socket to the validated IP.
- **Credential and PII exfiltration**: Detects AWS/GitHub/OpenAI/Slack keys, PEM private keys, JWTs, Luhn-valid payment card numbers, and high-entropy tokens across raw, URL-decoded, and single-layer base64-decoded payloads.
- **Prompt-injection egress directives**: Flags common instruction-override and secret-exfiltration strings before outbound bodies leave the host.
- **Runaway agent loops**: Per-agent thread-safe token bucket rate limiter (`X-Agent-Id` header) with payload byte caps and rolling z-score anomaly logging.

## Quick start

Start the proxy (`:8088`) and live telemetry UI (`:8090`):

```bash
python3 -m egress_guard.cli serve --proxy-port 8088 --ui-port 8090 --policy policies/strict.json --audit-log audit.jsonl
```

Inspect a single outbound request from the CLI:

```bash
python3 -m egress_guard.cli check --agent worker-1 --method GET --url http://0x7f000001/admin
```

Run tests and the bypass/throughput benchmark:

```bash
python3 -m unittest discover -s tests -v
python3 -m egress_guard.benchmark
```

## Measured benchmark

Executed on Python 3 inside Linux sandbox (`python3 -m egress_guard.benchmark`):

| Metric | Value |
| --- | --- |
| Bypass vectors caught | `10 / 10` |
| Clean inspection iterations | `1,000` |
| Total elapsed time | `62.76 ms` |
| Engine throughput | `15,934.5 req/s` |
| Latency p50 / p95 / p99 | `0.046 / 0.053 / 0.060 ms` |

## Repository layout

- `egress_guard/ssrf.py` — IP normalization, private/metadata range checks, DNS pinning
- `egress_guard/scanner.py` — secret regexes, Luhn validation, Shannon entropy, base64/URL decode
- `egress_guard/policy.py` — JSON policy loader and per-agent token bucket
- `egress_guard/telemetry.py` — ring buffer, latency percentiles, byte-spike z-score, JSONL audit writer
- `egress_guard/proxy.py` — async HTTP/HTTPS CONNECT proxy and `/api/stats` dashboard server
- `dashboard/index.html` — live polling telemetry UI
- `policies/strict.json` — example strict outbound policy
- `tests/test_guard.py` — unit and integration tests
- `.github/workflows/ci.yml` — automated tests and benchmark on push/PR
- `Dockerfile` — minimal Python 3.12 container image

## License

MIT
