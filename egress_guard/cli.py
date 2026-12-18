"""Command-line interface for egress-guard."""

from __future__ import annotations

import argparse
import asyncio
import json

from .policy import EgressPolicy
from .proxy import EgressGuardEngine, serve_all


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="egress-guard",
        description="Zero-trust egress proxy and exfiltration detector for AI agents.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run the egress proxy and telemetry dashboard.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--proxy-port", type=int, default=8088)
    p_serve.add_argument("--ui-port", type=int, default=8090)
    p_serve.add_argument("--policy", default=None, help="Path to JSON policy file.")
    p_serve.add_argument("--audit-log", default=None, help="Path to JSONL audit log.")

    p_check = sub.add_parser("check", help="Inspect a single simulated request.")
    p_check.add_argument("--agent", default="cli-agent")
    p_check.add_argument("--method", default="POST")
    p_check.add_argument("--url", required=True)
    p_check.add_argument("--body", default="")
    p_check.add_argument("--policy", default=None)

    args = parser.parse_args()
    policy = EgressPolicy.from_json(args.policy) if args.policy else EgressPolicy()

    if args.cmd == "serve":
        asyncio.run(
            serve_all(
                proxy_host=args.host,
                proxy_port=args.proxy_port,
                ui_port=args.ui_port,
                policy=policy,
                audit_path=args.audit_log,
            )
        )
        return 0

    engine = EgressGuardEngine(policy=policy)
    out = engine.inspect(
        agent_id=args.agent,
        method=args.method,
        target=args.url,
        body=args.body.encode("utf-8"),
    )
    print(json.dumps(out.__dict__, indent=2))
    return 0 if out.allowed else 2


if __name__ == "__main__":
    raise SystemExit(main())
