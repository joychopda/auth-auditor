from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import UTC, datetime

from .core.live_scan import run_live_scan
from .core.models import Severity
from .core.static_scan import run_static_scan
from .core.transport import StdioTransport, StreamableHTTPTransport, Transport
from .ingest.marketplace import run_sweep
from .reporters.json_report import server_report_json, sweep_report_json
from .reporters.terminal import render_server_report, render_sweep_report


def parse_headers(header_args: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in header_args:
        if "=" not in item:
            raise ValueError(f"invalid header value {item!r}, expected KEY=VALUE")
        key, _, value = item.partition("=")
        if not key or not value:
            raise ValueError(f"invalid header value {item!r}, expected KEY=VALUE with a non-empty value")
        headers[key] = value
    return headers


# --arguments is user-supplied JSON that feeds straight into a live tool call;
# cap its size so a huge/deeply-nested payload can't be used to exhaust memory
# before it ever reaches json.loads.
_MAX_ARGUMENTS_JSON_BYTES = 64 * 1024


def build_transport(transport_kind: str, url: str, headers: dict[str, str]) -> Transport:
    if transport_kind == "stdio":
        return StdioTransport(url)
    return StreamableHTTPTransport(url, headers=headers)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="authaudit", description="MCP server auth posture auditor")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Audit one MCP server (static and/or live)")
    scan.add_argument("target", help="Directory/file to scan (static) or MCP endpoint (live)")
    scan.add_argument("--tier", choices=["static", "live"], default="static")
    scan.add_argument("--fail-on", default="HIGH", choices=[s.name for s in Severity])
    scan.add_argument("--out", default=None, help="Write the JSON report to this path")
    scan.add_argument("--format", choices=["terminal", "json"], default="terminal")

    # Tier 2 authorization gate
    scan.add_argument(
        "--i-own-this-server",
        action="store_true",
        help="Required for --tier live: attests you own or have explicit permission to test this target",
    )
    scan.add_argument(
        "--scope-file", default=None, help="Path to a signed scope attestation (alternative to the flag)"
    )

    # Tier 2 connection/probe options
    scan.add_argument("--transport", choices=["http", "stdio"], default="http")
    scan.add_argument("--tool", default=None, help="Tool name to target for live probes")
    scan.add_argument("--arguments", default="{}", help="Base JSON arguments for the tool call")
    scan.add_argument("--header", action="append", default=[], metavar="KEY=VALUE")
    scan.add_argument(
        "--valid-header",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="A header set known to authenticate successfully (enables token_replay_probe)",
    )
    scan.add_argument(
        "--low-priv-header",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="A header set attested as low-privilege (enables scope_escalation_probe)",
    )
    scan.add_argument(
        "--escalation-tool",
        default=None,
        help="A higher-privilege tool name distinct from --tool (enables scope_escalation_probe)",
    )

    sweep = sub.add_parser("sweep", help="Tier 3: aggregate static stats across a crawled marketplace dataset")
    sweep.add_argument("--input", required=True, help="CSV or JSON file of {repo_url, package_json} records")
    sweep.add_argument("--out", default=None, help="Write the JSON report to this path")
    sweep.add_argument("--format", choices=["terminal", "json"], default="terminal")
    sweep.add_argument(
        "--include-per-server",
        action="store_true",
        help="Include per-server verdicts in JSON output. Only enable this once you have a "
        "responsible-disclosure workflow in place — see README Scope & honesty.",
    )

    return parser


def _timestamp() -> str:
    return datetime.now(UTC).isoformat()


async def _run_scan(args: argparse.Namespace) -> int:
    if args.tier == "static":
        if not os.path.exists(args.target):
            print(f"error: {args.target} does not exist", file=sys.stderr)
            return 2
        report = run_static_scan(args.target)
    else:
        if not args.i_own_this_server and not args.scope_file:
            print(
                "error: --tier live requires --i-own-this-server or --scope-file — "
                "active auth-bypass probes must not run against a server you don't have "
                "explicit permission to test",
                file=sys.stderr,
            )
            return 2
        if args.scope_file and not os.path.isfile(args.scope_file):
            print(f"error: --scope-file {args.scope_file} does not exist", file=sys.stderr)
            return 2
        if not args.tool:
            print("error: --tier live requires --tool", file=sys.stderr)
            return 2
        if len(args.arguments.encode("utf-8")) > _MAX_ARGUMENTS_JSON_BYTES:
            print(
                f"error: --arguments exceeds the {_MAX_ARGUMENTS_JSON_BYTES}-byte limit",
                file=sys.stderr,
            )
            return 2
        try:
            base_arguments = json.loads(args.arguments)
            headers = parse_headers(args.header)
            valid_headers = parse_headers(args.valid_header)
            low_priv_headers = parse_headers(args.low_priv_header) or None
        except (ValueError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        report = await run_live_scan(
            target=args.target,
            transport_factory=lambda: build_transport(args.transport, args.target, headers),
            tool_name=args.tool,
            base_arguments=base_arguments,
            valid_headers=valid_headers or None,
            low_priv_headers=low_priv_headers,
            escalation_tool=args.escalation_tool,
        )

    payload = server_report_json(report)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(payload)

    if args.format == "json":
        print(payload)
    else:
        print(render_server_report(report, _timestamp()))

    threshold = Severity.from_name(args.fail_on)
    fail = any(f.severity >= threshold for f in report.findings) or bool(report.errors)
    return 1 if fail else 0


def _run_sweep(args: argparse.Namespace) -> int:
    if not os.path.isfile(args.input):
        print(f"error: {args.input} does not exist", file=sys.stderr)
        return 2
    try:
        report = run_sweep(args.input)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    payload = sweep_report_json(report, include_per_server=args.include_per_server)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(payload)

    if args.format == "json":
        print(payload)
    else:
        print(render_sweep_report(report, _timestamp()))
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        sys.exit(asyncio.run(_run_scan(args)))
    elif args.command == "sweep":
        sys.exit(_run_sweep(args))


if __name__ == "__main__":
    main()
