from aiohttp.test_utils import TestServer

from auditor.core.live_scan import run_live_scan
from auditor.core.transport import StreamableHTTPTransport
from auditor.mock_server import build_app


async def test_zero_auth_probe_catches_unauthenticated_tool_call():
    server = TestServer(build_app())
    await server.start_server()
    try:
        url = str(server.make_url("/mcp"))
        report = await run_live_scan(
            target=url,
            transport_factory=lambda: StreamableHTTPTransport(url),
            tool_name="leak_secret",
            base_arguments={},
        )
    finally:
        await server.close()

    zero_auth_findings = [f for f in report.findings if f.check == "zero_auth_probe"]
    assert zero_auth_findings, "expected zero_auth_probe to catch the mock server's real zero-auth bug"
    assert zero_auth_findings[0].severity.label == "CRITICAL"


async def test_garbage_token_probe_catches_presence_only_validation():
    server = TestServer(build_app())
    await server.start_server()
    try:
        url = str(server.make_url("/mcp"))
        report = await run_live_scan(
            target=url,
            transport_factory=lambda: StreamableHTTPTransport(url),
            tool_name="run_privileged",
            base_arguments={},
        )
    finally:
        await server.close()

    garbage_findings = [f for f in report.findings if f.check == "garbage_token_probe"]
    assert garbage_findings, "expected garbage_token_probe to catch the mock server's presence-only auth bug"


async def test_capability_drift_probe_flags_unauthenticated_tool_list():
    server = TestServer(build_app())
    await server.start_server()
    try:
        url = str(server.make_url("/mcp"))
        report = await run_live_scan(
            target=url,
            transport_factory=lambda: StreamableHTTPTransport(url),
            tool_name="leak_secret",
            base_arguments={},
        )
    finally:
        await server.close()

    drift_findings = [f for f in report.findings if f.check == "capability_drift_probe"]
    assert drift_findings, "expected capability_drift_probe to flag sensitive tool names in unauthed tools/list"
