"""Edge cases beyond the happy-path handshake covered by test_live_probes_e2e.py:
a stdio server dying before replying, close() needing to force-kill a stuck
process, and an HTTP endpoint that hangs past the client timeout. Transport
failures are meant to surface as probe signal (a (None, error) tuple from
send(), or a clean close()), never as an uncaught exception."""

from __future__ import annotations

import asyncio

from aiohttp import web
from aiohttp.test_utils import TestServer

from auditor.core.transport import StdioTransport, StreamableHTTPTransport


def test_http_transport_parse_sse_returns_none_on_invalid_json():
    assert StreamableHTTPTransport._parse_sse("data: {not valid json\n\n") is None


def test_http_transport_apply_headers_merges_without_dropping_existing():
    transport = StreamableHTTPTransport("http://example.invalid/mcp", headers={"X-Existing": "1"})
    transport.apply_headers({"Authorization": "Bearer abc"})
    assert transport._extra_headers == {"X-Existing": "1", "Authorization": "Bearer abc"}


def test_stdio_transport_apply_headers_is_a_harmless_no_op():
    transport = StdioTransport("python3 -c 'pass'")
    transport.apply_headers({"Authorization": "Bearer abc"})  # must not raise


async def test_stdio_transport_send_reports_error_when_subprocess_exits_early():
    transport = StdioTransport("python3 -c 'pass'", timeout=2.0)
    await transport.connect()
    try:
        data, error = await transport.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert data is None
        assert error is not None
        assert "closed stdout" in error
    finally:
        await transport.close()


async def test_stdio_transport_close_is_clean_after_process_already_exited():
    transport = StdioTransport("python3 -c 'pass'", timeout=2.0)
    await transport.connect()
    await transport._process.wait()
    await transport.close()  # must not raise even though the process is long gone


async def test_stdio_transport_close_kills_a_stuck_process():
    transport = StdioTransport("python3 -c 'import time; time.sleep(30)'", timeout=0.1)
    await transport.connect()
    await transport.close()
    assert transport._process.returncode is not None


async def test_http_transport_send_reports_error_on_timeout():
    async def hang(request):
        await asyncio.sleep(5)
        return web.json_response({})

    app = web.Application()
    app.router.add_post("/mcp", hang)
    server = TestServer(app)
    await server.start_server()
    try:
        url = str(server.make_url("/mcp"))
        transport = StreamableHTTPTransport(url, timeout=0.05)
        await transport.connect()
        try:
            data, error = await transport.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            assert data is None
            assert error is not None
        finally:
            await transport.close()
    finally:
        await server.close()
