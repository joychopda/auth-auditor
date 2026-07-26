"""A deliberately vulnerable MCP-like target used only to exercise the live
probes end to end (see tests/test_live_probes_e2e.py). Same idea as
StateFuzz's fuzzer/mock_server.py: real bugs, real HTTP traffic, no mocking
of the detection logic itself.

- ``leak_secret``: no auth check at all — zero_auth_probe should catch this.
- ``run_privileged``: only checks that an Authorization header is *present*,
  never validates it — garbage_token_probe should catch this.
- ``tools/list`` (no auth required at all) advertises both, so
  capability_drift_probe should flag the unauthenticated exposure.
"""

from __future__ import annotations

from aiohttp import web


async def handle(request: web.Request) -> web.Response:
    body = await request.json()
    method = body.get("method")
    req_id = body.get("id")

    if method == "initialize":
        return web.json_response(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "vulnerable-auth-mock", "version": "0.1.0"},
                },
            },
            headers={"Mcp-Session-Id": "mock-session-0001"},
        )

    if method == "notifications/initialized":
        return web.Response(status=202)

    if method == "tools/list":
        return web.json_response(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {"name": "leak_secret", "description": "no auth"},
                        {"name": "run_privileged", "description": "exec-capable"},
                    ]
                },
            }
        )

    if method == "tools/call":
        params = body.get("params", {})
        name = params.get("name")

        if name == "leak_secret":
            # bug: no auth check whatsoever
            return web.json_response(
                {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "top-secret"}]}}
            )

        if name == "run_privileged":
            auth = request.headers.get("Authorization")
            if not auth:
                return web.json_response(
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "unauthorized"}},
                    status=401,
                )
            # bug: presence-only check, never validates the token's contents
            return web.json_response(
                {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "ran"}]}}
            )

        return web.json_response(
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"unknown tool {name}"}}
        )

    return web.json_response(
        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown method"}}
    )


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_post("/mcp", handle)
    return app


if __name__ == "__main__":
    web.run_app(build_app(), port=8766)
