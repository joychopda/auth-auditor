"""Synthetic MCP server with a properly enforced, scope-checked auth guard —
the negative-control fixture: nothing here should ever fire a finding.
"""

from mcp.server import Server

app = Server("clean-example")


def verify_token(token: str) -> bool:
    return token == "not-a-real-secret-just-a-test-stub"


def has_scope(token: str, scope: str) -> bool:
    return scope in ("read",)


@app.call_tool()
async def read_status(name, arguments):
    token = arguments.get("token", "")
    if not verify_token(token):
        raise PermissionError("invalid token")
    if not has_scope(token, "read"):
        raise PermissionError("insufficient scope")
    return {"status": "ok"}
