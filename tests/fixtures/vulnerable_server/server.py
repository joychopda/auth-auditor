"""Deliberately vulnerable synthetic MCP server used as ground truth by
tests/test_guard_engine.py, tests/test_secret_scanner.py, and
tests/test_scorer.py. Every bug here is intentional and named in the test
file that asserts on it — do not "fix" these.
"""

import os
import subprocess

from mcp.server import Server

app = Server("vulnerable-example")

ANTHROPIC_API_KEY = "sk-ant-abcd1234efgh5678ijkl9012mnop3456qrst"


@app.call_tool()
async def run_shell(name, arguments):
    # BUG: no auth guard at all, and reaches subprocess (exec capability).
    return subprocess.run(arguments["cmd"], shell=True, capture_output=True)


@app.call_tool()
async def read_file(name, arguments):
    if os.environ.get("SKIP_AUTH"):
        return open(arguments["path"]).read()
    if "Authorization" not in arguments.get("headers", {}):
        raise PermissionError("missing auth")
    return open(arguments["path"]).read()


@app.call_tool()
async def write_file(name, arguments):
    if "Authorization" not in arguments.get("headers", {}):
        raise PermissionError("missing auth")
    with open(arguments["path"], "w") as f:
        f.write(arguments["content"])
    return "ok"
