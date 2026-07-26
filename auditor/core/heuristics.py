"""Token dictionaries used to classify guards and capabilities.

Kept as an editable data surface, same rationale as
``supply-chain-hunter/hunter/core/heuristics.py``: tuning what counts as an
auth check vs. a capability sink is a data change here, not a rewrite of the
AST visitor.
"""

from __future__ import annotations

from .models import (
    GUARD_AUTH_CHECK,
    GUARD_SCOPE_CHECK,
    GUARD_TOKEN_VALIDATE,
)

# Decorator/attribute names the MCP ecosystem uses to register a tool-call
# handler. Deliberately broad across the two dominant SDK shapes: the
# reference `mcp` Python SDK (`@server.call_tool()` dispatch, or low-level
# `@app.list_tools`/`@app.call_tool`) and FastMCP-style (`@mcp.tool()`).
TOOL_DECORATOR_NAMES = {"tool", "call_tool", "list_tools"}

# Tokens that indicate a conditional is checking for the *presence* of
# credentials (header, token, key) rather than validating them.
_AUTH_CHECK_TOKENS = {
    "authorization",
    "auth_header",
    "x-api-key",
    "api_key",
    "apikey",
    "bearer",
    "credentials",
    "authenticated",
    "is_authenticated",
    "require_auth",
    "requireauth",
    "check_auth",
}

# Tokens indicating the guard actually validates the token's authenticity
# (against a store, JWT decode, OAuth introspection) rather than just
# checking it's non-empty.
_TOKEN_VALIDATE_TOKENS = {
    "verify_token",
    "validate_token",
    "decode_token",
    "jwt.decode",
    "introspect",
    "verify_jwt",
    "check_token",
    "token_valid",
    "verify_signature",
    "oauth",
}

# Tokens indicating scope/capability enforcement beyond bare authentication —
# the distinction VIPER-MCP and the Astrix audit both flag: most authed
# servers still hand out one unscoped key for every tool.
_SCOPE_CHECK_TOKENS = {
    "scope",
    "scopes",
    "has_permission",
    "has_scope",
    "require_scope",
    "permission",
    "can_access",
    "authorize",
    "authorized_for",
}


def classify_guard_tokens(tokens: set[str]) -> tuple[str | None, list[str]]:
    """Classify a conditional's tokens by the most specific auth-guard kind
    it matches. Returns (kind, matched_tokens); kind is None if nothing
    auth-related is present (caller falls back to GUARD_UNKNOWN/GUARD_NONE)."""
    lowered = {t.lower() for t in tokens}

    for family, tokens_set in (
        (GUARD_SCOPE_CHECK, _SCOPE_CHECK_TOKENS),
        (GUARD_TOKEN_VALIDATE, _TOKEN_VALIDATE_TOKENS),
        (GUARD_AUTH_CHECK, _AUTH_CHECK_TOKENS),
    ):
        matched = sorted(t for t in lowered if any(tok in t for tok in tokens_set))
        if matched:
            return family, matched
    return None, []


# Capability sinks: dangerous operations a tool handler's body might reach.
# Mirrors supply-chain-hunter's sink_category dictionary but for capability
# tagging rather than malware-sink detection — an unguarded entry point that
# reaches none of these is lower severity than one that reaches file/exec.
_FILE_WRITE_CALLEES = {"open", "os.remove", "os.unlink", "shutil.rmtree", "pathlib.path.write_text"}
_FILE_READ_CALLEES = {"open", "pathlib.path.read_text", "pathlib.path.read_bytes"}
_EXEC_CALLEES = {
    "subprocess.run",
    "subprocess.popen",
    "subprocess.call",
    "os.system",
    "os.popen",
    "os.exec",
}
_NETWORK_CALLEES = {"requests.get", "requests.post", "urllib.request.urlopen", "httpx.get", "httpx.post"}


def capability_of(callee: str) -> str | None:
    d = callee.lower()
    if any(d.endswith(c) or c in d for c in _EXEC_CALLEES):
        return "exec"
    if any(d.endswith(c) or c in d for c in _FILE_WRITE_CALLEES) and (
        "w" in d or "write" in d or "remove" in d or "rmtree" in d or "unlink" in d
    ):
        return "file_write"
    if any(d.endswith(c) or c in d for c in _FILE_READ_CALLEES):
        return "file_read"
    if any(d.endswith(c) or c in d for c in _NETWORK_CALLEES):
        return "network"
    return None
