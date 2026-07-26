"""Sends a syntactically-plausible but definitely-invalid bearer token.
A server that validates tokens rejects this identically to zero_auth_probe's
no-token case; a server that only checks *presence* of an Authorization
header (see weak_auth_scheme's static counterpart) lets it through."""

from __future__ import annotations

from ...core.models import Finding, Severity
from ..live_base import LiveProbe, LiveProbeContext
from ..registry import register_live

_GARBAGE_TOKEN = "Bearer invalid.garbage.token-0000000000000000"


@register_live
class GarbageTokenProbe(LiveProbe):
    name = "garbage_token_probe"

    async def run(self, ctx: LiveProbeContext) -> list[Finding]:
        transport = ctx.transport_factory()
        if hasattr(transport, "_extra_headers"):
            transport._extra_headers = {
                **getattr(transport, "_extra_headers", {}),
                "Authorization": _GARBAGE_TOKEN,
            }
        try:
            await transport.connect()
            await transport.initialize()
            request = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": ctx.tool_name, "arguments": ctx.base_arguments},
            }
            data, error = await transport.send(request)
        except Exception as exc:
            ctx.notes.append(f"garbage_token_probe: transport error, inconclusive: {exc}")
            return []
        finally:
            await transport.close()

        status = getattr(transport, "last_status", None)
        if status in (401, 403):
            return []

        if data is not None and "result" in data:
            return [
                Finding(
                    check=self.name,
                    title=f"Tool '{ctx.tool_name}' accepted a malformed/garbage bearer token",
                    severity=Severity.CRITICAL,
                    confidence=0.85,
                    tier="live",
                    evidence="tools/call succeeded with an unparseable token string — server "
                    "likely checks for header presence only, not validity",
                    tags=["auth", "weak-validation", "confirmed"],
                    location={"endpoint": getattr(transport, "url", getattr(transport, "command", "?"))},
                )
            ]
        return []
