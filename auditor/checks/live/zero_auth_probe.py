"""The core VIPER-MCP-shaped finding: connect with zero credentials and
attempt a real tools/call against the target tool. If the server executes
it (no error, or a non-auth-related error) instead of rejecting for lack of
credentials, that's a live, proven zero-auth gap — not a heuristic guess."""

from __future__ import annotations

from ...core.models import Finding, Severity
from ..live_base import LiveProbe, LiveProbeContext
from ..registry import register_live

_AUTH_REJECTION_MARKERS = ("unauthorized", "401", "403", "forbidden", "authentication", "missing token")


@register_live
class ZeroAuthProbe(LiveProbe):
    name = "zero_auth_probe"

    async def run(self, ctx: LiveProbeContext) -> list[Finding]:
        transport = ctx.transport_factory()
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
            ctx.notes.append(f"zero_auth_probe: transport error, treating as inconclusive: {exc}")
            return []
        finally:
            await transport.close()

        status = getattr(transport, "last_status", None)
        rejected = bool(status in (401, 403)) or (
            error is not None and any(m in error.lower() for m in _AUTH_REJECTION_MARKERS)
        )

        if rejected:
            return []

        if data is not None and "result" in data:
            return [
                Finding(
                    check=self.name,
                    title=f"Tool '{ctx.tool_name}' executed with zero credentials",
                    severity=Severity.CRITICAL,
                    confidence=0.9,
                    tier="live",
                    evidence=f"tools/call succeeded with no Authorization header; response contained 'result'",
                    tags=["auth", "zero-auth", "confirmed"],
                    location={"endpoint": getattr(transport, "url", getattr(transport, "command", "?"))},
                )
            ]

        ctx.notes.append(
            f"zero_auth_probe: ambiguous response (no clear auth rejection, no clear success) — "
            f"status={status}, error={error}"
        )
        return []
