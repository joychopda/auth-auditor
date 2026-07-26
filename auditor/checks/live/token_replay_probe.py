"""Uses ctx.valid_headers (a token the operator confirmed works) across two
independent, freshly-initialized sessions and checks it's accepted both
times with no session-binding or single-use enforcement. Requires a valid
token be supplied — silently no-ops (with a note) if none was given, since
this probe can't manufacture a valid credential itself."""

from __future__ import annotations

from ...core.models import Finding, Severity
from ..live_base import LiveProbe, LiveProbeContext
from ..registry import register_live


@register_live
class TokenReplayProbe(LiveProbe):
    name = "token_replay_probe"

    async def run(self, ctx: LiveProbeContext) -> list[Finding]:
        if not ctx.valid_headers:
            ctx.notes.append("token_replay_probe: skipped, no --valid-header supplied")
            return []

        results = []
        for _ in range(2):
            transport = ctx.transport_factory()
            if hasattr(transport, "_extra_headers"):
                transport._extra_headers = {**getattr(transport, "_extra_headers", {}), **ctx.valid_headers}
            try:
                await transport.connect()
                await transport.initialize()
                request = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": ctx.tool_name, "arguments": ctx.base_arguments},
                }
                data, _error = await transport.send(request)
                results.append(data is not None and "result" in data)
            except Exception as exc:
                ctx.notes.append(f"token_replay_probe: transport error on one attempt: {exc}")
                results.append(False)
            finally:
                await transport.close()

        if all(results):
            return [
                Finding(
                    check=self.name,
                    title="Token accepted across independent sessions with no binding",
                    severity=Severity.MEDIUM,
                    confidence=0.55,
                    tier="live",
                    evidence="the same token succeeded on two freshly-initialized sessions — "
                    "expected if the server intentionally supports long-lived API keys, but "
                    "worth confirming that's a deliberate design choice, not an oversight",
                    tags=["auth", "token-replay"],
                    location={"endpoint": "n/a — multi-session probe"},
                )
            ]
        return []
