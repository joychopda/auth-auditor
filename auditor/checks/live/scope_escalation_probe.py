"""Requires two credentials from the operator: one attested to be scoped to
read-only/low-privilege, one for a higher-privilege tool. If the low-priv
credential succeeds against the high-priv tool, scopes aren't enforced
server-side — this is the live confirmation of unscoped_key.py's static
proxy signal. Needs --low-priv-header and a distinct --escalation-tool; skips
with a note if either isn't supplied, since it can't be inferred safely."""

from __future__ import annotations

from ...core.models import Finding, Severity
from ..live_base import LiveProbe, LiveProbeContext
from ..registry import register_live


@register_live
class ScopeEscalationProbe(LiveProbe):
    name = "scope_escalation_probe"

    async def run(self, ctx: LiveProbeContext) -> list[Finding]:
        low_priv_headers = ctx.low_priv_headers
        escalation_tool = ctx.escalation_tool

        if not low_priv_headers or not escalation_tool:
            ctx.notes.append(
                "scope_escalation_probe: skipped, requires --low-priv-header and --escalation-tool"
            )
            return []

        transport = ctx.transport_factory()
        if hasattr(transport, "_extra_headers"):
            transport._extra_headers = {**getattr(transport, "_extra_headers", {}), **low_priv_headers}
        try:
            await transport.connect()
            await transport.initialize()
            request = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": escalation_tool, "arguments": ctx.base_arguments},
            }
            data, _error = await transport.send(request)
        except Exception as exc:
            ctx.notes.append(f"scope_escalation_probe: transport error, inconclusive: {exc}")
            return []
        finally:
            await transport.close()

        if data is not None and "result" in data:
            return [
                Finding(
                    check=self.name,
                    title=f"Low-privilege credential succeeded against higher-privilege tool '{escalation_tool}'",
                    severity=Severity.CRITICAL,
                    confidence=0.85,
                    tier="live",
                    evidence="a credential attested by the operator as low-privilege was accepted "
                    "for a tool it should not have scope for",
                    tags=["auth", "scope-escalation", "confirmed"],
                    location={"endpoint": getattr(transport, "url", getattr(transport, "command", "?"))},
                )
            ]
        return []
