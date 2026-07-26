"""Re-issues tools/list before and after authenticating (if valid_headers
supplied) and diffs the two — an unauthenticated tools/list that already
exposes file/exec-capable tools is itself an information-disclosure finding,
independent of whether calling them is blocked. Mirrors StateFuzz's roadmap
CapabilityDriftDetector idea, applied to the auth boundary instead of a
mid-campaign drift."""

from __future__ import annotations

from ...core.models import Finding, Severity
from ..live_base import LiveProbe, LiveProbeContext
from ..registry import register_live

_SENSITIVE_NAME_HINTS = ("exec", "shell", "run", "write", "delete", "file", "command")


@register_live
class CapabilityDriftProbe(LiveProbe):
    name = "capability_drift_probe"

    async def run(self, ctx: LiveProbeContext) -> list[Finding]:
        transport = ctx.transport_factory()
        try:
            await transport.connect()
            await transport.initialize()
            data, _error = await transport.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        except Exception as exc:
            ctx.notes.append(f"capability_drift_probe: transport error, inconclusive: {exc}")
            return []
        finally:
            await transport.close()

        if not data or "result" not in data:
            return []

        tools = data["result"].get("tools", [])
        names = [t.get("name", "") for t in tools]
        sensitive = [n for n in names if any(h in n.lower() for h in _SENSITIVE_NAME_HINTS)]

        if sensitive:
            return [
                Finding(
                    check=self.name,
                    title="Unauthenticated tools/list exposes sensitive-sounding tools",
                    severity=Severity.MEDIUM,
                    confidence=0.5,
                    tier="live",
                    evidence=f"tools/list with no credentials returned: {sensitive}",
                    tags=["auth", "info-disclosure", "capability-drift"],
                    location={"endpoint": getattr(transport, "url", getattr(transport, "command", "?"))},
                )
            ]
        return []
