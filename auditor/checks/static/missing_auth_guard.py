"""The flagship check this whole tool exists for: a tool-call handler whose
body has zero auth-related guard, reachable by any caller with no
credentials at all. Severity scales with what the handler's body can reach —
an unguarded handler that only echoes text is a real gap but a much smaller
one than an unguarded handler that shells out or writes files.
"""

from __future__ import annotations

from ...core.models import Finding, Severity
from ..base import ScanContext, StaticCheck
from ..registry import register_static

_HIGH_VALUE_CAPS = {"exec", "file_write", "network"}


@register_static
class MissingAuthGuardCheck(StaticCheck):
    name = "missing_auth_guard"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in ctx.entry_points:
            if ep.guarded:
                continue
            high_value = bool(_HIGH_VALUE_CAPS & set(ep.capabilities))
            severity = Severity.CRITICAL if high_value else Severity.MEDIUM
            confidence = 0.75 if high_value else 0.55
            caps = ", ".join(ep.capabilities) if ep.capabilities else "no dangerous capability detected"
            findings.append(
                Finding(
                    check=self.name,
                    title=f"Tool handler '{ep.tool_name}' has no auth guard",
                    severity=severity,
                    confidence=confidence,
                    tier="static",
                    evidence=f"handler reaches: {caps}",
                    tags=["auth", "missing-guard"] + (["high-value-capability"] if high_value else []),
                    location={"file": ep.source_file, "lineno": ep.lineno, "handler": ep.handler},
                )
            )
        return findings
