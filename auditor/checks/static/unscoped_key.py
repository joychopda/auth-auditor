"""Astrix's audit finding, structurally: one key/token used across tools
spanning multiple capability classes (file, exec, network) instead of
per-capability scoping. We can't observe the actual key material scope
statically, so this is a proxy signal: if every guarded entry point's guard
is the *same kind* (auth_check only, never scope_check) while capabilities
span file_write/exec/network, the server has authentication but not
authorization — the more common and more dangerous gap per the source data.
"""

from __future__ import annotations

from ...core.models import Finding, Severity
from ..base import ScanContext, StaticCheck
from ..registry import register_static

_SENSITIVE_CAPS = {"exec", "file_write", "network"}


@register_static
class UnscopedKeyCheck(StaticCheck):
    name = "unscoped_key"

    def run(self, ctx: ScanContext) -> list[Finding]:
        guarded = [ep for ep in ctx.entry_points if ep.guarded]
        if len(guarded) < 2:
            return []

        spans_sensitive_caps = len({c for ep in guarded for c in ep.capabilities} & _SENSITIVE_CAPS) >= 2
        any_scope_checked = any(ep.scope_checked for ep in guarded)

        if spans_sensitive_caps and not any_scope_checked:
            handlers = sorted({ep.tool_name for ep in guarded})
            return [
                Finding(
                    check=self.name,
                    title="Multiple sensitive tools share auth with no scope enforcement",
                    severity=Severity.HIGH,
                    confidence=0.6,
                    tier="static",
                    evidence=(
                        f"{len(handlers)} guarded tools span exec/file/network capabilities "
                        "but none of their guards check scope/permission — a token valid for "
                        "one tool is likely valid for all of them"
                    ),
                    tags=["auth", "unscoped-key", "authz-gap"],
                    location={"file": ctx.target, "handlers": handlers},
                )
            ]
        return []
