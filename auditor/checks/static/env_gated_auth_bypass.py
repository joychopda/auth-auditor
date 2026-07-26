"""Detects the classic debug/CI escape hatch left in production: a guard
whose test includes an env-var read that, if set, skips the auth check
entirely. Reuses the guard_engine's raw guard text rather than a new AST
pass — the pattern lives in the *condition* text already collected.
"""

from __future__ import annotations

import re

from ...core.models import Finding, Severity
from ..base import ScanContext, StaticCheck
from ..registry import register_static

_BYPASS_ENV_NAMES = re.compile(
    r"\b(SKIP_AUTH|DISABLE_AUTH|NO_AUTH|DEBUG|DEV_MODE|BYPASS_AUTH|TESTING)\b", re.IGNORECASE
)


@register_static
class EnvGatedAuthBypassCheck(StaticCheck):
    name = "env_gated_auth_bypass"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in ctx.entry_points:
            for guard in ep.guards:
                if _BYPASS_ENV_NAMES.search(guard.raw):
                    findings.append(
                        Finding(
                            check=self.name,
                            title=f"Env-gated auth bypass in '{ep.tool_name}'",
                            severity=Severity.CRITICAL,
                            confidence=0.7,
                            tier="static",
                            evidence=f"guard condition: {guard.raw[:160]}",
                            tags=["auth", "env-bypass"],
                            location={"file": ep.source_file, "lineno": guard.lineno, "handler": ep.handler},
                        )
                    )
        return findings
