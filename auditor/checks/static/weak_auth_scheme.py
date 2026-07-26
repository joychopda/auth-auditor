"""Flags a manifest/guard mismatch: the project claims an OAuth/JWT
dependency but the guard engine finds zero token_validate-kind guards
anywhere — i.e. the auth library is a dependency, not something actually
wired into the tool-call path. Also flags the inverse-but-related case: guards
exist but are all bare presence checks (auth_check) with no validation.
"""

from __future__ import annotations

from ...core.models import GUARD_TOKEN_VALIDATE, Finding, Severity
from ..base import ScanContext, StaticCheck
from ..registry import register_static


@register_static
class WeakAuthSchemeCheck(StaticCheck):
    name = "weak_auth_scheme"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        guarded = [ep for ep in ctx.entry_points if ep.guarded]
        if not guarded:
            return []

        has_validate = any(
            g.kind == GUARD_TOKEN_VALIDATE for ep in guarded for g in ep.guards
        )

        if ctx.manifest.declared_auth_libs and not has_validate:
            findings.append(
                Finding(
                    check=self.name,
                    title="Auth library declared as dependency but never invoked as a guard",
                    severity=Severity.MEDIUM,
                    confidence=0.5,
                    tier="static",
                    evidence=(
                        f"manifest declares {ctx.manifest.declared_auth_libs} but no tool-call "
                        "guard classifies as token_validate — the dependency may be unused or "
                        "wired in somewhere this scan didn't reach"
                    ),
                    tags=["auth", "weak-scheme", "manifest-mismatch"],
                    location={"file": ctx.target},
                )
            )
        elif not ctx.manifest.declared_auth_libs and not has_validate:
            findings.append(
                Finding(
                    check=self.name,
                    title="Guards check credential presence but nothing validates them",
                    severity=Severity.HIGH,
                    confidence=0.45,
                    tier="static",
                    evidence=(
                        "every guarded entry point checks for a header/token being present, "
                        "none reach a validation call (jwt.decode/verify_token/oauth introspect) — "
                        "any non-empty string may satisfy the guard"
                    ),
                    tags=["auth", "weak-scheme", "presence-only"],
                    location={"file": ctx.target},
                )
            )
        return findings
