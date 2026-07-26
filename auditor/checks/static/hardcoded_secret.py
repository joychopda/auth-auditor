"""Surfaces secret_scanner matches as Findings. The scanning itself lives in
core/secret_scanner.py (shared, non-check-specific utility, same split as
supply-chain-hunter putting AST walking in ecosystems/ but scoring in rules/).
"""

from __future__ import annotations

from ...core.models import Finding, Severity
from ..base import ScanContext, StaticCheck
from ..registry import register_static

_HIGH_CONFIDENCE_KINDS = {
    "openai_api_key",
    "anthropic_api_key",
    "aws_access_key_id",
    "github_pat",
    "slack_token",
    "generic_bearer_jwt",
}


@register_static
class HardcodedSecretCheck(StaticCheck):
    name = "hardcoded_secret"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, match in ctx.secrets:
            high_conf = match.kind in _HIGH_CONFIDENCE_KINDS
            severity = Severity.CRITICAL if high_conf else Severity.MEDIUM
            findings.append(
                Finding(
                    check=self.name,
                    title=f"Hardcoded {match.kind} literal in source",
                    severity=severity,
                    confidence=match.confidence,
                    tier="static",
                    evidence=f"masked value: {match.masked}",
                    tags=["secret", match.kind],
                    location={"file": rel_path, "lineno": match.lineno},
                )
            )
        return findings
