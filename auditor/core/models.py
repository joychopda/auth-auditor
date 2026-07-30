"""Data model shared across static checks, live probes, and reporters.

Mirrors supply-chain-hunter's ``GatedSink``/``Signal``/``PackageReport``
shape: checks/probes never touch scoring directly, they emit ``Finding``
objects and ``ServerReport.finalize()`` does the aggregation. Same reason as
the sibling tool — keep the scoring policy in one place so it can be tuned
without touching every check.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered so severities can be compared and thresholded directly."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_name(cls, name: str) -> Severity:
        return cls[name.strip().upper()]

    @property
    def label(self) -> str:
        return self.name


# Tiers a finding can originate from — surfaced in reports so a reader knows
# whether a finding is "this code looks unguarded" (static, no risk to probe)
# vs. "we actually connected and it let us in" (live, higher confidence).
TIER_STATIC = "static"
TIER_LIVE = "live"

# Auth-guard classification, used by guard_engine.py. Unlike supply-chain-hunter's
# env/geo/host/sandbox taxonomy (classifying what *gates* a dangerous sink),
# here we classify what *guards* a tool-call entry point.
GUARD_AUTH_CHECK = "auth_check"  # header/token presence check
GUARD_TOKEN_VALIDATE = "token_validate"  # token verified against a store/JWT/OAuth call
GUARD_SCOPE_CHECK = "scope_check"  # capability/scope enforcement beyond bare auth
GUARD_UNKNOWN = "conditional"  # a conditional guarding the call we couldn't attribute
GUARD_NONE = "none"  # no guard at all — the finding this whole tool exists for


@dataclass
class GuardDescriptor:
    """One conditional found between a tool-call entry point and its handler body."""

    kind: str
    raw: str
    lineno: int
    tokens: list[str] = field(default_factory=list)
    negated: bool = False

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "raw": self.raw[:200],
            "lineno": self.lineno,
            "negated": self.negated,
            "matched_tokens": self.tokens,
        }


@dataclass
class ToolEntryPoint:
    """One MCP tool-call handler found in source, plus whatever guards it."""

    tool_name: str
    handler: str
    lineno: int
    capabilities: list[str] = field(default_factory=list)  # e.g. "file_write", "exec", "network"
    guards: list[GuardDescriptor] = field(default_factory=list)
    source_file: str = ""

    @property
    def guarded(self) -> bool:
        real = {GUARD_AUTH_CHECK, GUARD_TOKEN_VALIDATE, GUARD_SCOPE_CHECK}
        return any(g.kind in real for g in self.guards)

    @property
    def scope_checked(self) -> bool:
        return any(g.kind == GUARD_SCOPE_CHECK for g in self.guards)

    def to_dict(self) -> dict:
        return {
            "tool_name": self.tool_name,
            "handler": self.handler,
            "lineno": self.lineno,
            "capabilities": self.capabilities,
            "guarded": self.guarded,
            "scope_checked": self.scope_checked,
            "guards": [g.to_dict() for g in self.guards],
            "source_file": self.source_file,
        }


@dataclass
class Finding:
    """A single detection emitted by a check (static) or probe (live)."""

    check: str
    title: str
    severity: Severity
    confidence: float
    tier: str
    evidence: str
    tags: list[str] = field(default_factory=list)
    location: dict = field(default_factory=dict)  # {"file": ..., "lineno": ...} or {"endpoint": ...}

    def to_dict(self) -> dict:
        return {
            "check": self.check,
            "title": self.title,
            "severity": self.severity.label,
            "confidence": round(self.confidence, 3),
            "tier": self.tier,
            "evidence": self.evidence,
            "tags": self.tags,
            "location": self.location,
        }


@dataclass
class ServerReport:
    """Per-target result for Tier 1 (static) and/or Tier 2 (live) scans."""

    target: str
    tiers_run: list[str] = field(default_factory=list)
    files_scanned: int = 0
    entry_points_total: int = 0
    unguarded_entry_points: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # populated by finalize()
    risk_score: int = 0
    verdict: str = "clean"
    max_severity: str = "INFO"

    def finalize(self) -> ServerReport:
        """Aggregate findings into a headline risk score + verdict.

        Same family-decay approach as supply-chain-hunter's
        ``PackageReport.finalize()``: findings are grouped by ``check`` before
        scoring so a server with N tools all missing the same auth check
        scores as "one systemic gap", not N independently-weighted findings —
        score should track the *variety* of distinct gaps, not raw finding
        count.
        """
        weights = {
            Severity.CRITICAL: 40,
            Severity.HIGH: 20,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 1,
        }
        FULL_WEIGHT_PER_FAMILY = 2
        REPEAT_DECAY = 0.2

        families: dict[str, list[Finding]] = {}
        top = Severity.INFO
        for f in self.findings:
            top = max(top, f.severity)
            families.setdefault(f.check, []).append(f)

        score = 0.0
        for members in families.values():
            members.sort(key=lambda f: weights[f.severity] * f.confidence, reverse=True)
            for i, f in enumerate(members):
                contribution = weights[f.severity] * f.confidence
                if i >= FULL_WEIGHT_PER_FAMILY:
                    contribution *= REPEAT_DECAY
                score += contribution

        self.risk_score = int(round(min(score, 100)))
        self.max_severity = top.label
        # A single CRITICAL finding is dispositive on its own — e.g. one
        # confirmed zero-auth tool call is a critical gap regardless of how
        # it aggregates against everything else, same reasoning as
        # supply-chain-hunter's OSSF match forcing a "malicious" verdict.
        if top == Severity.CRITICAL or self.risk_score >= 70:
            self.verdict = "critical"
        elif self.risk_score >= 35:
            self.verdict = "at_risk"
        elif self.risk_score > 0:
            self.verdict = "hardened"
        else:
            self.verdict = "clean"
        return self

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "tiers_run": self.tiers_run,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "max_severity": self.max_severity,
            "files_scanned": self.files_scanned,
            "entry_points_total": self.entry_points_total,
            "unguarded_entry_points": self.unguarded_entry_points,
            "findings": [f.to_dict() for f in self.findings],
            "notes": self.notes,
            "errors": self.errors,
        }


@dataclass
class SweepReport:
    """Aggregate-only result for a Tier 3 ecosystem sweep.

    Deliberately carries no per-server identity or verdict in its default
    ``to_dict()`` output — see README "Scope & honesty": naming individual
    vulnerable public servers without a disclosure process is a real harm,
    not a hypothetical one. ``per_server_verdicts`` is populated during a
    sweep but only serialized when the caller explicitly opts in.
    """

    n_servers: int = 0
    n_scanned_ok: int = 0
    n_errors: int = 0
    verdict_counts: dict[str, int] = field(default_factory=dict)
    check_hit_counts: dict[str, int] = field(default_factory=dict)
    # Exception class name -> count, e.g. {"ValueError": 2}. Aggregate-only
    # (no repo identity, no message text) so it's safe to always surface —
    # same "Scope & honesty" reasoning as per_server_verdicts, just one level
    # more conservative since even error *messages* could embed repo details.
    error_types: dict[str, int] = field(default_factory=dict)
    per_server_verdicts: list[dict] = field(default_factory=list)

    def to_dict(self, include_per_server: bool = False) -> dict:
        pct = {
            f"{verdict}_pct": round(100 * count / self.n_scanned_ok, 1) if self.n_scanned_ok else 0.0
            for verdict, count in self.verdict_counts.items()
        }
        check_pct = {
            f"{check}_pct": round(100 * count / self.n_scanned_ok, 1) if self.n_scanned_ok else 0.0
            for check, count in self.check_hit_counts.items()
        }
        out = {
            "n_servers": self.n_servers,
            "n_scanned_ok": self.n_scanned_ok,
            "n_errors": self.n_errors,
            "verdict_counts": self.verdict_counts,
            **pct,
            "check_hit_counts": self.check_hit_counts,
            **check_pct,
            "error_types": self.error_types,
        }
        if include_per_server:
            out["per_server_verdicts"] = self.per_server_verdicts
        return out
