"""Colour-coded terminal summary. Mirrors supply-chain-hunter's house style."""

from __future__ import annotations

import sys

from ..core.models import ServerReport, SweepReport

_TTY = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text


def RED(t: str) -> str:
    return _c("31;1", t)


def YEL(t: str) -> str:
    return _c("33;1", t)


def GRN(t: str) -> str:
    return _c("32;1", t)


def CYN(t: str) -> str:
    return _c("36;1", t)


def DIM(t: str) -> str:
    return _c("2", t)


def BLD(t: str) -> str:
    return _c("1", t)


_VERDICT_COLOR = {
    "critical": RED,
    "at_risk": YEL,
    "hardened": CYN,
    "clean": GRN,
}


def render_server_report(r: ServerReport, generated_at: str) -> str:
    out: list[str] = []
    out.append(f"\n{BLD('MCP Auth Auditor')}  {DIM(generated_at)}")
    out.append(DIM("─" * 84))
    color = _VERDICT_COLOR.get(r.verdict, DIM)
    out.append(
        f"{color(r.verdict.upper().ljust(9))} {BLD(r.target)}  "
        f"risk={color(str(r.risk_score))}  tiers={','.join(r.tiers_run)}  "
        f"entry_points={r.entry_points_total} (unguarded={r.unguarded_entry_points})"
    )
    for f in r.findings[:12]:
        sev_c = RED if f.severity.label in ("CRITICAL", "HIGH") else YEL
        out.append(
            f"    {sev_c('▸ ' + f.severity.label.ljust(8))} "
            f"{f.title} {DIM('(' + f.check + ', conf ' + format(f.confidence, '.2f') + ')')}"
        )
        out.append(f"        {DIM(f.evidence[:100])}")
    if len(r.findings) > 12:
        out.append(f"    {DIM(f'… +{len(r.findings) - 12} more findings')}")
    for note in r.notes:
        out.append(f"    {DIM('note: ' + note)}")
    for err in r.errors:
        out.append(f"    {YEL('! ' + err)}")
    out.append(DIM("─" * 84))
    return "\n".join(out)


def render_sweep_report(r: SweepReport, generated_at: str) -> str:
    out: list[str] = []
    out.append(f"\n{BLD('MCP Auth Auditor — Ecosystem Sweep')}  {DIM(generated_at)}")
    out.append(DIM("─" * 84))
    out.append(f"servers={r.n_servers}  scanned_ok={r.n_scanned_ok}  errors={r.n_errors}")
    for verdict, count in sorted(r.verdict_counts.items()):
        pct = round(100 * count / r.n_scanned_ok, 1) if r.n_scanned_ok else 0.0
        color = _VERDICT_COLOR.get(verdict, DIM)
        out.append(f"  {color(verdict.ljust(9))} {count} ({pct}%)")
    out.append("")
    out.append(DIM("check hit rates:"))
    for check, count in sorted(r.check_hit_counts.items(), key=lambda kv: -kv[1]):
        pct = round(100 * count / r.n_scanned_ok, 1) if r.n_scanned_ok else 0.0
        out.append(f"  {check.ljust(28)} {count} ({pct}%)")
    out.append(DIM("─" * 84))
    return "\n".join(out)
