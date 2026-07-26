"""Tier 2 orchestration: runs every registered live probe against one target
and merges their findings into a ServerReport. Authorization gate lives in
cli.py, not here — by the time this function is called, ownership has
already been attested.
"""

from __future__ import annotations

from ..checks import live as _live_probes_pkg  # noqa: F401  (triggers registration)
from ..checks.live_base import LiveProbeContext, TransportFactory
from ..checks.registry import all_live_probes
from .models import ServerReport


async def run_live_scan(
    target: str,
    transport_factory: TransportFactory,
    tool_name: str,
    base_arguments: dict,
    valid_headers: dict[str, str] | None = None,
    low_priv_headers: dict[str, str] | None = None,
    escalation_tool: str | None = None,
) -> ServerReport:
    report = ServerReport(target=target, tiers_run=["live"])
    ctx = LiveProbeContext(
        transport_factory=transport_factory,
        tool_name=tool_name,
        base_arguments=base_arguments,
        valid_headers=valid_headers or {},
        low_priv_headers=low_priv_headers,
        escalation_tool=escalation_tool,
    )

    for probe_cls in all_live_probes():
        probe = probe_cls()
        try:
            report.findings.extend(await probe.run(ctx))
        except Exception as exc:  # a broken probe must not crash the whole campaign
            report.errors.append(f"probe {probe.name} raised: {exc}")

    report.notes.extend(ctx.notes)
    return report.finalize()
