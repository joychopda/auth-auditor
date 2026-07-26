"""The live-probe plugin contract (Tier 2). Every probe gets a fresh
transport factory (so it can open as many independent connections as it
needs) plus the tool name to target, and returns zero or more Findings.

Authorization gate: cli.py refuses to construct a LiveProbeContext at all
unless the caller passed --i-own-this-server or --scope-file — probes
themselves assume that check already happened and never re-verify it, same
separation nuclei/zap use (the engine gates, templates don't).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any

from ..core.models import Finding
from ..core.transport import Transport

TransportFactory = Callable[[], Transport]


@dataclass
class LiveProbeContext:
    transport_factory: TransportFactory
    tool_name: str
    base_arguments: dict
    valid_headers: dict[str, str] = field(default_factory=dict)  # a header set known to work, if any
    low_priv_headers: dict[str, str] | None = None  # a header set attested as low-privilege
    escalation_tool: str | None = None  # a higher-privilege tool name distinct from ctx.tool_name
    notes: list[str] = field(default_factory=list)


class LiveProbe(ABC):
    name: str = ""

    @abstractmethod
    async def run(self, ctx: LiveProbeContext) -> list[Finding]:
        """Run this probe's checks. Must catch its own transport/protocol
        errors and turn them into Findings or notes, not let them propagate —
        one probe failing (e.g. server doesn't support a feature) shouldn't
        abort the rest of the campaign."""


AsyncProbeRunner = Callable[[LiveProbeContext], Coroutine[Any, Any, list[Finding]]]
