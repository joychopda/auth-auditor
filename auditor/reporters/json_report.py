"""JSON serialization, thin wrappers over the model dataclasses' own
to_dict() so the shape lives in one place (core/models.py)."""

from __future__ import annotations

import json

from ..core.models import ServerReport, SweepReport


def server_report_json(r: ServerReport, indent: int = 2) -> str:
    return json.dumps(r.to_dict(), indent=indent, default=str)


def sweep_report_json(r: SweepReport, include_per_server: bool = False, indent: int = 2) -> str:
    return json.dumps(r.to_dict(include_per_server=include_per_server), indent=indent, default=str)
