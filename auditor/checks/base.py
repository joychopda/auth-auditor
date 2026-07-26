"""The static-check plugin contract. A check has one job: given everything
collected during a Tier 1 scan (manifest info, entry points, secret matches),
emit zero or more ``Finding``s. Keeping the interface this narrow is what
lets ``checks/static/*.py`` grow without touching the scan loop.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..core.manifest_parser import ManifestInfo
from ..core.models import Finding, ToolEntryPoint
from ..core.secret_scanner import SecretMatch


@dataclass
class ScanContext:
    """Everything a static check might need, collected once per target and
    shared across all checks so no check re-parses source itself."""

    target: str
    manifest: ManifestInfo
    entry_points: list[ToolEntryPoint]
    secrets: list[tuple[str, SecretMatch]]  # (relative_file_path, match)
    files_scanned: int = 0
    notes: list[str] = field(default_factory=list)


class StaticCheck(ABC):
    name: str = ""

    @abstractmethod
    def run(self, ctx: ScanContext) -> list[Finding]:
        """Inspect ``ctx`` and return any findings. Must not raise on
        malformed/missing data — return ``[]`` and let the scan loop record a
        note if something is unexpectedly absent."""
