"""Tier 1 orchestration: walk a target directory, collect entry points and
secrets once, run every registered static check against the shared context,
and finalize a ServerReport. This is the one place that knows the file-walk
mechanics — checks themselves never touch the filesystem.
"""

from __future__ import annotations

import os

from ..checks import static as _static_checks_pkg  # noqa: F401  (triggers registration)
from ..checks.base import ScanContext
from ..checks.registry import all_static_checks
from .guard_engine import analyze_source
from .manifest_parser import parse_directory
from .models import ServerReport, ToolEntryPoint
from .secret_scanner import SecretMatch, scan_text

_SOURCE_SUFFIXES = (".py",)
_MAX_FILE_BYTES = 2_000_000


def run_static_scan(target: str) -> ServerReport:
    report = ServerReport(target=target, tiers_run=["static"])

    entry_points: list[ToolEntryPoint] = []
    secrets: list[tuple[str, SecretMatch]] = []
    files_scanned = 0

    if os.path.isfile(target):
        roots = [(os.path.dirname(target) or ".", [os.path.basename(target)])]
    else:
        roots = [(dirpath, files) for dirpath, _dirs, files in os.walk(target)]

    for dirpath, files in roots:
        for fn in files:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, target if os.path.isdir(target) else os.path.dirname(target) or ".")
            try:
                size = os.path.getsize(full)
                if size > _MAX_FILE_BYTES:
                    report.notes.append(f"skipped {rel}: exceeds {_MAX_FILE_BYTES} byte scan ceiling")
                    continue
                with open(full, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError as exc:
                report.errors.append(f"{rel}: {exc}")
                continue

            files_scanned += 1

            if fn.endswith(_SOURCE_SUFFIXES):
                entry_points.extend(analyze_source(text, rel))

            for match in scan_text(text):
                secrets.append((rel, match))

    manifest = parse_directory(target if os.path.isdir(target) else os.path.dirname(target) or ".")

    ctx = ScanContext(
        target=target,
        manifest=manifest,
        entry_points=entry_points,
        secrets=secrets,
        files_scanned=files_scanned,
    )

    report.files_scanned = files_scanned
    report.entry_points_total = len(entry_points)
    report.unguarded_entry_points = sum(1 for ep in entry_points if not ep.guarded)

    if not entry_points:
        report.notes.append(
            "no tool-call handlers detected — either this isn't an MCP server, or it uses a "
            "decorator/dispatch shape this scanner doesn't yet recognize (see guard_engine.py)"
        )

    for check_cls in all_static_checks():
        check = check_cls()
        try:
            report.findings.extend(check.run(ctx))
        except Exception as exc:  # a broken check must not crash the whole scan
            report.errors.append(f"check {check.name} raised: {exc}")

    report.notes.extend(ctx.notes)
    return report.finalize()
