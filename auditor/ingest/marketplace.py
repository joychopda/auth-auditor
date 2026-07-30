"""Tier 3 ingestion: batch-run Tier 1 static analysis across a crawled
marketplace dataset and emit aggregate-only statistics.

Deliberately stats-only for v1 — see README "Scope & honesty". Naming
individual public servers as vulnerable without a disclosure process is a
real harm, not a hypothetical one, so ``SweepReport.to_dict()`` drops
per-server identity from the default output (see core/models.py). The
``--include-per-server`` CLI flag exists for when a disclosure workflow is
in place, not for default use.

Ingester format is intentionally pluggable (mirrors
supply-chain-hunter's ``EcosystemParser`` shape): v1 reads a CSV or JSON list
of ``{repo_url, package_json}`` records. A record's ``package_json`` is
treated as an already-fetched blob (string or dict) — this module does not
clone/fetch repos itself, since the crawl is a separate, already-solved step.
Later formats plug in by adding another ``load_*`` function; scoring and
reporting don't change.
"""

from __future__ import annotations

import csv
import json
import os
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass

from ..core.models import SweepReport
from ..core.static_scan import run_static_scan


@dataclass
class MarketplaceRecord:
    repo_url: str
    package_json: dict | None = None


def load_records(path: str) -> Iterator[MarketplaceRecord]:
    """Reads either a JSON array of records or a CSV with repo_url/package_json
    columns. Raises ValueError on an unrecognized extension rather than
    guessing — a silent misparse here would corrupt every downstream stat."""
    if path.endswith(".json"):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        for row in data:
            pkg = row.get("package_json")
            if isinstance(pkg, str):
                try:
                    pkg = json.loads(pkg)
                except json.JSONDecodeError:
                    pkg = None
            yield MarketplaceRecord(repo_url=row["repo_url"], package_json=pkg)
    elif path.endswith(".csv"):
        with open(path, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                pkg = None
                raw = row.get("package_json")
                if raw:
                    try:
                        pkg = json.loads(raw)
                    except json.JSONDecodeError:
                        pkg = None
                yield MarketplaceRecord(repo_url=row["repo_url"], package_json=pkg)
    else:
        raise ValueError(f"unrecognized marketplace dataset format: {path} (expected .json or .csv)")


def run_sweep(path: str) -> SweepReport:
    """Runs Tier 1 static analysis against every record's package.json blob
    (the only artifact this ingester has, per the crawl format) and
    aggregates verdicts/check hits. Records with no usable package_json are
    counted as errors, not silently skipped, so coverage gaps are visible in
    the report rather than inflating the "clean" percentage."""
    report = SweepReport()

    for record in load_records(path):
        report.n_servers += 1
        if not record.package_json:
            report.n_errors += 1
            continue

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "package.json"), "w", encoding="utf-8") as fh:
                json.dump(record.package_json, fh)
            try:
                server_report = run_static_scan(tmpdir)
            except Exception as exc:
                report.n_errors += 1
                error_type = type(exc).__name__
                report.error_types[error_type] = report.error_types.get(error_type, 0) + 1
                continue

        report.n_scanned_ok += 1
        report.verdict_counts[server_report.verdict] = report.verdict_counts.get(server_report.verdict, 0) + 1
        for finding in server_report.findings:
            report.check_hit_counts[finding.check] = report.check_hit_counts.get(finding.check, 0) + 1
        report.per_server_verdicts.append(
            {"repo_url": record.repo_url, "verdict": server_report.verdict, "risk_score": server_report.risk_score}
        )

    return report
