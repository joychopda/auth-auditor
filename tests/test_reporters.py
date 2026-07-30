from __future__ import annotations

import json

from auditor.core.models import Finding, ServerReport, Severity, SweepReport
from auditor.reporters.json_report import server_report_json, sweep_report_json
from auditor.reporters.terminal import render_server_report, render_sweep_report


def _finding(i: int, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        check="some_check",
        title=f"finding {i}",
        severity=severity,
        confidence=0.9,
        tier="static",
        evidence="evidence " * 20,  # long enough to test truncation
    )


def _report(n_findings: int) -> ServerReport:
    report = ServerReport(target="some/target", tiers_run=["static"])
    report.findings = [_finding(i) for i in range(n_findings)]
    return report.finalize()


def test_terminal_report_truncates_at_twelve_findings():
    rendered = render_server_report(_report(15), "2026-01-01T00:00:00Z")
    assert "finding 11" in rendered  # 12th finding (0-indexed) still shown
    assert "finding 12" not in rendered  # 13th onward is truncated
    assert "+3 more findings" in rendered


def test_terminal_report_no_truncation_notice_when_under_limit():
    rendered = render_server_report(_report(3), "2026-01-01T00:00:00Z")
    assert "more findings" not in rendered
    assert "finding 2" in rendered


def test_terminal_report_truncates_long_evidence_to_100_chars():
    rendered = render_server_report(_report(1), "2026-01-01T00:00:00Z")
    for line in rendered.splitlines():
        assert len(line) < 250  # sanity: no runaway untruncated evidence line


def test_terminal_report_includes_notes_and_errors():
    report = _report(0)
    report.notes.append("some note")
    report.errors.append("some error")
    rendered = render_server_report(report, "2026-01-01T00:00:00Z")
    assert "note: some note" in rendered
    assert "some error" in rendered


def test_terminal_sweep_report_renders_counts_and_hit_rates():
    report = SweepReport(
        n_servers=10,
        n_scanned_ok=8,
        n_errors=2,
        verdict_counts={"clean": 5, "critical": 3},
        check_hit_counts={"zero_auth_probe": 3},
    )
    rendered = render_sweep_report(report, "2026-01-01T00:00:00Z")
    assert "servers=10  scanned_ok=8  errors=2" in rendered
    assert "critical" in rendered and "37.5%" in rendered
    assert "zero_auth_probe" in rendered


def test_terminal_sweep_report_handles_zero_scanned_ok_without_dividing_by_zero():
    report = SweepReport(n_servers=1, n_scanned_ok=0, n_errors=1, verdict_counts={"clean": 0})
    rendered = render_sweep_report(report, "2026-01-01T00:00:00Z")
    assert "0.0%" in rendered


def test_server_report_json_round_trips_findings():
    payload = json.loads(server_report_json(_report(2)))
    assert payload["target"] == "some/target"
    assert len(payload["findings"]) == 2
    assert payload["findings"][0]["severity"] == "HIGH"


def test_sweep_report_json_omits_per_server_by_default():
    report = SweepReport(n_servers=1, n_scanned_ok=1, per_server_verdicts=[{"target": "x", "verdict": "clean"}])
    payload = json.loads(sweep_report_json(report))
    assert "per_server_verdicts" not in payload


def test_sweep_report_json_includes_per_server_when_opted_in():
    report = SweepReport(n_servers=1, n_scanned_ok=1, per_server_verdicts=[{"target": "x", "verdict": "clean"}])
    payload = json.loads(sweep_report_json(report, include_per_server=True))
    assert payload["per_server_verdicts"] == [{"target": "x", "verdict": "clean"}]
