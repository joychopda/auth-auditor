"""run_sweep must count a scan failure as an error without leaking per-repo
identity into the default report, while still recording enough about the
failure (its exception type) to be debuggable."""

from __future__ import annotations

import json

from auditor.ingest.marketplace import run_sweep


def test_run_sweep_records_error_type_for_records_with_no_package_json(tmp_path):
    dataset = tmp_path / "records.json"
    dataset.write_text(json.dumps([{"repo_url": "https://example.com/repo", "package_json": None}]))

    report = run_sweep(str(dataset))

    assert report.n_servers == 1
    assert report.n_errors == 1
    assert report.n_scanned_ok == 0
    # missing package_json is counted, not raised through run_static_scan
    assert report.error_types == {}


def test_run_sweep_records_exception_type_when_static_scan_raises(tmp_path, monkeypatch):
    dataset = tmp_path / "records.json"
    dataset.write_text(json.dumps([{"repo_url": "https://example.com/repo", "package_json": {"name": "x"}}]))

    def _boom(_target):
        raise ValueError("synthetic scan failure")

    monkeypatch.setattr("auditor.ingest.marketplace.run_static_scan", _boom)

    report = run_sweep(str(dataset))

    assert report.n_errors == 1
    assert report.error_types == {"ValueError": 1}
    payload = report.to_dict()
    assert payload["error_types"] == {"ValueError": 1}
    assert "https://example.com/repo" not in json.dumps(payload)
