import json

import pytest

from auditor.cli import _run_scan, build_parser, parse_headers


def _scan_args(argv):
    parser = build_parser()
    return parser.parse_args(["scan", *argv])


def test_parse_headers_accepts_key_value():
    assert parse_headers(["Authorization=Bearer abc"]) == {"Authorization": "Bearer abc"}


def test_parse_headers_rejects_missing_equals():
    with pytest.raises(ValueError, match="expected KEY=VALUE"):
        parse_headers(["not-a-header"])


def test_parse_headers_rejects_empty_key():
    with pytest.raises(ValueError, match="expected KEY=VALUE"):
        parse_headers(["=value"])


def test_parse_headers_rejects_empty_value():
    with pytest.raises(ValueError, match="non-empty value"):
        parse_headers(["X-Empty="])


async def test_run_scan_live_requires_ownership_attestation():
    args = _scan_args(["--tier", "live", "--tool", "t", "target"])
    rc = await _run_scan(args)
    assert rc == 2


async def test_run_scan_live_requires_tool_name():
    args = _scan_args(["--tier", "live", "--i-own-this-server", "target"])
    rc = await _run_scan(args)
    assert rc == 2


async def test_run_scan_live_rejects_invalid_arguments_json(capsys):
    args = _scan_args(
        ["--tier", "live", "--i-own-this-server", "--tool", "t", "--arguments", "{not json", "target"]
    )
    rc = await _run_scan(args)
    assert rc == 2
    assert "error" in capsys.readouterr().err


async def test_run_scan_live_rejects_malformed_header(capsys):
    args = _scan_args(
        ["--tier", "live", "--i-own-this-server", "--tool", "t", "--header", "bad-header", "target"]
    )
    rc = await _run_scan(args)
    assert rc == 2
    assert "expected KEY=VALUE" in capsys.readouterr().err


async def test_run_scan_static_rejects_nonexistent_target(capsys):
    args = _scan_args(["does-not-exist-path"])
    rc = await _run_scan(args)
    assert rc == 2
    assert "does not exist" in capsys.readouterr().err


async def test_run_scan_live_rejects_nonexistent_scope_file(capsys):
    args = _scan_args(["--tier", "live", "--scope-file", "/no/such/file", "--tool", "t", "target"])
    rc = await _run_scan(args)
    assert rc == 2
    assert "does not exist" in capsys.readouterr().err


async def test_run_scan_live_rejects_oversized_arguments(capsys):
    huge_arguments = json.dumps({"payload": "x" * (70 * 1024)})
    args = _scan_args(
        [
            "--tier",
            "live",
            "--i-own-this-server",
            "--tool",
            "t",
            "--arguments",
            huge_arguments,
            "target",
        ]
    )
    rc = await _run_scan(args)
    assert rc == 2
    assert "exceeds" in capsys.readouterr().err
