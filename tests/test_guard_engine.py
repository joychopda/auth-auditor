from auditor.core.guard_engine import _matches_tool_decorator, analyze_source

VULNERABLE = "tests/fixtures/vulnerable_server/server.py"
CLEAN = "tests/fixtures/clean_server/server.py"


def _entry_points(path: str):
    with open(path) as fh:
        return analyze_source(fh.read(), path)


def test_detects_all_three_tool_handlers():
    eps = _entry_points(VULNERABLE)
    names = {ep.tool_name for ep in eps}
    assert names == {"run_shell", "read_file", "write_file"}


def test_unguarded_handler_flagged_unguarded():
    eps = _entry_points(VULNERABLE)
    run_shell = next(ep for ep in eps if ep.tool_name == "run_shell")
    assert run_shell.guarded is False
    assert "exec" in run_shell.capabilities


def test_guarded_handler_flagged_guarded():
    eps = _entry_points(VULNERABLE)
    write_file = next(ep for ep in eps if ep.tool_name == "write_file")
    assert write_file.guarded is True


def test_env_bypass_conditional_is_preserved_even_though_unclassified():
    """Regression test: guards that don't match any known auth-token family
    (GUARD_UNKNOWN) must still be kept on the entry point, not dropped —
    env_gated_auth_bypass.py depends on seeing every guard's raw text."""
    eps = _entry_points(VULNERABLE)
    read_file = next(ep for ep in eps if ep.tool_name == "read_file")
    raws = [g.raw for g in read_file.guards]
    assert any("SKIP_AUTH" in r for r in raws)


def test_clean_fixture_has_scope_checked_guard():
    eps = _entry_points(CLEAN)
    read_status = next(ep for ep in eps if ep.tool_name == "read_status")
    assert read_status.guarded is True
    assert read_status.scope_checked is True


def test_unparseable_source_returns_empty_not_raises():
    assert analyze_source("def broken(:\n", "broken.py") == []


def test_decorator_word_boundary_matches_register_tool():
    assert _matches_tool_decorator("register_tool") is True


def test_decorator_word_boundary_matches_call_tool_exactly():
    assert _matches_tool_decorator("call_tool") is True


def test_decorator_word_boundary_rejects_unrelated_lookalikes():
    # "tool" appearing as a letter sequence inside another word shouldn't
    # count — these decorators have nothing to do with MCP tool dispatch.
    assert _matches_tool_decorator("tooling_setup") is False
    assert _matches_tool_decorator("retool_config") is False
    assert _matches_tool_decorator("toolbar_widget") is False


def test_decorator_that_only_falsely_looks_like_a_tool_handler_is_not_an_entry_point():
    src = "@app.tooling_setup()\ndef not_a_tool_handler():\n    pass\n"
    assert analyze_source(src, "x.py") == []
