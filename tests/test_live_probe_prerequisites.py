"""token_replay_probe and scope_escalation_probe both require operator-supplied
credentials they can't manufacture themselves; when those prerequisites are
missing they must skip cleanly (no findings, a note explaining why) rather
than erroring or silently doing nothing."""

from __future__ import annotations

from auditor.checks.live.scope_escalation_probe import ScopeEscalationProbe
from auditor.checks.live.token_replay_probe import TokenReplayProbe
from auditor.checks.live_base import LiveProbeContext


def _unused_transport_factory():
    raise AssertionError("transport should not be constructed when prerequisites are missing")


async def test_token_replay_probe_skips_without_valid_headers():
    ctx = LiveProbeContext(
        transport_factory=_unused_transport_factory,
        tool_name="some_tool",
        base_arguments={},
    )
    findings = await TokenReplayProbe().run(ctx)
    assert findings == []
    assert any("token_replay_probe" in note and "skipped" in note for note in ctx.notes)


async def test_scope_escalation_probe_skips_without_low_priv_headers():
    ctx = LiveProbeContext(
        transport_factory=_unused_transport_factory,
        tool_name="some_tool",
        base_arguments={},
        escalation_tool="admin_tool",
    )
    findings = await ScopeEscalationProbe().run(ctx)
    assert findings == []
    assert any("scope_escalation_probe" in note and "skipped" in note for note in ctx.notes)


async def test_scope_escalation_probe_skips_without_escalation_tool():
    ctx = LiveProbeContext(
        transport_factory=_unused_transport_factory,
        tool_name="some_tool",
        base_arguments={},
        low_priv_headers={"Authorization": "Bearer low-priv"},
    )
    findings = await ScopeEscalationProbe().run(ctx)
    assert findings == []
    assert any("scope_escalation_probe" in note and "skipped" in note for note in ctx.notes)


async def test_scope_escalation_probe_skips_without_either_prerequisite():
    ctx = LiveProbeContext(
        transport_factory=_unused_transport_factory,
        tool_name="some_tool",
        base_arguments={},
    )
    findings = await ScopeEscalationProbe().run(ctx)
    assert findings == []
    assert len(ctx.notes) == 1
