"""Importing this package triggers registration of every live probe."""

from . import (  # noqa: F401
    capability_drift_probe,
    garbage_token_probe,
    scope_escalation_probe,
    token_replay_probe,
    zero_auth_probe,
)
