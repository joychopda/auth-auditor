"""Importing this package triggers registration of every static check."""

from . import (  # noqa: F401
    env_gated_auth_bypass,
    hardcoded_secret,
    missing_auth_guard,
    unscoped_key,
    weak_auth_scheme,
)
