"""Decorator plugin registry for static checks, same ``@register`` shape as
the sibling tools (mcp-stateful-fuzzer's plugins, supply-chain-hunter's
rules). Discovery happens by importing the ``checks.static`` package, whose
``__init__`` imports every submodule to trigger registration.
"""

from __future__ import annotations

_STATIC_CHECKS: dict[str, type] = {}
_LIVE_PROBES: dict[str, type] = {}


def register_static(cls: type) -> type:
    name = getattr(cls, "name", None)
    if not name:
        raise ValueError(f"{cls.__name__} must define a class-level `name`")
    _STATIC_CHECKS[name] = cls
    return cls


def register_live(cls: type) -> type:
    name = getattr(cls, "name", None)
    if not name:
        raise ValueError(f"{cls.__name__} must define a class-level `name`")
    _LIVE_PROBES[name] = cls
    return cls


def all_static_checks() -> list[type]:
    return list(_STATIC_CHECKS.values())


def all_live_probes() -> list[type]:
    return list(_LIVE_PROBES.values())


def get_live_probe(name: str) -> type | None:
    return _LIVE_PROBES.get(name)
