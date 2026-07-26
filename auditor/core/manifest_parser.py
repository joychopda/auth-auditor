"""Best-effort extraction of declared transport/auth metadata from a server's
manifest files (package.json, pyproject.toml, a mcp.json-style config).

This is metadata only — it tells us what the project *claims* about itself
(declared transport, declared auth deps like `authlib`/`pyjwt`/`oauthlib`).
The guard engine is what verifies whether that claim is actually enforced in
code. Treat a mismatch (manifest lists an OAuth dependency, guard_engine
finds zero enforcement) as itself a signal — see
``checks/static/weak_auth_scheme.py``.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

_AUTH_LIBRARY_HINTS = {
    "authlib",
    "pyjwt",
    "python-jose",
    "oauthlib",
    "requests-oauthlib",
    "fastapi-users",
    "django-oauth-toolkit",
    "passport",
    "jsonwebtoken",
    "express-jwt",
    "next-auth",
}

_TRANSPORT_HINTS = {
    "stdio": ("stdio", "subprocess"),
    "http": ("streamablehttp", "streamable_http", "http"),
    "sse": ("sse",),
}


@dataclass
class ManifestInfo:
    package_name: str = ""
    version: str = ""
    declared_transport: str = ""  # "stdio" | "http" | "sse" | "" (unknown)
    declared_auth_libs: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    source_files: list[str] = field(default_factory=list)


def parse_directory(root: str) -> ManifestInfo:
    """Best-effort merge across whichever manifest files exist at ``root``."""
    info = ManifestInfo()

    pkg_json = os.path.join(root, "package.json")
    if os.path.isfile(pkg_json):
        _merge_package_json(pkg_json, info)

    pyproject = os.path.join(root, "pyproject.toml")
    if os.path.isfile(pyproject):
        _merge_pyproject(pyproject, info)

    for name in ("mcp.json", "mcp_server.json", ".mcp.json"):
        path = os.path.join(root, name)
        if os.path.isfile(path):
            _merge_mcp_config(path, info)

    if not info.declared_transport:
        info.declared_transport = _guess_transport_from_source(root)

    return info


def _merge_package_json(path: str, info: ManifestInfo) -> None:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return
    info.source_files.append(path)
    info.package_name = info.package_name or data.get("name", "")
    info.version = info.version or data.get("version", "")
    deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
    info.dependencies.extend(deps.keys())
    info.declared_auth_libs.extend(d for d in deps if d.lower() in _AUTH_LIBRARY_HINTS)


def _merge_pyproject(path: str, info: ManifestInfo) -> None:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return
    info.source_files.append(path)
    name_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', text)
    if name_m and not info.package_name:
        info.package_name = name_m.group(1)
    version_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    if version_m and not info.version:
        info.version = version_m.group(1)
    deps = re.findall(r'"([A-Za-z0-9_\-\.]+)(?:[><=~! ].*)?"', text)
    info.dependencies.extend(deps)
    info.declared_auth_libs.extend(d for d in deps if d.lower() in _AUTH_LIBRARY_HINTS)


def _merge_mcp_config(path: str, info: ManifestInfo) -> None:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return
    info.source_files.append(path)
    transport = str(data.get("transport", "")).lower()
    for kind, hints in _TRANSPORT_HINTS.items():
        if any(h in transport for h in hints):
            info.declared_transport = kind
            break


def _guess_transport_from_source(root: str) -> str:
    """Cheap fallback: grep for transport class names across source files
    rather than leaving declared_transport blank, since most MCP servers
    don't ship a dedicated manifest field for this."""
    hits: dict[str, int] = {}
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            if not fn.endswith((".py", ".ts", ".js")):
                continue
            full = os.path.join(dirpath, fn)
            try:
                with open(full, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read().lower()
            except OSError:
                continue
            for kind, hints in _TRANSPORT_HINTS.items():
                if any(h in text for h in hints):
                    hits[kind] = hits.get(kind, 0) + 1
    if not hits:
        return ""
    return max(hits, key=lambda k: hits[k])
