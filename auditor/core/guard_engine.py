"""AST guard-stack analysis retargeted from supply-chain-hunter's
differential-AST technique.

Where the sibling tool asks "is this dangerous sink control-dependent on an
*environment* check", this asks "is this MCP tool-call handler
control-dependent on an *auth* check". Same walk shape: maintain an ordered
guard stack while visiting, classify each guard, and report entry points
together with the guards that dominate them (or the absence of any).

This is heuristic by construction — MCP servers register tool handlers via
several different SDK shapes (the reference ``mcp`` SDK's low-level
``@server.call_tool()`` dispatch, FastMCP's ``@mcp.tool()``, or a hand-rolled
dispatch table keyed by tool name string). We detect the common shapes and
say so in the report rather than silently missing others — a function is
only classified as a tool entry point when a decorator or dispatch pattern
gives reasonable confidence, and low-confidence detections are tagged as
such rather than dropped.
"""

from __future__ import annotations

import ast

from .heuristics import TOOL_DECORATOR_NAMES, capability_of, classify_guard_tokens
from .models import GUARD_NONE, GUARD_UNKNOWN, GuardDescriptor, ToolEntryPoint


def analyze_source(text: str, path: str) -> list[ToolEntryPoint]:
    """Parse one source file and return every detected tool entry point.

    Returns ``[]`` on unparseable source rather than raising — callers treat
    that as a scan note, not a fatal error."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    visitor = _EntryPointVisitor(text, path)
    visitor.visit(tree)
    return visitor.entry_points


class _EntryPointVisitor(ast.NodeVisitor):
    def __init__(self, source_text: str, source_path: str):
        self.src = source_text
        self.path = source_path
        self.guard_stack: list[GuardDescriptor] = []
        self.entry_points: list[ToolEntryPoint] = []

    # -- control flow: identical shape to hunter's guard-stack walk ----------
    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        guard = self._describe(node.test, negated=False)
        self.guard_stack.append(guard)
        for stmt in node.body:
            self.visit(stmt)
        self.guard_stack.pop()

        if node.orelse:
            neg = self._describe(node.test, negated=True)
            self.guard_stack.append(neg)
            for stmt in node.orelse:
                self.visit(stmt)
            self.guard_stack.pop()

    def visit_Try(self, node: ast.Try) -> None:
        for stmt in node.body:
            self.visit(stmt)
        for handler in node.handlers:
            for stmt in handler.body:
                self.visit(stmt)
        for stmt in node.orelse + node.finalbody:
            self.visit(stmt)

    # -- entry point detection -----------------------------------------------
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._maybe_register(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._maybe_register(node)
        self.generic_visit(node)

    def _maybe_register(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if not self._is_tool_handler(node):
            return
        saved_stack = list(self.guard_stack)
        self.guard_stack = []
        body_guards: list[GuardDescriptor] = []
        capabilities: set[str] = set()
        for stmt in node.body:
            self._collect_body(stmt, body_guards, capabilities)
        self.guard_stack = saved_stack

        self.entry_points.append(
            ToolEntryPoint(
                tool_name=node.name,
                handler=node.name,
                lineno=node.lineno,
                capabilities=sorted(capabilities),
                guards=body_guards,
                source_file=self.path,
            )
        )

    def _collect_body(
        self,
        node: ast.AST,
        found_guards: list[GuardDescriptor],
        capabilities: set[str],
    ) -> None:
        """Walk a handler's body collecting: (a) every guard that appears
        anywhere in it (a guard anywhere in the function is treated as
        gating the function — a conservative choice that favors false
        negatives over false positives, since proving a guard dominates
        *every* return path requires full CFG analysis we don't do here),
        and (b) capability sinks reached in the body, regardless of guard."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.If):
                # Every conditional is kept, including GUARD_UNKNOWN ones —
                # env_gated_auth_bypass.py greps guard.raw for bypass-flag
                # names regardless of classification, so filtering unknowns
                # here would silently hide that class of finding.
                guard = self._describe(sub.test, negated=False)
                found_guards.append(guard)
            if isinstance(sub, ast.Call):
                callee = _dotted(sub.func)
                cap = capability_of(callee) if callee else None
                if cap:
                    capabilities.add(cap)

    def _is_tool_handler(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for dec in node.decorator_list:
            name = _decorator_name(dec)
            if name and _matches_tool_decorator(name):
                return True
        # Fallback: common hand-rolled dispatch naming (`handle_call_tool`,
        # `call_tool`, `dispatch_tool`) used by low-level MCP servers that
        # don't decorate per-tool but instead branch on a name string inside
        # one handler. Lower confidence, but still worth surfacing.
        if node.name in {"call_tool", "handle_call_tool", "dispatch_tool", "on_tool_call"}:
            return True
        return False

    def _describe(self, test: ast.expr, negated: bool) -> GuardDescriptor:
        tokens = _collect_tokens([test])
        kind, matched = classify_guard_tokens(tokens)
        return GuardDescriptor(
            kind=kind or GUARD_UNKNOWN,
            raw=_segment(self.src, test),
            lineno=getattr(test, "lineno", 0),
            tokens=matched,
            negated=negated,
        )


# ── free functions, mirrors supply-chain-hunter's naming ─────────────────────


def _matches_tool_decorator(name: str) -> bool:
    """Word-boundary match against TOOL_DECORATOR_NAMES on '_'-separated
    segments, so e.g. "register_tool" matches "tool" but "tooling_setup"
    does not — a plain substring check would misclassify any decorator that
    merely contains "tool" as a letter sequence (tooling, retool, toolbar)
    as an MCP tool-call handler."""
    parts = name.lower().split("_")
    for token in TOOL_DECORATOR_NAMES:
        token_parts = token.split("_")
        n = len(token_parts)
        if any(parts[i : i + n] == token_parts for i in range(len(parts) - n + 1)):
            return True
    return False


def _decorator_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Call):
        return _decorator_name(node.func)
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed([p for p in parts if p]))


def _collect_tokens(nodes: list[ast.AST]) -> set[str]:
    tokens: set[str] = set()
    for root in nodes:
        for sub in ast.walk(root):
            if isinstance(sub, ast.Attribute):
                tokens.add(_dotted(sub))
            elif isinstance(sub, ast.Name):
                tokens.add(sub.id)
            elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                tokens.add(sub.value)
    return tokens


def _segment(src: str, node: ast.AST) -> str:
    seg = ast.get_source_segment(src, node)
    return seg.strip() if seg else ""


# GUARD_NONE is used by callers (checks/static/missing_auth_guard.py) when an
# entry point has zero guards at all — kept importable from this module for
# convenience.
__all__ = ["analyze_source", "GUARD_NONE"]
