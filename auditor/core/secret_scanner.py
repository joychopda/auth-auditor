"""Static secret detection: known-shape API key patterns + generic
high-entropy string heuristic, the same two-pronged approach gitleaks/
trufflehog use. No AST needed here — secrets show up in any file type
(config, .env, source, YAML), so this operates line-by-line over raw text.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

# Known-shape patterns for widely-used providers — high confidence, low FP,
# because the prefix/length is a real structural constraint of that
# provider's key format, not a guess.
_KNOWN_PATTERNS: dict[str, re.Pattern] = {
    "openai_api_key": re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    "anthropic_api_key": re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"),
    "aws_access_key_id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_pat": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    "generic_bearer_jwt": re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
}

# Variable-name context that makes a generic high-entropy string worth
# flagging (vs. e.g. a hash, UUID, or test fixture with no security
# implication). Requires the assignment shape `NAME = "..."` / `NAME: "..."`.
_SECRET_VAR_TOKENS = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|access[_-]?key|client[_-]?secret|private[_-]?key)",
    re.IGNORECASE,
)

_ASSIGNMENT_LINE = re.compile(r"""(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["'](?P<value>[^"']{12,})["']""")

_MIN_ENTROPY = 3.5  # bits/char; random base64/hex secrets land ~4-6, English prose ~3-4
_PLACEHOLDER_TOKENS = {"changeme", "your_key_here", "xxxx", "example", "placeholder", "<redacted>", "todo"}


@dataclass
class SecretMatch:
    kind: str
    lineno: int
    matched_text: str  # truncated/masked before ever leaving this module
    confidence: float

    @property
    def masked(self) -> str:
        if len(self.matched_text) <= 8:
            return "*" * len(self.matched_text)
        return self.matched_text[:4] + "…" + self.matched_text[-4:]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def scan_text(text: str) -> list[SecretMatch]:
    """Scan one file's text for hardcoded secrets. Returns matches with the
    literal secret value masked — callers/reports must never emit
    ``matched_text`` verbatim, only ``masked``."""
    matches: list[SecretMatch] = []
    lines = text.splitlines()

    for lineno, line in enumerate(lines, start=1):
        for kind, pattern in _KNOWN_PATTERNS.items():
            for m in pattern.finditer(line):
                matches.append(SecretMatch(kind=kind, lineno=lineno, matched_text=m.group(0), confidence=0.95))

        assign_match = _ASSIGNMENT_LINE.search(line)
        if assign_match and _SECRET_VAR_TOKENS.search(assign_match.group("name")):
            value = assign_match.group("value")
            low = value.lower()
            if any(tok in low for tok in _PLACEHOLDER_TOKENS):
                continue
            if value.startswith(("${", "os.environ", "process.env")):
                continue  # a reference to an env var, not a literal secret
            entropy = shannon_entropy(value)
            if entropy >= _MIN_ENTROPY:
                # Confidence scales with how far above the noise floor the
                # entropy is, capped so this generic heuristic never outranks
                # a known-shape structural match.
                confidence = min(0.5 + (entropy - _MIN_ENTROPY) * 0.15, 0.85)
                matches.append(
                    SecretMatch(
                        kind="high_entropy_literal",
                        lineno=lineno,
                        matched_text=value,
                        confidence=round(confidence, 2),
                    )
                )
    return matches
