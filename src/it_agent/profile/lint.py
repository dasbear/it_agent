"""Refuse to store anything that looks like a secret.

The profile is meant to be read, diffed and committed. Secrets belong in a
secrets backend; the profile holds only ``secret_ref`` pointers. This linter
runs over the raw loaded data (every string, at any depth) before anything is
written, as a backstop for free-text fields like ``note``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("GitLab token", re.compile(r"\bgl(?:pat|rt|ptt|cbt|dt|oas)-[A-Za-z0-9_-]{8,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("API key (sk-)", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("URL with credentials", re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
    (
        "credential assignment",
        re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S{4,}"),
    ),
]
_SECRET_KEY_NAMES = re.compile(r"(?i)^(password|passwd|pwd|secret|token|api_?key|private_?key)$")


def _walk(obj: Any, path: str) -> Iterator[tuple[str, str, str]]:
    """Yield (path, kind, text) for every key and string value."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            kp = f"{path}.{k}" if path else str(k)
            yield kp, "key", str(k)
            yield from _walk(v, kp)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, "value", obj


def find_secrets(data: Any) -> list[str]:
    """Human-readable findings. Never includes the suspected secret itself."""
    findings: list[str] = []
    for path, kind, text in _walk(data, ""):
        if kind == "key":
            if _SECRET_KEY_NAMES.match(text):
                findings.append(f"{path}: field named like a secret (use secret_ref)")
            continue
        for label, pattern in _VALUE_PATTERNS:
            if pattern.search(text):
                findings.append(f"{path}: looks like a {label}")
                break
    return findings
