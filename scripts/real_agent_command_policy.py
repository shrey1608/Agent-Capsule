"""Validation rules for founder/customer real-agent commands."""

from __future__ import annotations

import re


EXACT_BLOCKED_PARTS = {
    "--example",
    "--claims-triage-example",
}


BLOCKED_SUBSTRINGS = (
    ("examples/claims-triage-python", "bundled source-checkout example"),
    ("claims-triage-python", "bundled source-checkout example"),
    ("start-source-checkout-example.sh", "source-checkout example launcher"),
    ("path/to/", "copy-paste placeholder path"),
    ("path\\to\\", "copy-paste placeholder path"),
    ("your_agent", "copy-paste placeholder agent name"),
    ("your-agent", "copy-paste placeholder agent name"),
    ("<your-agent-command>", "copy-paste placeholder command"),
    ("<real-agent-command>", "copy-paste placeholder command"),
)

BLOCKED_PATH_SEGMENTS = {
    "dev": "long-running development server marker",
    "demo": "non-customer marker",
    "demos": "non-customer marker",
    "dummy": "non-customer marker",
    "fake": "non-customer marker",
    "mock": "non-customer marker",
    "mocks": "non-customer marker",
    "sample": "non-customer marker",
    "samples": "non-customer marker",
    "fixture": "fixture marker",
    "fixtures": "fixture directory",
    "stub": "non-customer marker",
    "test": "test command marker",
    "tests": "test command marker",
    "example": "example marker",
    "examples": "example directory",
}

BLOCKED_NAME_TOKENS = {
    "dev": "long-running development server marker",
    "demo": "non-customer marker",
    "dummy": "non-customer marker",
    "fake": "non-customer marker",
    "mock": "non-customer marker",
    "sample": "non-customer marker",
    "fixture": "fixture marker",
    "stub": "non-customer marker",
    "test": "test command marker",
}


def _blocked_segment_reason(value: str) -> tuple[str, str] | None:
    for segment in re.split(r"[\\/]+", value):
        if not segment:
            continue
        bare_segment = re.sub(r"\.[a-z0-9]+$", "", segment)
        normalized_segment = bare_segment.strip().lower()
        if normalized_segment in BLOCKED_PATH_SEGMENTS:
            return BLOCKED_PATH_SEGMENTS[normalized_segment], segment
        for token in re.split(r"[\s_.-]+", normalized_segment):
            if token in BLOCKED_NAME_TOKENS:
                return BLOCKED_NAME_TOKENS[token], segment
    return None


def reject_non_real_agent_command(parts: list[str]) -> None:
    """Raise ValueError if command parts are not suitable for founder/customer review."""

    if not parts:
        raise ValueError("missing real agent command")

    for part in parts:
        normalized = part.strip().lower()
        if normalized in EXACT_BLOCKED_PARTS:
            raise ValueError("blocked marker found: %s" % part)
        for marker, reason in BLOCKED_SUBSTRINGS:
            if marker in normalized:
                raise ValueError("blocked %s: %s" % (reason, marker))
        blocked_segment = _blocked_segment_reason(normalized)
        if blocked_segment:
            reason, segment = blocked_segment
            raise ValueError("blocked %s: %s" % (reason, segment))
