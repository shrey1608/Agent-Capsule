#!/usr/bin/env python3
"""Reject non-customer commands from founder handoff paths."""

from __future__ import annotations

import sys

from real_agent_command_policy import reject_non_real_agent_command


def main(argv: list[str] | None = None) -> int:
    command = list(sys.argv[1:] if argv is None else argv)
    if command and command[0] in {"-h", "--help"}:
        print("Usage: scripts/check-real-agent-command.py -- <real-agent-command>")
        return 0
    if command and command[0] == "--":
        command = command[1:]
    try:
        reject_non_real_agent_command(command)
    except ValueError as exc:
        print("requires a real agent command", file=sys.stderr)
        print("Blocked non-customer command marker: %s" % exc, file=sys.stderr)
        print("For source-checkout developer validation, run scripts/start-source-checkout-example.sh.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
