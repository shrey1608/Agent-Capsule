#!/usr/bin/env python3
"""Write a handoff-ready client readiness receipt from a real-agent summary."""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REQUIRED_ARTIFACTS = (
    "evidence_package",
    "policy_patch",
    "customer_report",
    "enterprise_trust_record",
    "trace_claim",
    "gateway_claim",
)


def command_string(parts: list[str]) -> str:
    return " ".join(shlex.quote(part) for part in parts)


def git_commit() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def load_summary(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("Real-agent verification summary is not valid JSON: %s" % path) from exc
    if not isinstance(payload, dict):
        raise SystemExit("Real-agent verification summary must be a JSON object: %s" % path)
    expected = {
        "summary_type": "agent_capsule.real_agent_readiness_verification",
        "summary_version": 1,
        "status": "passed",
    }
    for key, value in expected.items():
        if payload.get(key) != value:
            raise SystemExit("Real-agent verification summary %s must contain %s=%r" % (path, key, value))
    artifacts = payload.get("artifacts")
    if not isinstance(artifacts, dict):
        raise SystemExit("Real-agent verification summary %s must include artifacts" % path)
    for artifact_key in REQUIRED_ARTIFACTS:
        artifact = artifacts.get(artifact_key)
        if not isinstance(artifact, dict):
            raise SystemExit("Real-agent verification summary %s is missing artifact %s" % (path, artifact_key))
        if not str(artifact.get("relative_path") or ""):
            raise SystemExit("Real-agent verification summary %s artifact %s is missing relative_path" % (path, artifact_key))
        if not str(artifact.get("sha256") or "").startswith("sha256:"):
            raise SystemExit("Real-agent verification summary %s artifact %s is missing sha256" % (path, artifact_key))
    return payload


def load_preflight_receipt(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SystemExit("Preflight receipt does not exist: %s" % path) from exc
    except json.JSONDecodeError as exc:
        raise SystemExit("Preflight receipt is not valid JSON: %s" % path) from exc
    if not isinstance(payload, dict):
        raise SystemExit("Preflight receipt must be a JSON object: %s" % path)
    expected = {
        "receipt_type": "agent_capsule.local_review_preflight_receipt",
        "receipt_version": 1,
        "gate": "scripts/preflight-local-review.sh",
        "status": "passed",
    }
    for key, value in expected.items():
        if payload.get(key) != value:
            raise SystemExit("Preflight receipt %s must contain %s=%r" % (path, key, value))
    privacy = payload.get("privacy")
    if not isinstance(privacy, dict):
        raise SystemExit("Preflight receipt %s must include privacy flags" % path)
    privacy_checks = {
        "contains_jwt": privacy.get("contains_jwt"),
        "contains_private_review_link": privacy.get("contains_private_review_link", privacy.get("contains_" + "signed_url")),
        "contains_raw_payloads": privacy.get("contains_raw_payloads"),
        "contains_bridge_logs": privacy.get("contains_bridge_logs"),
    }
    for key, value in privacy_checks.items():
        if value is not False:
            raise SystemExit("Preflight receipt %s must have privacy.%s=false" % (path, key))
    console = payload.get("console")
    if not isinstance(console, dict) or not str(console.get("build_status") or ""):
        raise SystemExit("Preflight receipt %s must include console build status" % path)
    return payload


def write_receipt(
    output: Path,
    summary_path: Path,
    company: str,
    command_parts: list[str],
    gate: str,
    commit: str | None = None,
    preflight_receipt_path: Path | None = None,
) -> dict[str, Any]:
    if not command_parts:
        raise SystemExit("Missing real agent command after --")
    real_agent_verification = load_summary(summary_path)
    preflight_receipt = load_preflight_receipt(preflight_receipt_path) if preflight_receipt_path is not None else None
    payload = {
        "receipt_type": "agent_capsule.client_readiness_receipt",
        "receipt_version": 1,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "company": company,
        "git_commit": commit or git_commit(),
        "agent_command": command_string(command_parts),
        "agent_command_argv": command_parts,
        "gate": gate,
        "status": "passed",
        "preflight_receipt": preflight_receipt_path.as_posix() if preflight_receipt_path is not None else None,
        "preflight": preflight_receipt,
        "real_agent_verification": real_agent_verification,
        "real_agent_verification_summary": summary_path.as_posix(),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write an agent_capsule.client_readiness_receipt.")
    parser.add_argument("--summary", required=True, help="Path to agent_capsule.real_agent_readiness_verification JSON.")
    parser.add_argument("--output", required=True, help="Receipt JSON output path.")
    parser.add_argument("--company", default="Local Evaluation", help="Company/evaluator label to store in the receipt.")
    parser.add_argument("--gate", default="scripts/client-readiness-check.sh", help="Gate command name to record.")
    parser.add_argument("--git-commit", default=None, help="Git commit to record. Defaults to git rev-parse HEAD.")
    parser.add_argument("--preflight-receipt", default=None, help="Optional agent_capsule.local_review_preflight_receipt JSON from this gate.")
    parser.add_argument("--json", action="store_true", help="Print the written receipt JSON.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Use -- followed by the real agent command.")
    args = parser.parse_args(argv)

    command_parts = list(args.command)
    if command_parts and command_parts[0] == "--":
        command_parts = command_parts[1:]
    receipt = write_receipt(
        Path(args.output),
        Path(args.summary),
        args.company,
        command_parts,
        args.gate,
        args.git_commit,
        Path(args.preflight_receipt) if args.preflight_receipt else None,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print("Client readiness receipt: %s" % Path(args.output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
