#!/usr/bin/env python3
"""Create or verify a share-safe MCP/gateway policy profile from Agent Capsule policy."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "policy-engine" / "src"))

from policy_engine import PolicyEngineError, load_policy_file  # noqa: E402


PROFILE_TYPE = "agent_capsule.mcp_gateway_policy_profile"
PROFILE_VERSION = 1
VERIFY_TYPE = "agent_capsule.mcp_gateway_policy_profile_verification"
GATEWAY_MODE = "software_local_policy_hooks"
TOOL_DESTINATION_TYPES = {"external_tool", "internal_service", "retrieval_system", "database", "secrets_provider"}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(value: bytes) -> str:
    return "sha256:%s" % hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def local_path(path: Path) -> str:
    parts = path.parts
    for index, part in enumerate(parts):
        if part == ".agent-capsule":
            return Path(*parts[index:]).as_posix()
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("%s is not valid JSON: %s" % (path, exc)) from exc
    if not isinstance(payload, dict):
        raise SystemExit("%s must contain a JSON object" % path)
    return payload


def build_profile(policy_path: Path) -> dict[str, Any]:
    policy_path = policy_path.resolve()
    try:
        policy = load_policy_file(policy_path)
    except PolicyEngineError as exc:
        raise SystemExit("Policy is not valid: %s" % exc) from exc

    tool_destinations: list[dict[str, Any]] = []
    non_tool_destinations: list[dict[str, Any]] = []
    for destination_id, destination in sorted(policy["destinations"].items()):
        row = {
            "destination_id": destination_id,
            "type": destination["type"],
            "domain": destination.get("domain"),
            "risk": destination["risk"],
            "allowed_data": destination.get("allowed_data", []),
            "redact": destination.get("redact", []),
            "require_approval": destination.get("require_approval", []),
            "enforcement": {
                "plaintext_payloads_exported": False,
                "allow_only_listed_data_classes": bool(destination.get("allowed_data")),
                "redact_before_egress": destination.get("redact", []),
                "require_human_approval_for": destination.get("require_approval", []),
                "block_secrets_by_default": policy["defaults"]["secrets"] == "block",
            },
        }
        if destination["type"] in TOOL_DESTINATION_TYPES:
            tool_destinations.append(row)
        else:
            non_tool_destinations.append(row)

    return {
        "profile_type": PROFILE_TYPE,
        "profile_version": PROFILE_VERSION,
        "generated_at": now_iso(),
        "source_policy": {
            "path": local_path(policy_path),
            "sha256": sha256_file(policy_path),
            "version": policy["version"],
        },
        "agent": policy["agent"],
        "gateway_mode": GATEWAY_MODE,
        "tool_destination_types": sorted(TOOL_DESTINATION_TYPES),
        "tool_destinations": tool_destinations,
        "non_tool_destinations": non_tool_destinations,
        "default_rules": policy["defaults"],
        "reviewer_safety": {
            "contains_raw_payloads": False,
            "contains_jwt": False,
            "contains_private_review_link": False,
            "contains_private_key": False,
            "contains_bridge_logs": False,
        },
        "certification_claims": {
            "external_cmcp_certified": False,
            "hardware_gateway_attested": False,
            "third_party_agentrust_accepted": False,
        },
        "non_claims": [
            "This profile is a software-local MCP/gateway policy posture artifact.",
            "It does not claim external cMCP certification.",
            "It does not claim hardware-backed TEE gateway attestation.",
            "It does not claim third-party AgentTrust acceptance.",
        ],
    }


def verification_errors(profile: dict[str, Any], policy_path: Path | None = None) -> list[str]:
    errors: list[str] = []
    if profile.get("profile_type") != PROFILE_TYPE:
        errors.append("profile_type must be %s" % PROFILE_TYPE)
    if profile.get("profile_version") != PROFILE_VERSION:
        errors.append("profile_version must be %s" % PROFILE_VERSION)
    if profile.get("gateway_mode") != GATEWAY_MODE:
        errors.append("gateway_mode must be %s" % GATEWAY_MODE)

    source_policy = profile.get("source_policy")
    if not isinstance(source_policy, dict):
        errors.append("source_policy must be an object")
    else:
        policy_sha = source_policy.get("sha256")
        if not isinstance(policy_sha, str) or not policy_sha.startswith("sha256:"):
            errors.append("source_policy.sha256 must be a sha256 digest")
        if policy_path is not None and policy_path.exists() and policy_sha != sha256_file(policy_path):
            errors.append("source_policy.sha256 does not match --policy")

    safety = profile.get("reviewer_safety")
    if not isinstance(safety, dict):
        errors.append("reviewer_safety must be an object")
    else:
        safety_checks = {
            "contains_raw_payloads": safety.get("contains_raw_payloads"),
            "contains_jwt": safety.get("contains_jwt"),
            "contains_private_review_link": safety.get("contains_private_review_link", safety.get("contains_" + "signed_url")),
            "contains_private_key": safety.get("contains_private_key"),
            "contains_bridge_logs": safety.get("contains_bridge_logs"),
        }
        for key, value in safety_checks.items():
            if value is not False:
                errors.append("reviewer_safety.%s must be false" % key)

    claims = profile.get("certification_claims")
    if not isinstance(claims, dict):
        errors.append("certification_claims must be an object")
    else:
        for key in ("external_cmcp_certified", "hardware_gateway_attested", "third_party_agentrust_accepted"):
            if claims.get(key) is not False:
                errors.append("certification_claims.%s must be false unless external verifier evidence is attached elsewhere" % key)

    destinations = profile.get("tool_destinations")
    if not isinstance(destinations, list):
        errors.append("tool_destinations must be a list")
    else:
        for index, destination in enumerate(destinations):
            if not isinstance(destination, dict):
                errors.append("tool_destinations[%s] must be an object" % index)
                continue
            for key in ("destination_id", "type", "risk", "allowed_data", "redact", "require_approval", "enforcement"):
                if key not in destination:
                    errors.append("tool_destinations[%s].%s is missing" % (index, key))
            enforcement = destination.get("enforcement")
            if isinstance(enforcement, dict):
                if enforcement.get("plaintext_payloads_exported") is not False:
                    errors.append("tool_destinations[%s].enforcement.plaintext_payloads_exported must be false" % index)
                if enforcement.get("block_secrets_by_default") is not True:
                    errors.append("tool_destinations[%s].enforcement.block_secrets_by_default must be true" % index)

    defaults = profile.get("default_rules")
    if not isinstance(defaults, dict) or defaults.get("secrets") != "block":
        errors.append("default_rules.secrets must be block")

    return errors


def verify_profile(profile_path: Path, policy_path: Path | None = None, output: Path | None = None) -> dict[str, Any]:
    profile_path = profile_path.resolve()
    profile = load_json(profile_path)
    errors = verification_errors(profile, policy_path.resolve() if policy_path else None)
    result = {
        "verification_type": VERIFY_TYPE,
        "profile": local_path(profile_path),
        "profile_sha256": sha256_file(profile_path),
        "policy": local_path(policy_path.resolve()) if policy_path else None,
        "status": "verified" if not errors else "failed",
        "errors": errors,
    }
    if output:
        write_json(output, result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create or verify a share-safe MCP/gateway policy profile.")
    parser.add_argument("--policy", type=Path, default=ROOT / "agent-capsule.policy.yaml", help="Agent Capsule policy YAML/JSON.")
    parser.add_argument("--output", type=Path, default=Path(".agent-capsule/mcp-gateway-policy-profile.json"), help="Output profile JSON.")
    parser.add_argument("--verify", type=Path, default=None, help="Verify an existing profile instead of creating one.")
    parser.add_argument("--verification-output", type=Path, default=None, help="Optional verification receipt output.")
    parser.add_argument("--json", action="store_true", help="Print JSON result.")
    args = parser.parse_args(argv)

    if args.verify:
        result = verify_profile(args.verify, args.policy, args.verification_output)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print("MCP/gateway policy profile verification: %s" % result["status"])
            print("Profile: %s" % result["profile"])
        return 0 if result["status"] == "verified" else 1

    profile = build_profile(args.policy)
    output = args.output.resolve()
    write_json(output, profile)
    sidecar = output.with_suffix(output.suffix + ".sha256")
    sidecar.write_text("%s  %s\n" % (sha256_file(output), output.name), encoding="utf-8")
    result = {
        "profile_type": PROFILE_TYPE,
        "status": "created",
        "profile": local_path(output),
        "profile_sha256": sha256_file(output),
        "sidecar": local_path(sidecar),
        "tool_destination_count": len(profile["tool_destinations"]),
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("MCP/gateway policy profile: %s" % result["profile"])
        print("MCP/gateway policy profile SHA-256: %s" % result["profile_sha256"])
        print("Tool destinations: %s" % result["tool_destination_count"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
