#!/usr/bin/env python3
"""Create committed policy and signed manifest inputs for enterprise pilot checks."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
PROFILE = "agent_capsule.enterprise_pilot_assets.v1"
HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or "agent"


def parse_destination(value: str) -> dict[str, str]:
    parts = value.split(":")
    if len(parts) != 4:
        raise argparse.ArgumentTypeError("destination must use ID:TYPE:DOMAIN:RISK")
    destination_id, destination_type, domain, risk = parts
    if not destination_id or not destination_type or not domain or not risk:
        raise argparse.ArgumentTypeError("destination fields must be non-empty")
    return {
        "id": destination_id,
        "type": destination_type,
        "domain": domain,
        "risk": risk,
    }


def parse_named_csv(values: list[str]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for value in values:
        if "=" not in value:
            raise SystemExit("data-class mapping must use DESTINATION_ID=class_a,class_b: %s" % value)
        destination_id, csv = value.split("=", 1)
        classes = [item.strip() for item in csv.split(",") if item.strip()]
        result.setdefault(destination_id.strip(), []).extend(classes)
    return {key: sorted(set(items)) for key, items in result.items()}


def yaml_scalar(value: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_.:/@+-]+", value):
        return value
    return json.dumps(value)


def yaml_list(items: list[str], indent: int = 6) -> list[str]:
    prefix = " " * indent
    if not items:
        return []
    return [prefix + "- " + yaml_scalar(item) for item in items]


def yaml_list_field(name: str, items: list[str], indent: int = 4) -> list[str]:
    prefix = " " * indent
    if not items:
        return [prefix + "%s: []" % name]
    return [prefix + "%s:" % name, *yaml_list(items, indent=indent + 2)]


def write_policy(
    path: Path,
    *,
    agent_name: str,
    owner: str,
    destinations: list[dict[str, str]],
    allowed_data: dict[str, list[str]],
    redact_data: dict[str, list[str]],
    approval_data: dict[str, list[str]],
) -> None:
    lines = [
        "version: 1",
        "agent:",
        "  name: %s" % yaml_scalar(agent_name),
        "  owner: %s" % yaml_scalar(owner),
        "",
        "destinations:",
    ]
    for destination in sorted(destinations, key=lambda item: item["id"]):
        destination_id = destination["id"]
        lines.extend([
            "  %s:" % yaml_scalar(destination_id),
            "    type: %s" % yaml_scalar(destination["type"]),
            "    domain: %s" % yaml_scalar(destination["domain"]),
            "    risk: %s" % yaml_scalar(destination["risk"]),
            *yaml_list_field("allowed_data", allowed_data.get(destination_id, []), indent=4),
            *yaml_list_field("redact", redact_data.get(destination_id, []), indent=4),
            *yaml_list_field("require_approval", approval_data.get(destination_id, []), indent=4),
        ])
    lines.extend([
        "",
        "defaults:",
        "  undeclared_high_risk_egress: block",
        "  undeclared_destination: block",
        "  secrets: block",
        "",
    ])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip() + "\n", encoding="utf-8")


def default_container_digest(agent_name: str, source_dir: Path) -> str:
    raise SystemExit(
        "--container-digest is required for enterprise pilot assets. "
        "Use the immutable container image digest that will run for the pilot."
    )


def run_capsule_build(args: argparse.Namespace, asset_dir: Path, policy_path: Path, manifest_path: Path, report_path: Path, assets: dict[str, Path]) -> None:
    env = os.environ.copy()
    extra_pythonpath = [
        str(ROOT / "cli" / "src"),
        str(ROOT / "local-api" / "src"),
        str(ROOT / "sdk-python" / "src"),
        str(ROOT / "policy-engine" / "src"),
    ]
    env["PYTHONPATH"] = os.pathsep.join(extra_pythonpath + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))

    command = [
        sys.executable,
        "-m",
        "agent_capsule_cli",
        "build",
        "--source-dir",
        str(args.source_dir),
        "--policy",
        str(policy_path),
        "--output",
        str(manifest_path),
        "--build-report",
        str(report_path),
        "--agent-name",
        args.agent_name,
        "--agent-version",
        args.agent_version,
        "--language",
        args.language,
        "--runtime-version",
        args.runtime_version,
        "--sdk-version",
        args.sdk_version,
        "--container-digest",
        args.container_digest,
        "--dependency-lockfile",
        str(assets["dependency_lockfile"]),
        "--prompt-template",
        "primary=%s" % assets["prompt_inventory"],
        "--tool-schema",
        "primary_tool:1.0.0:%s" % assets["tool_schema"],
        "--model-provider",
        args.model_provider,
        "--model",
        args.model,
        "--model-config",
        str(assets["model_config"]),
        "--retrieval-corpus",
        "retrieval_inventory=%s" % assets["retrieval_inventory"],
        "--memory-baseline",
        "memory_baseline=%s" % assets["memory_baseline"],
        "--hitl-approval-policy",
        "approval_policy=%s" % assets["hitl_policy"],
        "--sbom",
        "pilot_sbom=%s" % assets["sbom"],
        "--aibom",
        "pilot_aibom=%s" % assets["aibom"],
        "--cbom",
        "pilot_cbom=%s" % assets["cbom"],
        "--slsa-provenance",
        str(assets["slsa_provenance"]),
        "--slsa-level",
        "1",
        "--transparency-log-anchor",
        "pilot_transparency_anchor=%s" % assets["transparency_anchor"],
        "--key-id",
        args.key_id,
    ]
    if args.signing_key:
        command.extend(["--signing-key", args.signing_key])
    for value in args.required_secret:
        command.extend(["--required-secret", value])
    usage_meters = args.usage_meter or ["agent_runs:run"]
    for value in usage_meters:
        command.extend(["--usage-meter", value])

    if args.json:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        if completed.stdout:
            print(completed.stdout, file=sys.stderr, end="")
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, end="")
    else:
        subprocess.run(command, cwd=ROOT, env=env, check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent-name", required=True)
    parser.add_argument("--agent-version", default="0.1.0")
    parser.add_argument("--owner", default="platform-team")
    parser.add_argument("--source-dir", type=Path, default=ROOT)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--policy-output", type=Path)
    parser.add_argument("--manifest-output", type=Path)
    parser.add_argument("--build-report-output", type=Path)
    parser.add_argument("--language", default="python", choices=["python", "typescript", "java", "go", "rust"])
    parser.add_argument("--runtime-version", default="%s.%s.%s" % sys.version_info[:3])
    parser.add_argument("--sdk-version", default="0.1.0")
    parser.add_argument("--container-digest", help="immutable pilot container digest, sha256:<64 hex>")
    parser.add_argument("--destination", action="append", default=[], type=parse_destination, help="ID:TYPE:DOMAIN:RISK")
    parser.add_argument("--allowed-data", action="append", default=[], help="DESTINATION_ID=class_a,class_b")
    parser.add_argument("--redact-data", action="append", default=[], help="DESTINATION_ID=class_a,class_b")
    parser.add_argument("--require-approval-data", action="append", default=[], help="DESTINATION_ID=class_a,class_b")
    parser.add_argument("--model-provider", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--required-secret", action="append", default=[])
    parser.add_argument("--usage-meter", action="append", default=[])
    parser.add_argument("--signing-key")
    parser.add_argument("--key-id", default="enterprise-pilot-local")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if not args.destination:
        raise SystemExit("at least one --destination ID:TYPE:DOMAIN:RISK is required")
    if not args.container_digest:
        args.container_digest = default_container_digest(args.agent_name, args.source_dir)
    if not HASH_RE.fullmatch(args.container_digest):
        raise SystemExit("--container-digest must use sha256:<64 hex>")

    agent_slug = slugify(args.agent_name)
    output_dir = (args.output_dir or (ROOT / ".agent-capsule" / "enterprise-pilot-assets" / agent_slug)).resolve()
    policy_path = (args.policy_output or (output_dir / "agent-capsule.policy.yaml")).resolve()
    manifest_path = (args.manifest_output or (ROOT / ".agent-capsule" / "manifests" / ("%s-capsule-manifest.json" % agent_slug))).resolve()
    report_path = (args.build_report_output or manifest_path.with_suffix(".build-report.json")).resolve()
    args.source_dir = args.source_dir.resolve()

    allowed_data = parse_named_csv(args.allowed_data)
    redact_data = parse_named_csv(args.redact_data)
    approval_data = parse_named_csv(args.require_approval_data)

    assets = {
        "dependency_lockfile": output_dir / "dependency-lock.json",
        "prompt_inventory": output_dir / "prompt-inventory.md",
        "tool_schema": output_dir / "tool-schema.json",
        "model_config": output_dir / "model-config.json",
        "retrieval_inventory": output_dir / "retrieval-inventory.json",
        "memory_baseline": output_dir / "memory-baseline.json",
        "hitl_policy": output_dir / "hitl-approval-policy.md",
        "sbom": output_dir / "sbom.spdx.json",
        "aibom": output_dir / "aibom.json",
        "cbom": output_dir / "cbom.json",
        "slsa_provenance": output_dir / "slsa-provenance.json",
        "transparency_anchor": output_dir / "transparency-anchor.json",
    }

    write_policy(
        policy_path,
        agent_name=args.agent_name,
        owner=args.owner,
        destinations=args.destination,
        allowed_data=allowed_data,
        redact_data=redact_data,
        approval_data=approval_data,
    )
    write_json(assets["dependency_lockfile"], {
        "profile": PROFILE,
        "created_for": args.agent_name,
        "source_dir": args.source_dir.as_posix(),
        "dependency_inventory": "operator-reviewed source checkout or container lockfile inventory",
    })
    write_text(
        assets["prompt_inventory"],
        "Agent prompt inventory for %s.\nRaw prompt text is not included in this enterprise asset; this file is the hash-bound prompt inventory pointer reviewed for the pilot." % args.agent_name,
    )
    write_json(assets["tool_schema"], {
        "profile": PROFILE,
        "tools": [
            {
                "destination_id": item["id"],
                "type": item["type"],
                "domain": item["domain"],
                "risk": item["risk"],
            }
            for item in args.destination
        ],
    })
    write_json(assets["model_config"], {
        "profile": PROFILE,
        "provider": args.model_provider,
        "model": args.model,
        "routing": "operator-reviewed pilot configuration",
    })
    write_json(assets["retrieval_inventory"], {
        "profile": PROFILE,
        "retrieval_mode": "none_or_operator_declared",
        "note": "Hash-bound retrieval inventory for this pilot; raw corpus content is not included.",
    })
    write_json(assets["memory_baseline"], {
        "profile": PROFILE,
        "memory_mode": "no_persistent_memory_unless_declared",
        "retention": "pilot policy controlled",
    })
    write_text(
        assets["hitl_policy"],
        "Human approval policy for %s.\nHigh-risk destination updates require the policy response recorded in the evidence package before release." % args.agent_name,
    )
    write_json(assets["sbom"], {
        "SPDXID": "SPDXRef-DOCUMENT",
        "spdxVersion": "SPDX-2.3",
        "profile": PROFILE,
        "name": "%s pilot SBOM pointer" % args.agent_name,
        "documentNamespace": "https://agentcapsule.local/sbom/%s" % agent_slug,
        "creationInfo": {
            "creators": ["Tool: agent-capsule-enterprise-pilot-assets"],
        },
        "packages": [],
        "note": "Review-safe SBOM pointer. Replace with the production SBOM generated for the immutable container digest before customer release.",
    })
    write_json(assets["aibom"], {
        "profile": PROFILE,
        "agent_name": args.agent_name,
        "model_provider": args.model_provider,
        "model": args.model,
        "prompt_inventory": "prompt-inventory.md",
        "tool_inventory": "tool-schema.json",
        "retrieval_inventory": "retrieval-inventory.json",
        "memory_baseline": "memory-baseline.json",
        "note": "Review-safe AIBOM pointer. It binds inventory artifacts by hash without embedding raw prompts, corpora, payloads, or secrets.",
    })
    write_json(assets["cbom"], {
        "profile": PROFILE,
        "agent_name": args.agent_name,
        "crypto_inventory": "operator-reviewed cryptographic bill of materials pointer",
        "private_key_material_included": False,
        "secret_values_included": False,
        "note": "Review-safe CBOM pointer. Replace with a production CBOM before customer release when cryptographic inventory is required.",
    })
    write_json(assets["slsa_provenance"], {
        "profile": PROFILE,
        "builder": "agent-capsule-enterprise-pilot-assets",
        "subject": {
            "agent_name": args.agent_name,
            "container_digest": args.container_digest,
        },
        "slsa_level": 1,
        "external_attestation": False,
        "note": "Local operator provenance pointer. External SLSA attestation requires independent evidence.",
    })
    write_json(assets["transparency_anchor"], {
        "profile": PROFILE,
        "agent_name": args.agent_name,
        "anchor_type": "local_transparency_pointer",
        "external_scitt_anchored": False,
        "external_inclusion_proof_attached": False,
        "note": "Hash-bound transparency anchor pointer. External SCITT or transparency-log anchoring requires independent inclusion proof evidence.",
    })

    run_capsule_build(args, output_dir, policy_path, manifest_path, report_path, assets)

    payload = {
        "profile": PROFILE,
        "status": "created",
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "agent_name": args.agent_name,
        "policy": policy_path.as_posix(),
        "manifest": manifest_path.as_posix(),
        "build_report": report_path.as_posix(),
        "asset_dir": output_dir.as_posix(),
        "next_command": "bash scripts/enterprise-pilot-check.sh --manifest %s --policy %s -- <real-agent-command>" % (
            manifest_path.as_posix(),
            policy_path.as_posix(),
        ),
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("Enterprise pilot assets created.")
        print("Policy: %s" % policy_path)
        print("Manifest: %s" % manifest_path)
        print("Build report: %s" % report_path)
        print("Next command:")
        print(payload["next_command"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
