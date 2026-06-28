#!/usr/bin/env python3
"""Create an enterprise pilot readiness report from a trust record."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REPORT_TYPE = "agent_capsule.enterprise_pilot_readiness_report"
REPORT_VERSION = 1
ASSURANCE_MATRIX_PROFILE = "agent_capsule.enterprise_assurance_matrix.v1"
REQUIRED_ARTIFACTS = {"evidence_package", "policy_patch", "customer_report", "trace_claim", "gateway_claim"}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("%s is not valid JSON: %s" % (path, exc)) from exc
    if not isinstance(value, dict):
        raise SystemExit("%s must contain a JSON object" % path)
    return value


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def looks_like_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def artifact_kinds(record: dict[str, Any]) -> set[str]:
    artifacts = record.get("artifacts") if isinstance(record.get("artifacts"), list) else []
    return {
        str(item.get("kind"))
        for item in artifacts
        if isinstance(item, dict) and isinstance(item.get("kind"), str)
    }


def destinations(record: dict[str, Any]) -> list[dict[str, Any]]:
    value = record.get("destinations")
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def matrix_checks(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    matrix = record.get("assurance_matrix") if isinstance(record.get("assurance_matrix"), dict) else {}
    checks = matrix.get("checks") if isinstance(matrix.get("checks"), dict) else {}
    return {
        key: value
        for key, value in checks.items()
        if isinstance(key, str) and isinstance(value, dict)
    }


def add_gate(
    gates: list[dict[str, Any]],
    *,
    gate_id: str,
    title: str,
    ok: bool,
    severity: str,
    status: str | None = None,
    evidence: list[str] | None = None,
    action: str = "",
) -> None:
    gates.append({
        "id": gate_id,
        "title": title,
        "status": status or ("pass" if ok else "fail"),
        "ok": bool(ok),
        "severity": severity,
        "evidence": evidence or [],
        "action": action,
    })


def create_report(record: dict[str, Any], record_path: Path) -> dict[str, Any]:
    subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
    claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
    manifest = record.get("agent_manifest") if isinstance(record.get("agent_manifest"), dict) else {}
    assurance_matrix = record.get("assurance_matrix") if isinstance(record.get("assurance_matrix"), dict) else {}
    checks = matrix_checks(record)
    external = assurance_matrix.get("external_certification") if isinstance(assurance_matrix.get("external_certification"), dict) else {}

    found_artifacts = artifact_kinds(record)
    missing_artifacts = sorted(REQUIRED_ARTIFACTS - found_artifacts)
    observed_destinations = destinations(record)
    undeclared_high_risk = [
        item
        for item in observed_destinations
        if item.get("declared_in_policy") is False and str(item.get("egress_risk") or "").lower() == "high"
    ]

    founder_gates: list[dict[str, Any]] = []
    enterprise_gates: list[dict[str, Any]] = []
    certification_gates: list[dict[str, Any]] = []

    add_gate(
        founder_gates,
        gate_id="real_customer_agent",
        title="Real customer-agent run",
        ok=subject.get("execution_mode") == "real_agent" and subject.get("evaluation_path") == "customer_real_agent",
        severity="blocker",
        evidence=["subject.execution_mode", "subject.evaluation_path"],
        action="Run `bash scripts/start-local-review.sh -- <real-agent-command>` against the evaluator's own instrumented agent.",
    )
    add_gate(
        founder_gates,
        gate_id="safe_metadata_only",
        title="Plaintext excluded from review",
        ok=claims.get("plaintext_payloads_included") is False and claims.get("safe_metadata_only") is True,
        severity="blocker",
        evidence=["claims.plaintext_payloads_included=false", "claims.safe_metadata_only=true"],
        action="Regenerate evidence through the local review service; do not share raw trace payload sidecars.",
    )
    add_gate(
        founder_gates,
        gate_id="required_artifacts",
        title="Same-session evidence artifacts",
        ok=not missing_artifacts,
        severity="blocker",
        evidence=sorted(found_artifacts),
        action="Generate evidence, customer report, TRACE claim, gateway claim, and trust record from the same review session.",
    )
    add_gate(
        founder_gates,
        gate_id="trace_and_gateway_claims",
        title="TRACE-style and gateway-style claims",
        ok=claims.get("trace_claim_profile") == "agent_capsule.trace_claim.v1"
        and claims.get("gateway_claim_profile") == "agent_capsule.gateway_claim.v1"
        and looks_like_sha256(claims.get("trace_claim_sha256"))
        and looks_like_sha256(claims.get("gateway_claim_sha256")),
        severity="blocker",
        evidence=["claims.trace_claim_profile", "claims.gateway_claim_profile", "claims.*_claim_sha256"],
        action="Complete the evidence package from the console or run `scripts/verify-real-agent-review.sh`.",
    )
    add_gate(
        founder_gates,
        gate_id="software_policy_hooks",
        title="Software-local policy enforcement proof",
        ok=(checks.get("tool_policy_enforcement") or {}).get("status") == "software_local_policy_hooks"
        and claims.get("policy_patch_verified") is True
        and bool(claims.get("ci_command")),
        severity="blocker",
        evidence=["assurance_matrix.checks.tool_policy_enforcement", "claims.policy_patch_verified", "claims.ci_command"],
        action="Generate and hash-verify a policy patch and run the CI command shown in the customer report.",
    )
    add_gate(
        founder_gates,
        gate_id="jwt_review_access",
        title="JWT-scoped local review access",
        ok=(checks.get("auth_posture") or {}).get("status") == "localhost_jwt_hs256",
        severity="required",
        evidence=["assurance_matrix.checks.auth_posture.status"],
        action="Start reviews through `start-local-review.sh` so the browser receives a short-lived localhost JWT.",
    )

    manifest_ready = (
        manifest.get("configured") is True
        and looks_like_sha256(manifest.get("manifest_hash"))
        and manifest.get("validation_status") == "valid"
        and manifest.get("signature_present") is True
    )
    add_gate(
        enterprise_gates,
        gate_id="signed_agent_manifest",
        title="Signed agent manifest bound",
        ok=manifest_ready,
        severity="required",
        evidence=["agent_manifest.manifest_hash", "agent_manifest.validation_status", "agent_manifest.signature_present"],
        action="Run `capsule build`, then start review with `AGENT_CAPSULE_MANIFEST=.agent-capsule/manifests/capsule-manifest.json`.",
    )
    add_gate(
        enterprise_gates,
        gate_id="supply_chain_provenance",
        title="Supply-chain provenance",
        ok=(checks.get("supply_chain_provenance") or {}).get("status") == "signed_manifest_bound",
        severity="required",
        evidence=[
            "container_digest",
            "policy_hash",
            "dependency_hash_count",
            "sbom_hash_count",
            "aibom_hash_count",
            "cbom_hash_count",
            "slsa_provenance_hash",
            "slsa_level",
            "transparency_log_anchor_count",
        ],
        action="Attach a signed manifest with container digest, policy hash, dependency hashes, SBOM/AIBOM/CBOM hashes, SLSA provenance pointer, and transparency anchor pointer before enterprise pilot claims.",
    )
    add_gate(
        enterprise_gates,
        gate_id="model_configuration",
        title="Model configuration bound",
        ok=(checks.get("model_configuration") or {}).get("status") == "manifest_bound",
        severity="required",
        evidence=["agent_manifest.model_configuration_present"],
        action="Include provider/model identifier, routing, and safety-relevant model settings in the signed manifest.",
    )
    add_gate(
        enterprise_gates,
        gate_id="prompt_tool_inventory",
        title="Prompt and tool inventory bound",
        ok=(checks.get("prompt_tool_inventory") or {}).get("status") == "manifest_bound",
        severity="required",
        evidence=["agent_manifest.prompt_template_hash_count", "agent_manifest.tool_definition_count"],
        action="Hash prompt templates and tool definitions into the signed manifest.",
    )
    add_gate(
        enterprise_gates,
        gate_id="retrieval_corpus_inventory",
        title="Retrieval corpus inventory bound",
        ok=(checks.get("retrieval_corpus_inventory") or {}).get("status") == "manifest_bound",
        severity="required",
        evidence=["agent_manifest.retrieval_corpus_hash_count"],
        action="Hash retrieval corpus manifests, vector index build receipts, or RAG source inventories into the signed manifest.",
    )
    add_gate(
        enterprise_gates,
        gate_id="memory_baseline_inventory",
        title="Memory baseline inventory bound",
        ok=(checks.get("memory_baseline_inventory") or {}).get("status") == "manifest_bound",
        severity="required",
        evidence=["agent_manifest.memory_baseline_hash_count"],
        action="Hash approved memory baselines, memory policies, or state snapshots into the signed manifest.",
    )
    add_gate(
        enterprise_gates,
        gate_id="delegation_chain_inventory",
        title="Delegation chain inventory bound",
        ok=(checks.get("delegation_chain_inventory") or {}).get("status") in {"manifest_bound", "not_configured"},
        severity="conditional",
        status=(checks.get("delegation_chain_inventory") or {}).get("status") or "missing",
        evidence=["agent_manifest.delegation_chain_hash_count"],
        action="If this agent delegates to other agents, hash the signed delegation-chain artifacts into the manifest.",
    )
    add_gate(
        enterprise_gates,
        gate_id="hitl_policy_inventory",
        title="HITL approval policy inventory bound",
        ok=(checks.get("hitl_policy_inventory") or {}).get("status") == "manifest_bound",
        severity="required",
        evidence=["agent_manifest.hitl_approval_policy_hash_count"],
        action="Hash human-approval runbooks or approval-policy artifacts into the signed manifest.",
    )
    add_gate(
        enterprise_gates,
        gate_id="declared_high_risk_destinations",
        title="High-risk destinations declared in policy",
        ok=not undeclared_high_risk,
        severity="required",
        evidence=[str(item.get("id") or item.get("domain") or "unknown") for item in undeclared_high_risk],
        action="Commit the generated policy patch or declare every observed high-risk destination before enterprise pilot handoff.",
    )
    add_gate(
        enterprise_gates,
        gate_id="hitl_controls",
        title="Human approval controls",
        ok=(checks.get("hitl_approval_controls") or {}).get("status") == "policy_response_bound",
        severity="required",
        evidence=["policy_patch.selected_action", "gateway_claim.decisions.selected_action"],
        action="Use the policy response step to bind the chosen HITL/redaction/blocking control into the trust record.",
    )
    add_gate(
        enterprise_gates,
        gate_id="a2a_delegation",
        title="A2A delegation evidence",
        ok=(checks.get("a2a_delegation") or {}).get("status") in {"not_observed", "signed_delegation_bound"},
        severity="conditional",
        status=(checks.get("a2a_delegation") or {}).get("status") or "missing",
        evidence=["assurance_matrix.checks.a2a_delegation.status"],
        action="If this agent delegates to another agent, attach a signed A2A delegation transcript bound to the run.",
    )
    add_gate(
        enterprise_gates,
        gate_id="workload_identity",
        title="Workload identity evidence",
        ok=(checks.get("workload_identity") or {}).get("status") in {"localhost_jwt_subject", "external_identity_bound"},
        severity="pilot-ok-hosted-upgrade",
        status=(checks.get("workload_identity") or {}).get("status") or "missing",
        evidence=["assurance.local_jwt_auth", "signature.key_id", "subject.run_id"],
        action="For hosted enterprise deployment, bind workload identity from the deployment platform or IdP.",
    )

    add_gate(
        certification_gates,
        gate_id="external_trace_certification",
        title="External TRACE certification",
        ok=external.get("trace_certified") is True,
        severity="external",
        status="certified" if external.get("trace_certified") is True else "not_certified",
        evidence=["assurance_matrix.external_certification.trace_certified"],
        action="Attach third-party TRACE certification evidence before claiming TRACE certification.",
    )
    add_gate(
        certification_gates,
        gate_id="external_cmcp_certification",
        title="External cMCP gateway certification",
        ok=external.get("cmcp_certified") is True,
        severity="external",
        status="certified" if external.get("cmcp_certified") is True else "not_certified",
        evidence=["assurance_matrix.external_certification.cmcp_certified"],
        action="Attach cMCP gateway certification evidence before claiming protocol-level gateway certification.",
    )
    add_gate(
        certification_gates,
        gate_id="hardware_attestation",
        title="Hardware-backed runtime attestation",
        ok=external.get("hardware_attested") is True,
        severity="external",
        status="attested" if external.get("hardware_attested") is True else "not_attested",
        evidence=["assurance_matrix.external_certification.hardware_attested"],
        action="Attach TEE or hardware attestation evidence before claiming confidential-computing assurance.",
    )

    founder_ready = all(item["ok"] for item in founder_gates if item["severity"] in {"blocker", "required"})
    enterprise_required_ready = all(item["ok"] for item in enterprise_gates if item["severity"] == "required")
    external_ready = all(item["ok"] for item in certification_gates)
    if not founder_ready:
        overall_status = "not_ready"
    elif enterprise_required_ready:
        overall_status = "enterprise_pilot_ready"
    else:
        overall_status = "single_run_customer_review_ready_enterprise_gaps"

    required_actions = [
        item["action"]
        for item in founder_gates + enterprise_gates
        if not item["ok"] and item["severity"] in {"blocker", "required"}
    ]
    optional_actions = [
        item["action"]
        for item in enterprise_gates + certification_gates
        if not item["ok"] and item["severity"] not in {"blocker", "required"}
    ]

    return {
        "report_type": REPORT_TYPE,
        "report_version": REPORT_VERSION,
        "generated_at": now_iso(),
        "trust_record_path": record_path.as_posix(),
        "trust_record_sha256": record.get("record_sha256") or record.get("sha256"),
        "package_id": record.get("package_id"),
        "subject": subject,
        "overall_status": overall_status,
        "lanes": {
            "founder_local_review": "ready" if founder_ready else "not_ready",
            "enterprise_pilot": "ready" if enterprise_required_ready and founder_ready else "needs_enterprise_attachments",
            "external_certification": "certified" if external_ready else "not_certified",
        },
        "counts": {
            "founder_gates_passed": sum(1 for item in founder_gates if item["ok"]),
            "founder_gates_total": len(founder_gates),
            "enterprise_required_passed": sum(1 for item in enterprise_gates if item["ok"] and item["severity"] == "required"),
            "enterprise_required_total": sum(1 for item in enterprise_gates if item["severity"] == "required"),
            "external_certifications_passed": sum(1 for item in certification_gates if item["ok"]),
            "external_certifications_total": len(certification_gates),
        },
        "gates": {
            "founder_local_review": founder_gates,
            "enterprise_pilot": enterprise_gates,
            "external_certification": certification_gates,
        },
        "required_actions": required_actions,
        "optional_actions": optional_actions,
        "non_claims": [
            "No third-party AgentTrust acceptance is claimed.",
            "No external TRACE certification is claimed unless certification evidence is attached.",
            "No external cMCP certification is claimed unless certification evidence is attached.",
            "No hardware-backed TEE attestation is claimed unless attestation evidence is attached.",
        ],
    }


def render_markdown(report: dict[str, Any]) -> str:
    subject = report.get("subject") if isinstance(report.get("subject"), dict) else {}
    lines = [
        "# Enterprise Pilot Readiness Report",
        "",
        "Status: `%s`" % report.get("overall_status"),
        "Agent: `%s`" % (subject.get("agent_name") or "unknown"),
        "Run: `%s`" % (subject.get("run_id") or "unknown"),
        "Trust record: `%s`" % report.get("trust_record_path"),
        "",
        "## Lanes",
        "",
    ]
    for lane, status in (report.get("lanes") or {}).items():
        lines.append("- `%s`: `%s`" % (lane, status))
    lines.extend(["", "## Required Actions", ""])
    required = report.get("required_actions") or []
    if required:
        lines.extend("- %s" % action for action in required)
    else:
        lines.append("- None.")
    lines.extend(["", "## Gate Summary", ""])
    gates = report.get("gates") if isinstance(report.get("gates"), dict) else {}
    for group_name in ("founder_local_review", "enterprise_pilot", "external_certification"):
        lines.append("### %s" % group_name.replace("_", " ").title())
        for gate in gates.get(group_name, []):
            mark = "pass" if gate.get("ok") else "fail"
            lines.append("- `%s` %s: %s" % (mark, gate.get("id"), gate.get("title")))
        lines.append("")
    lines.extend(["## Non-Claims", ""])
    lines.extend("- %s" % item for item in report.get("non_claims", []))
    return "\n".join(lines).rstrip() + "\n"


def default_output_path(record_path: Path, output_dir: Path, markdown: bool) -> Path:
    stem = record_path.name.replace(".enterprise-trust-record.json", "")
    suffix = ".enterprise-pilot-readiness.md" if markdown else ".enterprise-pilot-readiness.json"
    return output_dir / ("%s%s" % (stem, suffix))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create an enterprise pilot readiness report from a trust record.")
    parser.add_argument("trust_record", help="Enterprise trust record JSON.")
    parser.add_argument("--output", help="Output path. Defaults beside the trust record.")
    parser.add_argument("--markdown", action="store_true", help="Write markdown instead of JSON.")
    parser.add_argument("--json", action="store_true", help="Print a JSON command result.")
    args = parser.parse_args(argv)

    record_path = Path(args.trust_record)
    record = load_json(record_path)
    report = create_report(record, record_path)
    output = Path(args.output) if args.output else default_output_path(record_path, record_path.parent, args.markdown)
    output.parent.mkdir(parents=True, exist_ok=True)
    if args.markdown:
        output.write_text(render_markdown(report), encoding="utf-8")
    else:
        write_json(output, report)

    if args.json:
        print(json.dumps({
            "ok": True,
            "output": output.as_posix(),
            "overall_status": report["overall_status"],
            "lanes": report["lanes"],
            "required_action_count": len(report["required_actions"]),
        }, indent=2, sort_keys=True))
    else:
        print("Enterprise pilot readiness report created.")
        print("Output: %s" % output)
        print("Status: %s" % report["overall_status"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
