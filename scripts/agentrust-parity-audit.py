#!/usr/bin/env python3
"""Audit AgentTrust-style trust fundamentals without claiming third-party acceptance."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
REQUIRED_RECORD_ARTIFACTS = {
    "evidence_package",
    "policy_patch",
    "customer_report",
    "trace_claim",
    "gateway_claim",
}
REQUIRED_RECORD_ALIGNMENT_KEYS = {"agent_manifest", "trace_claim", "cmcp_gateway", "trust_level"}
REQUIRED_RECORD_ASSURANCE_CHECKS = {
    "agent_identity",
    "trace_evidence",
    "tool_policy_enforcement",
    "supply_chain_provenance",
    "model_configuration",
    "prompt_tool_inventory",
    "retrieval_corpus_inventory",
    "memory_baseline_inventory",
    "delegation_chain_inventory",
    "hitl_policy_inventory",
    "a2a_delegation",
    "hitl_approval_controls",
    "workload_identity",
    "protocol_gateway_attestation",
    "runtime_attestation",
    "hardware_attestation",
    "plaintext_exclusion",
    "auth_posture",
}


@dataclass(frozen=True)
class EvidenceFile:
    path: str
    snippets: tuple[str, ...]


@dataclass(frozen=True)
class ParityCheck:
    check_id: str
    title: str
    intent: str
    evidence: tuple[EvidenceFile, ...]


CHECKS = [
    ParityCheck(
        check_id="signed_agent_manifest_binding",
        title="Signed agent manifest binding",
        intent="Bind signed manifest hash, validation status, and signature metadata into customer proof.",
        evidence=(
            EvidenceFile("local-api/src/agent_capsule_local_api/server.py", ("\"agent_manifest\"", "\"manifest_hash\"", "\"validation_status\"")),
            EvidenceFile("scripts/create-enterprise-trust-record.py", ("manifest_configured", "manifest_hash", "signature")),
            EvidenceFile("scripts/trust-record-conformance.py", ("agent_manifest_hash", "claim_manifest_hash")),
            EvidenceFile("scripts/test_trust_record_conformance.py", ("test_conformance_rejects_configured_unsigned_manifest",)),
        ),
    ),
    ParityCheck(
        check_id="agent_manifest_artifact_coverage",
        title="Agent Manifest artifact coverage",
        intent="Track AgentTrust-style manifest artifacts: identity/runtime, supply chain, SBOM, AIBOM, CBOM, SLSA provenance, transparency anchors, prompts, tools, model config, retrieval/RAG corpus, memory baseline, A2A delegation chain, HITL approvals, policy, network, secrets, meters, and signature posture.",
        evidence=(
            EvidenceFile(
                "schemas/manifest.schema.json",
                (
                    "agent_name",
                    "agent_version",
                    "runtime_version",
                    "sdk_version",
                    "container_digest",
                    "dependency_hashes",
                    "sbom_hashes",
                    "aibom_hashes",
                    "cbom_hashes",
                    "slsa_provenance_hash",
                    "slsa_level",
                    "transparency_log_anchors",
                    "prompt_template_hashes",
                    "tool_definitions",
                    "model_configuration",
                    "retrieval_corpus_hashes",
                    "memory_baseline_hashes",
                    "delegation_chain_hashes",
                    "hitl_approval_policy_hashes",
                    "policy_hash",
                    "network_destinations",
                    "required_secrets",
                    "usage_meters",
                    "signature",
                ),
            ),
            EvidenceFile(
                "scripts/create-enterprise-trust-record.py",
                (
                    "dependency_hash_count",
                    "sbom_hash_count",
                    "aibom_hash_count",
                    "cbom_hash_count",
                    "slsa_provenance_hash",
                    "slsa_level",
                    "transparency_log_anchor_count",
                    "prompt_template_hash_count",
                    "tool_definition_count",
                    "model_configuration_present",
                    "retrieval_corpus_hash_count",
                    "memory_baseline_hash_count",
                    "delegation_chain_hash_count",
                    "hitl_approval_policy_hash_count",
                    "destination_count",
                    "required_secret_names",
                    "usage_meter_names",
                    "signature_key_id",
                ),
            ),
            EvidenceFile(
                "local-api/src/agent_capsule_local_api/server.py",
                (
                    "dependency_hash_count",
                    "sbom_hash_count",
                    "aibom_hash_count",
                    "cbom_hash_count",
                    "slsa_provenance_hash",
                    "slsa_level",
                    "transparency_log_anchor_count",
                    "prompt_template_hash_count",
                    "tool_definition_count",
                    "model_configuration_present",
                    "retrieval_corpus_hash_count",
                    "memory_baseline_hash_count",
                    "delegation_chain_hash_count",
                    "hitl_approval_policy_hash_count",
                    "destination_count",
                    "required_secret_names",
                    "usage_meter_names",
                    "signature_key_id",
                ),
            ),
            EvidenceFile(
                "docs/enterprise-trust-record.md",
                (
                    "Agent Manifest Artifact Coverage",
                    "identity/runtime",
                    "supply chain",
                    "SBOM",
                    "AIBOM",
                    "CBOM",
                    "SLSA",
                    "transparency anchors",
                    "prompt template hashes",
                    "tool definitions",
                    "model configuration",
                    "retrieval/RAG corpus",
                    "memory baseline",
                    "A2A delegation chain",
                    "HITL approval policies",
                    "policy hash",
                    "network destinations",
                    "required secrets",
                    "usage meters",
                    "signature posture",
                ),
            ),
        ),
    ),
    ParityCheck(
        check_id="trace_claim_binding",
        title="TRACE-style claim binding",
        intent="Generate and verify a JWT claim that binds safe trace, privacy-map, artifact, and manifest hashes.",
        evidence=(
            EvidenceFile("local-api/src/agent_capsule_local_api/server.py", ("TRACE_CLAIM_PROFILE", "\"trace_claim\"")),
            EvidenceFile("scripts/create-enterprise-trust-record.py", ("TRACE_CLAIM_PROFILE", "trace_claim_sha256")),
            EvidenceFile("scripts/trust-record-conformance.py", ("trace_claim_profile", "trace_claim_jwt_hash")),
            EvidenceFile("scripts/verify-real-agent-review.sh", ("TRACE claim:", "TRACE claim SHA-256:")),
        ),
    ),
    ParityCheck(
        check_id="trace_tests_readiness_map",
        title="TRACE tests readiness map",
        intent="Expose a reviewer-safe module map for trace-tests readiness without claiming TRACE conformance certification.",
        evidence=(
            EvidenceFile("scripts/trust-record-conformance.py", ("agent_capsule.trace_tests_readiness.v1", "TRACE_TEST_MODULES", "TR-ENV", "TR-SIG", "TR-RTE", "TR-POL", "TR-TXN", "TR-ANC", "TR-SCA", "external_trace_tests_passed")),
            EvidenceFile("scripts/test_trust_record_conformance.py", ("agent_capsule.trace_tests_readiness.v1", "TR-ENV", "TR-SIG", "TR-RTE", "TR-POL", "TR-TXN", "TR-ANC", "TR-SCA")),
            EvidenceFile("docs/enterprise-trust-record.md", ("agent_capsule.trace_tests_readiness.v1", "readiness map, not a TRACE conformance certificate", "TR-ENV", "TR-SCA")),
            EvidenceFile("README.md", ("agent_capsule.trace_tests_readiness.v1", "readiness map, not a TRACE conformance certificate", "TR-ENV", "TR-SCA")),
        ),
    ),
    ParityCheck(
        check_id="cmcp_gateway_claim_binding",
        title="cMCP/Gateway-style claim binding",
        intent="Generate and verify a gateway claim that binds policy decisions, a linked decision audit chain, destinations, hooks, and CI command.",
        evidence=(
            EvidenceFile("local-api/src/agent_capsule_local_api/server.py", ("GATEWAY_CLAIM_PROFILE", "\"gateway_claim\"", "decision_audit_chain")),
            EvidenceFile("scripts/create-enterprise-trust-record.py", ("GATEWAY_CLAIM_PROFILE", "gateway_claim_sha256", "cmcp_gateway", "decision_audit_chain")),
            EvidenceFile("scripts/trust-record-conformance.py", ("gateway_claim_profile", "gateway_claim_jwt_hash", "gateway_claim_signed_decision_audit_chain", "assurance_matrix_policy_gateway")),
            EvidenceFile("scripts/test_enterprise_trust_record.py", ("decision_audit_chain", "decision_chain_tip_sha256")),
            EvidenceFile("scripts/verify-real-agent-review.sh", ("Gateway claim:", "Gateway claim SHA-256:")),
        ),
    ),
    ParityCheck(
        check_id="mcp_gateway_policy_profile",
        title="MCP/gateway policy profile export",
        intent="Create a share-safe software-local MCP/gateway policy profile from Agent Capsule policy without claiming external cMCP or hardware attestation.",
        evidence=(
            EvidenceFile("scripts/create-mcp-gateway-policy-profile.py", ("agent_capsule.mcp_gateway_policy_profile", "software_local_policy_hooks", "external_cmcp_certified", "hardware_gateway_attested")),
            EvidenceFile("scripts/test_mcp_gateway_policy_profile.py", ("test_creates_safe_profile_and_sha_sidecar", "test_rejects_external_certification_claims_without_external_evidence")),
            EvidenceFile("docs/mcp-gateway-policy-profile.md", ("software-local MCP/gateway policy profile", "does not claim external cMCP certification", "create-mcp-gateway-policy-profile.py")),
        ),
    ),
    ParityCheck(
        check_id="external_assurance_evidence",
        title="External assurance evidence gating",
        intent="Keep TRACE, cMCP, SLSA, SBOM/AIBOM, CBOM, transparency, hardware, A2A, HITL, and workload identity claims false unless verifier evidence is hash-bound.",
        evidence=(
            EvidenceFile(
                "scripts/create-enterprise-trust-record.py",
                (
                    "EXTERNAL_ASSURANCE_EVIDENCE_PROFILE",
                    "--external-assurance-evidence",
                    "slsa_attestation",
                    "sbom_aibom_certification",
                    "cbom_certification",
                    "transparency_anchoring",
                    "hardware_attestation",
                ),
            ),
            EvidenceFile(
                "scripts/trust-record-conformance.py",
                (
                    "external_evidence_section_valid",
                    "external_assurance_evidence_profile",
                    "external_slsa_attested",
                    "external_sbom_aibom_attested",
                    "external_cbom_attested",
                    "external_transparency_anchored",
                ),
            ),
            EvidenceFile(
                "scripts/test_enterprise_trust_record.py",
                (
                    "test_external_assurance_evidence_upgrades_only_bound_claims",
                    "external_slsa_attested",
                    "external_sbom_aibom_attested",
                    "external_cbom_attested",
                    "external_transparency_anchored",
                ),
            ),
            EvidenceFile(
                "README.md",
                (
                    "SLSA attestation",
                    "SBOM/AIBOM/CBOM certification",
                    "transparency anchoring",
                    "agent_capsule.external_assurance_evidence.v1",
                ),
            ),
        ),
    ),
    ParityCheck(
        check_id="local_jwt_reviewer_access",
        title="JWT-scoped runtime and reviewer access",
        intent="Use httpOnly JWT sessions and bearer API keys for runtime review and ingest without raw session tokens by default.",
        evidence=(
            EvidenceFile("local-api/src/agent_capsule_local_api/server.py", ("JWT_AUDIENCE", "JWT_ISSUER", "allow_raw_session_token: bool = False")),
            EvidenceFile("agent-capsule-console/lib/traceryx/auth.ts", ("httpOnly", "sameSite", "authorization", "bearer")),
            EvidenceFile("agent-capsule-console/tests/runtime-api.spec.ts", ("authorization: `Bearer ${createKeyPayload.token}`", "expect(revokedIngest.status()).toBe(401)")),
            EvidenceFile("SECURITY.md", ("Raw session-token authentication is disabled", "Tokens include issuer, audience, subject, company, issue time, expiry, JWT ID, role, and a `sid` session-binding hash")),
        ),
    ),
    ParityCheck(
        check_id="real_agent_handoff_path",
        title="Real-agent only customer path",
        intent="Reject source-checkout examples, fixtures, placeholders, and other non-customer command markers from customer handoffs.",
        evidence=(
            EvidenceFile("scripts/real_agent_command_policy.py", ("examples/", "demo", "mock", "sample", "fixture", "path/to/")),
            EvidenceFile("scripts/test_public_review_wrappers.py", ("test_rejects_bundled_source_checkout_command", "test_rejects_demo_mock_sample_and_fixture_commands")),
            EvidenceFile("examples/README.md", ("developer validation only", "Do not send this path to founders or customer reviewers.")),
        ),
    ),
    ParityCheck(
        check_id="same_session_artifact_receipt",
        title="Same-session artifact receipt",
        intent="Require evidence package, policy patch, customer report, TRACE claim, gateway claim, and trust record from one review session.",
        evidence=(
            EvidenceFile("scripts/verify-real-agent-review.sh", ("agent_capsule.real_agent_readiness_verification", "AGENT_CAPSULE_VERIFY_SUMMARY", "\"artifacts\"")),
            EvidenceFile("scripts/create-founder-handoff-packet.py", ("validate_real_agent_verification", "verified_review_session_id", "verified_artifacts")),
            EvidenceFile("scripts/test_public_review_wrappers.py", ("test_create_handoff_rejects_mixed_session_real_agent_artifacts",)),
            EvidenceFile("scripts/create-founder-review-batch.py", ("readiness_receipt_verified_review_session_id", "readiness_receipt_verified_artifacts")),
        ),
    ),
    ParityCheck(
        check_id="portable_integration_packet",
        title="Portable integration packet",
        intent="Create a share-safe packet for external governance review with copied artifacts, hashes, and explicit non-certification flags.",
        evidence=(
            EvidenceFile(
                "scripts/create-agentrust-integration-packet.py",
                (
                    "agent_capsule.agentrust_integration_packet",
                    "integration.yaml",
                    "validate_agenttrust_integration_manifest",
                    "passes_local_schema_guard",
                    "certification_claims",
                    "trust-record-conformance.py",
                ),
            ),
            EvidenceFile(
                "scripts/test_agentrust_integration_packet.py",
                (
                    "test_creates_and_verifies_packet",
                    "test_verify_rejects_tampered_artifact",
                    "test_verify_rejects_supply_chain_claim_without_evidence",
                    "test_packet_preserves_external_assurance_claims",
                    "test_trace_integration_requires_conformance_level",
                ),
            ),
            EvidenceFile(
                "README.md",
                (
                    "public AgentTrust `integrations`-schema-compatible `integration.yaml`",
                    "Detailed TRACE/cMCP-style proof, supply-chain certification flags, transparency-anchoring flags, and hardware-attestation flags stay in `ARTIFACTS.json`",
                ),
            ),
            EvidenceFile("FOUNDER_EVALUATION.md", ("No third-party AgentTrust acceptance is claimed.", "TRACE/cMCP certification and hardware attestation stay false")),
        ),
    ),
    ParityCheck(
        check_id="multi_language_sdk_conformance",
        title="Multi-language SDK conformance",
        intent="Keep Python, TypeScript, Go, Java, and Rust SDK behavior aligned on trace stores and policy decisions.",
        evidence=(
            EvidenceFile("ci/check-phase13.sh", ("sdk-typescript", "sdk-go", "sdk-java", "sdk-rust")),
            EvidenceFile("fixtures/conformance/policy-decisions.json", ("expected", "destination_id")),
            EvidenceFile("sdk-typescript/tests/conformance.test.ts", ("shared policy decision fixtures match TypeScript evaluator",)),
            EvidenceFile("sdk-go/capsule_test.go", ("\"fixtures\", \"conformance\", \"policy-decisions.json\"", "EvaluatePolicy")),
            EvidenceFile("sdk-java/src/test/java/dev/agentcapsule/ConformanceTest.java", ("policyDecisionFixturesMatch", "PolicyEngine.evaluate")),
            EvidenceFile("sdk-rust/tests/conformance.rs", ("shared_policy_decision_fixtures_match", "evaluate_policy")),
        ),
    ),
    ParityCheck(
        check_id="founder_feedback_gate",
        title="Founder feedback gate",
        intent="Do not claim market validation until 25 distinct qualified real-agent evaluations return same-session evidence.",
        evidence=(
            EvidenceFile("scripts/founder-feedback-summary.py", ("\"unique_evaluators\": 25", "\"used_example\": 0", "--verify-artifacts", "--require-verification-summary", "artifact_files_verified", "verification_summary_bound", "agent_capsule.founder_feedback_fix_backlog")),
            EvidenceFile("scripts/test_founder_feedback_summary.py", ("test_repeated_feedback_themes_create_actionable_fix_backlog", "test_cli_writes_fix_backlog_json")),
            EvidenceFile("FOUNDER_EVALUATION.md", ("25 distinct qualified evaluators", "Do not continue the next review batch until repeated issues are fixed")),
            EvidenceFile("README.md", ("Do not claim completed founder validation until distinct real-agent returns include same-session evidence package",)),
        ),
    ),
]


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("%s is not valid JSON: %s" % (path, exc)) from exc
    if not isinstance(value, dict):
        raise SystemExit("%s must contain a JSON object" % path)
    return value


def looks_like_sha256(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    digest = value.split(":", 1)[1]
    return len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)


def record_artifact(record: dict[str, Any], kind: str) -> dict[str, Any]:
    artifacts = record.get("artifacts") if isinstance(record.get("artifacts"), list) else []
    for item in artifacts:
        if isinstance(item, dict) and item.get("kind") == kind:
            return item
    return {}


def record_check(rows: list[dict[str, object]], check_id: str, ok: bool, detail: str, evidence: list[str]) -> None:
    rows.append({
        "id": check_id,
        "status": "passed" if ok else "failed",
        "detail": detail,
        "evidence": evidence,
    })


def evaluate_trust_record(path: Path) -> dict[str, object]:
    record = load_json(path)
    claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
    subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
    assurance_matrix = record.get("assurance_matrix") if isinstance(record.get("assurance_matrix"), dict) else {}
    matrix_checks = assurance_matrix.get("checks") if isinstance(assurance_matrix.get("checks"), dict) else {}
    trace_claim = record.get("trace_claim") if isinstance(record.get("trace_claim"), dict) else {}
    gateway_claim = record.get("gateway_claim") if isinstance(record.get("gateway_claim"), dict) else {}
    manifest = record.get("agent_manifest") if isinstance(record.get("agent_manifest"), dict) else {}
    external_evidence = record.get("external_assurance_evidence") if isinstance(record.get("external_assurance_evidence"), dict) else {}
    alignment = record.get("agenttrust_alignment") if isinstance(record.get("agenttrust_alignment"), dict) else {}
    artifacts = record.get("artifacts") if isinstance(record.get("artifacts"), list) else []
    artifact_kinds = {
        str(item.get("kind"))
        for item in artifacts
        if isinstance(item, dict) and isinstance(item.get("kind"), str)
    }
    rows: list[dict[str, object]] = []

    record_check(
        rows,
        "record_profile",
        record.get("record_type") == "agent_capsule.enterprise_trust_record"
        and record.get("record_version") == 1,
        "Trust record uses the public Agent Capsule enterprise trust profile.",
        ["record_type", "record_version"],
    )
    record_check(
        rows,
        "real_agent_subject",
        subject.get("execution_mode") == "real_agent"
        and subject.get("evaluation_path") == "customer_real_agent",
        "Buyer evidence must bind a real customer-agent run, not a source-checkout validation path.",
        ["subject.execution_mode", "subject.evaluation_path"],
    )
    record_check(
        rows,
        "safe_metadata_only",
        claims.get("safe_metadata_only") is True
        and claims.get("plaintext_payloads_included") is False,
        "The artifact must prove plaintext payloads are excluded from reviewer evidence.",
        ["claims.safe_metadata_only", "claims.plaintext_payloads_included"],
    )
    record_check(
        rows,
        "required_artifacts_bound",
        REQUIRED_RECORD_ARTIFACTS.issubset(artifact_kinds),
        "Evidence package, policy patch, customer report, TRACE claim, and gateway claim must all be bound.",
        sorted(artifact_kinds),
    )
    for kind in sorted(REQUIRED_RECORD_ARTIFACTS):
        artifact = record_artifact(record, kind)
        record_check(
            rows,
            "artifact_%s_hash_verified" % kind,
            bool(artifact)
            and looks_like_sha256(artifact.get("sha256"))
            and artifact.get("hash_verified") is True,
            "%s artifact must carry a verified SHA-256 hash." % kind,
            ["artifacts.%s.sha256" % kind, "artifacts.%s.hash_verified" % kind],
        )
    trace_artifact = record_artifact(record, "trace_claim")
    record_check(
        rows,
        "trace_claim_profile_bound",
        trace_claim.get("profile") == "agent_capsule.trace_claim.v1"
        and trace_claim.get("claim_type") == "agent_capsule.trace_claim"
        and trace_claim.get("jwt_sha256") == trace_artifact.get("sha256")
        and claims.get("trace_claim_sha256") == trace_claim.get("jwt_sha256"),
        "TRACE-style JWT profile, artifact hash, and claims mirror must match.",
        ["trace_claim.profile", "trace_claim.jwt_sha256", "claims.trace_claim_sha256"],
    )
    gateway_artifact = record_artifact(record, "gateway_claim")
    record_check(
        rows,
        "gateway_claim_profile_bound",
        gateway_claim.get("profile") == "agent_capsule.gateway_claim.v1"
        and gateway_claim.get("claim_type") == "agent_capsule.gateway_claim"
        and gateway_claim.get("gateway_mode") == "software_local_policy_hooks"
        and gateway_claim.get("jwt_sha256") == gateway_artifact.get("sha256")
        and claims.get("gateway_claim_sha256") == gateway_claim.get("jwt_sha256"),
        "Gateway/cMCP-style JWT profile, software-local mode, artifact hash, and claims mirror must match.",
        ["gateway_claim.profile", "gateway_claim.gateway_mode", "gateway_claim.jwt_sha256", "claims.gateway_claim_sha256"],
    )
    configured = bool(manifest.get("configured") or claims.get("manifest_configured"))
    manifest_ready = (
        configured
        and looks_like_sha256(manifest.get("manifest_hash"))
        and manifest.get("validation_status") == "valid"
        and manifest.get("signature_present") is True
        and claims.get("manifest_hash") == manifest.get("manifest_hash")
    )
    record_check(
        rows,
        "manifest_claim_not_overstated",
        manifest_ready or not configured,
        "Configured manifests must be valid, signed, hash-shaped, and mirrored in claims; missing manifests are allowed only as non-release evidence.",
        ["agent_manifest.configured", "agent_manifest.manifest_hash", "agent_manifest.signature_present", "claims.manifest_hash"],
    )
    record_check(
        rows,
        "assurance_matrix_complete",
        assurance_matrix.get("profile") == "agent_capsule.enterprise_assurance_matrix.v1"
        and REQUIRED_RECORD_ASSURANCE_CHECKS.issubset(set(matrix_checks.keys())),
        "The machine-checkable assurance matrix must include all AgentTrust-style trust dimensions.",
        sorted(matrix_checks.keys()),
    )
    auth_posture = matrix_checks.get("auth_posture") if isinstance(matrix_checks.get("auth_posture"), dict) else {}
    record_check(
        rows,
        "localhost_jwt_auth_posture",
        auth_posture.get("status") == "localhost_jwt_hs256"
        and auth_posture.get("raw_session_token_default") is False,
        "Reviewer access must be scoped to localhost bearer JWT auth with raw session tokens off by default.",
        ["assurance_matrix.checks.auth_posture.status", "assurance_matrix.checks.auth_posture.raw_session_token_default"],
    )
    tool_policy = matrix_checks.get("tool_policy_enforcement") if isinstance(matrix_checks.get("tool_policy_enforcement"), dict) else {}
    record_check(
        rows,
        "software_policy_hooks_bound",
        tool_policy.get("status") == "software_local_policy_hooks"
        and claims.get("policy_patch_verified") is True
        and bool(claims.get("ci_command")),
        "Gateway posture must bind software-local policy hooks, verified policy patch, and CI command.",
        ["assurance_matrix.checks.tool_policy_enforcement.status", "claims.policy_patch_verified", "claims.ci_command"],
    )
    external = assurance_matrix.get("external_certification") if isinstance(assurance_matrix.get("external_certification"), dict) else {}
    has_external_trace = isinstance(external_evidence.get("trace_certification"), dict)
    has_external_cmcp = isinstance(external_evidence.get("cmcp_certification"), dict)
    has_external_hardware = isinstance(external_evidence.get("hardware_attestation"), dict)
    record_check(
        rows,
        "external_certification_gated",
        bool(external.get("trace_certified")) == has_external_trace
        and bool(external.get("cmcp_certified")) == has_external_cmcp
        and bool(external.get("hardware_attested")) == has_external_hardware,
        "TRACE, cMCP, and hardware claims must stay false unless matching external evidence is attached.",
        ["assurance_matrix.external_certification", "external_assurance_evidence"],
    )
    record_check(
        rows,
        "agenttrust_alignment_present",
        REQUIRED_RECORD_ALIGNMENT_KEYS.issubset(set(alignment.keys())),
        "Record must include explicit AgentTrust-style alignment and trust-level non-claim text.",
        sorted(alignment.keys()),
    )
    failed = [row for row in rows if row["status"] != "passed"]
    return {
        "path": path.as_posix(),
        "status": "passed" if not failed else "failed",
        "checks": rows,
        "failed": failed,
    }


def evaluate_check(check: ParityCheck) -> dict[str, object]:
    missing: list[str] = []
    evidence_rows: list[dict[str, object]] = []
    for evidence_file in check.evidence:
        path = ROOT / evidence_file.path
        if not path.exists():
            missing.append("%s is missing" % evidence_file.path)
            evidence_rows.append({"path": evidence_file.path, "ok": False, "missing": ["<file>"]})
            continue
        content = read(evidence_file.path)
        missing_snippets = [snippet for snippet in evidence_file.snippets if snippet not in content]
        if missing_snippets:
            missing.extend("%s is missing %r" % (evidence_file.path, snippet) for snippet in missing_snippets)
        evidence_rows.append({"path": evidence_file.path, "ok": not missing_snippets, "missing": missing_snippets})

    return {
        "id": check.check_id,
        "title": check.title,
        "intent": check.intent,
        "status": "passed" if not missing else "failed",
        "evidence": evidence_rows,
        "missing": missing,
    }


def audit(trust_record_path: Path | None = None) -> dict[str, object]:
    checks = [evaluate_check(check) for check in CHECKS]
    failed = [check for check in checks if check["status"] != "passed"]
    record_result = evaluate_trust_record(trust_record_path) if trust_record_path else None
    failed_record_checks = []
    if record_result is not None:
        failed_record_checks = [
            check
            for check in record_result.get("checks", [])
            if isinstance(check, dict) and check.get("status") != "passed"
        ]
    return {
        "audit_type": "agent_capsule.agentrust_parity_audit",
        "audit_version": 2,
        "status": "passed" if not failed and not failed_record_checks else "failed",
        "scope": "local-first AgentTrust-style trust fundamentals; no third-party certification or acceptance claim",
        "checks": checks,
        "record_audit": record_result,
    }


def render_markdown(result: dict[str, object]) -> str:
    lines = [
        "# AgentTrust-Style Parity Audit",
        "",
        "Status: `%s`" % result["status"],
        "",
        "Scope: %s." % result["scope"],
        "",
        "This report maps Agent Capsule's local-first evidence to public AgentTrust-style trust fundamentals. It is not a third-party AgentTrust acceptance, TRACE certification, cMCP certification, hardware attestation, or procurement approval.",
        "",
        "## Coverage",
        "",
        "| Check | Status | Intent | Evidence |",
        "| --- | --- | --- | --- |",
    ]
    for check in result["checks"]:  # type: ignore[index]
        evidence = ", ".join("`%s`" % item["path"] for item in check["evidence"])  # type: ignore[index]
        lines.append("| `%s` | `%s` | %s | %s |" % (
            check["id"],
            check["status"],
            str(check["intent"]).replace("|", "\\|"),
            evidence,
        ))
    failed = [check for check in result["checks"] if check["status"] != "passed"]  # type: ignore[index]
    record_result = result.get("record_audit")
    if isinstance(record_result, dict):
        lines.extend([
            "",
            "## Trust Record Artifact Checks",
            "",
            "Trust record: `%s`" % record_result.get("path"),
            "",
            "| Check | Status | Detail |",
            "| --- | --- | --- |",
        ])
        for check in record_result.get("checks", []):
            if not isinstance(check, dict):
                continue
            lines.append("| `%s` | `%s` | %s |" % (
                check.get("id"),
                check.get("status"),
                str(check.get("detail")).replace("|", "\\|"),
            ))
        failed.extend(
            {
                "id": "record:%s" % check.get("id"),
                "missing": [check.get("detail")],
            }
            for check in record_result.get("checks", [])
            if isinstance(check, dict) and check.get("status") != "passed"
        )
    if failed:
        lines.extend(["", "## Missing Evidence", ""])
        for check in failed:
            lines.append("### `%s`" % check["id"])
            for missing in check["missing"]:  # type: ignore[index]
                lines.append("- %s" % missing)
            lines.append("")
    lines.extend([
        "",
        "## Non-Claims",
        "",
        "- No third-party AgentTrust acceptance is claimed.",
        "- No external TRACE certification is claimed unless verifier evidence is attached and hash-bound.",
        "- No external cMCP certification is claimed unless verifier evidence is attached and hash-bound.",
        "- No external SLSA/SBOM/AIBOM/CBOM certification is claimed unless verifier evidence is attached and hash-bound.",
        "- No external transparency anchoring is claimed unless verifier evidence is attached and hash-bound.",
        "- No hardware-backed TEE attestation is claimed unless verifier evidence is attached and hash-bound.",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trust-record", help="enterprise trust record JSON to validate against the parity model")
    parser.add_argument("--json", action="store_true", help="print the full machine-readable audit result")
    parser.add_argument("--output", help="write a Markdown parity report to this path")
    args = parser.parse_args()

    result = audit(Path(args.trust_record).resolve() if args.trust_record else None)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(render_markdown(result), encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif result["status"] == "passed":
        print("AgentTrust parity audit passed.")
        for check in result["checks"]:
            print("ok %s" % check["id"])
    else:
        print("AgentTrust parity audit failed.")
        for check in result["checks"]:
            if check["status"] == "passed":
                continue
            for missing in check["missing"]:
                print("fail %s: %s" % (check["id"], missing))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
