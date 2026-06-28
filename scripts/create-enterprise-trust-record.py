#!/usr/bin/env python3
"""Create or verify a signed enterprise trust record from safe review artifacts."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
except Exception:  # pragma: no cover - exercised only when optional crypto support is absent.
    ed25519 = None
    serialization = None

RECORD_TYPE = "agent_capsule.enterprise_trust_record"
RECORD_VERSION = 1
HMAC_SIGNATURE_ALGORITHM = "HS256"
ED25519_SIGNATURE_ALGORITHM = "Ed25519"
SIGNATURE_ALGORITHM = HMAC_SIGNATURE_ALGORITHM
DEFAULT_ISSUER = "agent-capsule"
TRACE_CLAIM_TYPE = "agent_capsule.trace_claim"
TRACE_CLAIM_VERSION = 1
TRACE_CLAIM_PROFILE = "agent_capsule.trace_claim.v1"
GATEWAY_CLAIM_TYPE = "agent_capsule.gateway_claim"
GATEWAY_CLAIM_VERSION = 1
GATEWAY_CLAIM_PROFILE = "agent_capsule.gateway_claim.v1"
ASSURANCE_MATRIX_PROFILE = "agent_capsule.enterprise_assurance_matrix.v1"
EXTERNAL_ASSURANCE_EVIDENCE_PROFILE = "agent_capsule.external_assurance_evidence.v1"
EXTERNAL_ASSURANCE_SECTIONS = {
    "trace_certification": ("attested",),
    "cmcp_certification": ("attested",),
    "slsa_attestation": ("attested",),
    "sbom_aibom_certification": ("attested",),
    "cbom_certification": ("attested",),
    "transparency_anchoring": ("anchored", "attested"),
    "hardware_attestation": ("attested",),
    "a2a_delegation": ("observed", "attested"),
    "workload_identity": ("attested",),
    "hitl_audit": ("attested",),
}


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


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return "sha256:%s" % hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def hmac_sha256(secret: str, value: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), value, hashlib.sha256).hexdigest()
    return "hmac-sha256:%s" % digest


def jwt_b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def jwt_json(value: dict[str, Any]) -> str:
    return jwt_b64url(canonical_json(value))


def read_sidecar_hash(path: Path) -> str | None:
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if not sidecar.exists():
        return None
    text = sidecar.read_text(encoding="utf-8").strip()
    return text.split()[0] if text else None


def looks_like_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def normalize_external_assurance_evidence(
    payload: dict[str, Any],
    source_path: Path | None = None,
) -> dict[str, Any]:
    if not payload:
        return {}
    if payload.get("profile") != EXTERNAL_ASSURANCE_EVIDENCE_PROFILE:
        raise ValueError(
            "external assurance evidence must use profile %s"
            % EXTERNAL_ASSURANCE_EVIDENCE_PROFILE
        )

    normalized: dict[str, Any] = {
        "profile": EXTERNAL_ASSURANCE_EVIDENCE_PROFILE,
    }
    if source_path is not None:
        source_reference = local_review_path(source_path)
        normalized["source_relative_path"] = source_path.name if Path(source_reference).is_absolute() else source_reference
        normalized["source_sha256"] = sha256_file(source_path)

    safe_keys = {
        "attested",
        "anchored",
        "observed",
        "provider",
        "issuer",
        "subject",
        "evidence_sha256",
        "evidence_uri",
        "issued_at",
        "expires_at",
        "scope",
        "status",
    }
    attested_sections = 0
    for section, accepted_flags in EXTERNAL_ASSURANCE_SECTIONS.items():
        value = payload.get(section)
        if value is None:
            continue
        if not isinstance(value, dict):
            raise ValueError("external assurance section %s must be an object" % section)
        if not any(value.get(flag) is True for flag in accepted_flags):
            continue
        issuer = value.get("provider") or value.get("issuer")
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("external assurance section %s requires provider or issuer" % section)
        if not looks_like_sha256(value.get("evidence_sha256")):
            raise ValueError("external assurance section %s requires evidence_sha256" % section)
        issued_at = value.get("issued_at")
        if not isinstance(issued_at, str) or not issued_at.strip():
            raise ValueError("external assurance section %s requires issued_at" % section)
        normalized[section] = {
            key: item
            for key, item in value.items()
            if key in safe_keys and item not in ("", None)
        }
        attested_sections += 1

    if attested_sections == 0:
        raise ValueError("external assurance evidence must include at least one attested section")
    return normalized


def load_external_assurance_evidence(path_text: str | None) -> dict[str, Any]:
    if not path_text:
        return {}
    path = Path(path_text).resolve()
    return normalize_external_assurance_evidence(load_json(path), path)


def external_assurance_has(evidence: dict[str, Any] | None, section: str) -> bool:
    value = evidence.get(section) if isinstance(evidence, dict) else None
    if not isinstance(value, dict):
        return False
    accepted_flags = EXTERNAL_ASSURANCE_SECTIONS.get(section, ("attested",))
    return any(value.get(flag) is True for flag in accepted_flags) and looks_like_sha256(value.get("evidence_sha256"))


def local_review_path(path: Path) -> str:
    parts = Path(path).parts
    for index, part in enumerate(parts):
        if part == ".agent-capsule":
            return Path(*parts[index:]).as_posix()
    return Path(path).as_posix()


def resolve_artifact_path(
    input_path: Path,
    payload: dict[str, Any],
    artifact_path: str | None,
    repo_root: Path,
) -> Path:
    candidates: list[str] = []
    artifact = payload.get("artifact") if isinstance(payload.get("artifact"), dict) else {}
    if artifact_path:
        candidates.append(artifact_path)
    for key in ("path", "relative_path"):
        value = artifact.get(key)
        if isinstance(value, str) and value:
            candidates.append(value)
    candidates.append(str(input_path))

    for candidate in candidates:
        path = Path(candidate)
        if not path.is_absolute():
            path = repo_root / path
        if path.exists():
            return path
    raise SystemExit("Could not locate artifact for %s" % input_path)


def artifact_summary(
    *,
    kind: str,
    path: Path,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    actual = sha256_file(path)
    sidecar = read_sidecar_hash(path)
    sidecar_verified = sidecar is None or secrets.compare_digest(actual, sidecar)
    expected_verified = expected_sha256 is None or secrets.compare_digest(actual, expected_sha256)
    return {
        "kind": kind,
        "path": str(path),
        "relative_path": local_review_path(path),
        "sha256": actual,
        "expected_sha256": expected_sha256,
        "sidecar_sha256": sidecar,
        "hash_verified": bool(sidecar_verified and expected_verified),
    }


def policy_patch_path_from_evidence(evidence: dict[str, Any], repo_root: Path) -> Path | None:
    patch = evidence.get("policy_patch") if isinstance(evidence.get("policy_patch"), dict) else {}
    artifact = patch.get("artifact") if isinstance(patch.get("artifact"), dict) else {}
    for key in ("path", "relative_path"):
        value = artifact.get(key)
        if not isinstance(value, str) or not value:
            continue
        path = Path(value)
        if not path.is_absolute():
            path = repo_root / path
        if path.exists():
            return path
    return None


def review_session_id(payload: dict[str, Any]) -> str:
    session = payload.get("review_session") if isinstance(payload.get("review_session"), dict) else {}
    return str(session.get("session_id") or "")


def observed_data_classes(evidence: dict[str, Any]) -> list[str]:
    values: set[str] = set()
    privacy_map = ((evidence.get("contents") or {}).get("privacy_map") or {})
    for destination in privacy_map.get("destinations", []) if isinstance(privacy_map, dict) else []:
        for item in destination.get("observed_data_classes", []) or []:
            values.add(str(item))
    safe_trace = ((evidence.get("contents") or {}).get("safe_trace") or {})
    for span in safe_trace.get("spans", []) if isinstance(safe_trace, dict) else []:
        for item in span.get("observed_data_classes", []) or []:
            values.add(str(item))
    return sorted(values)


def destination_summary(evidence: dict[str, Any], report: dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(report.get("destinations"), list) and report["destinations"]:
        return report["destinations"]
    privacy_map = ((evidence.get("contents") or {}).get("privacy_map") or {})
    destinations = []
    for destination in privacy_map.get("destinations", []) if isinstance(privacy_map, dict) else []:
        destinations.append({
            "id": destination.get("id"),
            "domain": destination.get("domain"),
            "egress_risk": destination.get("egress_risk") or destination.get("destination_risk"),
            "declared_in_policy": bool(destination.get("declared_in_policy")),
            "observed_data_classes": destination.get("observed_data_classes", []),
            "findings": destination.get("findings", []),
        })
    return destinations


def manifest_summary(evidence: dict[str, Any]) -> dict[str, Any]:
    manifest = evidence.get("manifest") if isinstance(evidence.get("manifest"), dict) else {}
    signature = manifest.get("signature") if isinstance(manifest.get("signature"), dict) else {}
    configured = bool(manifest.get("configured"))
    network_destinations = manifest.get("network_destinations") if isinstance(manifest.get("network_destinations"), list) else []
    required_secrets = manifest.get("required_secrets") if isinstance(manifest.get("required_secrets"), list) else []
    usage_meters = manifest.get("usage_meters") if isinstance(manifest.get("usage_meters"), list) else []
    dependency_hashes = manifest.get("dependency_hashes") if isinstance(manifest.get("dependency_hashes"), dict) else {}
    prompt_template_hashes = manifest.get("prompt_template_hashes") if isinstance(manifest.get("prompt_template_hashes"), dict) else {}
    tool_definitions = manifest.get("tool_definitions") if isinstance(manifest.get("tool_definitions"), list) else []
    model_configuration = manifest.get("model_configuration") if isinstance(manifest.get("model_configuration"), dict) else {}
    retrieval_corpus_hashes = manifest.get("retrieval_corpus_hashes") if isinstance(manifest.get("retrieval_corpus_hashes"), dict) else {}
    memory_baseline_hashes = manifest.get("memory_baseline_hashes") if isinstance(manifest.get("memory_baseline_hashes"), dict) else {}
    delegation_chain_hashes = manifest.get("delegation_chain_hashes") if isinstance(manifest.get("delegation_chain_hashes"), dict) else {}
    hitl_approval_policy_hashes = manifest.get("hitl_approval_policy_hashes") if isinstance(manifest.get("hitl_approval_policy_hashes"), dict) else {}
    sbom_hashes = manifest.get("sbom_hashes") if isinstance(manifest.get("sbom_hashes"), dict) else {}
    aibom_hashes = manifest.get("aibom_hashes") if isinstance(manifest.get("aibom_hashes"), dict) else {}
    cbom_hashes = manifest.get("cbom_hashes") if isinstance(manifest.get("cbom_hashes"), dict) else {}
    transparency_log_anchors = manifest.get("transparency_log_anchors") if isinstance(manifest.get("transparency_log_anchors"), dict) else {}
    return {
        "configured": configured,
        "manifest_version": manifest.get("manifest_version") or 0,
        "manifest_hash": manifest.get("manifest_hash"),
        "validation_status": manifest.get("validation_status") or ("missing" if not configured else "unknown"),
        "agent_name": manifest.get("agent_name"),
        "agent_version": manifest.get("agent_version"),
        "language": manifest.get("language"),
        "runtime_version": manifest.get("runtime_version"),
        "sdk_version": manifest.get("sdk_version"),
        "container_digest": manifest.get("container_digest"),
        "policy_hash": manifest.get("policy_hash"),
        "policy_version": manifest.get("policy_version"),
        "signature_present": bool(manifest.get("signature_present") or signature.get("present")),
        "signature_algorithm": signature.get("algorithm"),
        "signature_key_id": signature.get("key_id"),
        "dependency_hash_count": len(dependency_hashes),
        "prompt_template_hash_count": len(prompt_template_hashes),
        "tool_definition_count": len(tool_definitions),
        "model_configuration_present": bool(model_configuration),
        "retrieval_corpus_hash_count": len(retrieval_corpus_hashes),
        "memory_baseline_hash_count": len(memory_baseline_hashes),
        "delegation_chain_hash_count": len(delegation_chain_hashes),
        "hitl_approval_policy_hash_count": len(hitl_approval_policy_hashes),
        "sbom_hash_count": len(sbom_hashes),
        "aibom_hash_count": len(aibom_hashes),
        "cbom_hash_count": len(cbom_hashes),
        "slsa_provenance_hash": manifest.get("slsa_provenance_hash"),
        "slsa_level": manifest.get("slsa_level"),
        "transparency_log_anchor_count": len(transparency_log_anchors),
        "destination_count": len(network_destinations),
        "required_secret_names": [
            value
            for value in required_secrets
            if isinstance(value, str) and value
        ],
        "usage_meter_names": [
            value.get("name")
            for value in usage_meters
            if isinstance(value, dict) and value.get("name")
        ],
    }


def assurance_matrix(
    manifest: dict[str, Any],
    assurance_profile: str,
    external_assurance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    manifest_bound = bool(
        manifest.get("configured")
        and manifest.get("validation_status") == "valid"
        and manifest.get("signature_present")
        and manifest.get("manifest_hash")
    )
    trace_certified = external_assurance_has(external_assurance, "trace_certification")
    cmcp_certified = external_assurance_has(external_assurance, "cmcp_certification")
    slsa_attested = external_assurance_has(external_assurance, "slsa_attestation")
    sbom_aibom_attested = external_assurance_has(external_assurance, "sbom_aibom_certification")
    cbom_attested = external_assurance_has(external_assurance, "cbom_certification")
    transparency_anchored = external_assurance_has(external_assurance, "transparency_anchoring")
    hardware_attested = external_assurance_has(external_assurance, "hardware_attestation")
    a2a_attested = external_assurance_has(external_assurance, "a2a_delegation")
    workload_identity_attested = external_assurance_has(external_assurance, "workload_identity")
    hitl_audited = external_assurance_has(external_assurance, "hitl_audit")
    tee_attestation_included = assurance_profile == "tee_attested" or hardware_attested
    return {
        "profile": ASSURANCE_MATRIX_PROFILE,
        "generated_by": "agent_capsule.enterprise_trust_record.v1",
        "checks": {
            "agent_identity": {
                "status": "signed_manifest_bound" if manifest_bound else "observed_trace_subject",
                "manifest_hash": manifest.get("manifest_hash"),
                "manifest_signature_present": bool(manifest.get("signature_present")),
                "evidence": ["subject.run_id", "subject.trace_id", "subject.instrumentation", "agent_manifest"],
            },
            "trace_evidence": {
                "status": "signed_profile_claim",
                "external_trace_certified": trace_certified,
                "evidence": ["trace_claim.jwt_sha256", "artifacts.trace_claim", "claims.observed_data_classes"]
                + (["external_assurance_evidence.trace_certification"] if trace_certified else []),
            },
            "tool_policy_enforcement": {
                "status": "software_local_policy_hooks",
                "external_cmcp_certified": cmcp_certified,
                "evidence": ["gateway_claim.jwt_sha256", "policy_patch.sha256", "claims.ci_command"]
                + (["external_assurance_evidence.cmcp_certification"] if cmcp_certified else []),
            },
            "supply_chain_provenance": {
                "status": "signed_manifest_bound" if manifest_bound else "not_configured",
                "container_digest": manifest.get("container_digest"),
                "policy_hash": manifest.get("policy_hash"),
                "dependency_hash_count": manifest.get("dependency_hash_count", 0),
                "sbom_hash_count": manifest.get("sbom_hash_count", 0),
                "aibom_hash_count": manifest.get("aibom_hash_count", 0),
                "cbom_hash_count": manifest.get("cbom_hash_count", 0),
                "slsa_provenance_hash": manifest.get("slsa_provenance_hash"),
                "slsa_level": manifest.get("slsa_level"),
                "transparency_log_anchor_count": manifest.get("transparency_log_anchor_count", 0),
                "external_slsa_attested": slsa_attested,
                "external_sbom_aibom_attested": sbom_aibom_attested,
                "external_cbom_attested": cbom_attested,
                "external_transparency_anchored": transparency_anchored,
                "evidence": [
                    "agent_manifest.container_digest",
                    "agent_manifest.policy_hash",
                    "agent_manifest.dependency_hash_count",
                    "agent_manifest.sbom_hash_count",
                    "agent_manifest.aibom_hash_count",
                    "agent_manifest.cbom_hash_count",
                    "agent_manifest.slsa_provenance_hash",
                    "agent_manifest.slsa_level",
                    "agent_manifest.transparency_log_anchor_count",
                ]
                + (["external_assurance_evidence.slsa_attestation"] if slsa_attested else [])
                + (["external_assurance_evidence.sbom_aibom_certification"] if sbom_aibom_attested else [])
                + (["external_assurance_evidence.cbom_certification"] if cbom_attested else [])
                + (["external_assurance_evidence.transparency_anchoring"] if transparency_anchored else []),
            },
            "model_configuration": {
                "status": "manifest_bound" if manifest_bound and manifest.get("model_configuration_present") else "not_configured",
                "model_configuration_present": bool(manifest.get("model_configuration_present")),
                "evidence": ["agent_manifest.model_configuration_present", "agent_manifest.manifest_hash"],
            },
            "prompt_tool_inventory": {
                "status": "manifest_bound"
                if manifest_bound and (manifest.get("prompt_template_hash_count", 0) > 0 or manifest.get("tool_definition_count", 0) > 0)
                else "not_configured",
                "prompt_template_hash_count": manifest.get("prompt_template_hash_count", 0),
                "tool_definition_count": manifest.get("tool_definition_count", 0),
                "evidence": ["agent_manifest.prompt_template_hash_count", "agent_manifest.tool_definition_count"],
            },
            "retrieval_corpus_inventory": {
                "status": "manifest_bound"
                if manifest_bound and manifest.get("retrieval_corpus_hash_count", 0) > 0
                else "not_configured",
                "retrieval_corpus_hash_count": manifest.get("retrieval_corpus_hash_count", 0),
                "evidence": ["agent_manifest.retrieval_corpus_hash_count", "agent_manifest.manifest_hash"],
            },
            "memory_baseline_inventory": {
                "status": "manifest_bound"
                if manifest_bound and manifest.get("memory_baseline_hash_count", 0) > 0
                else "not_configured",
                "memory_baseline_hash_count": manifest.get("memory_baseline_hash_count", 0),
                "evidence": ["agent_manifest.memory_baseline_hash_count", "agent_manifest.manifest_hash"],
            },
            "delegation_chain_inventory": {
                "status": "manifest_bound"
                if manifest_bound and manifest.get("delegation_chain_hash_count", 0) > 0
                else "not_configured",
                "delegation_chain_hash_count": manifest.get("delegation_chain_hash_count", 0),
                "evidence": ["agent_manifest.delegation_chain_hash_count", "agent_manifest.manifest_hash"],
            },
            "hitl_policy_inventory": {
                "status": "manifest_bound"
                if manifest_bound and manifest.get("hitl_approval_policy_hash_count", 0) > 0
                else "not_configured",
                "hitl_approval_policy_hash_count": manifest.get("hitl_approval_policy_hash_count", 0),
                "evidence": ["agent_manifest.hitl_approval_policy_hash_count", "agent_manifest.manifest_hash"],
            },
            "a2a_delegation": {
                "status": "signed_delegation_bound" if a2a_attested else "not_observed",
                "external_a2a_attested": a2a_attested,
                "evidence": ["external_assurance_evidence.a2a_delegation"] if a2a_attested else [],
                "evidence_required_for_upgrade": None
                if a2a_attested
                else "signed A2A delegation transcript bound to the run and agent identity",
            },
            "hitl_approval_controls": {
                "status": "externally_audited_policy_response" if hitl_audited else "policy_response_bound",
                "external_hitl_audit_attested": hitl_audited,
                "evidence": ["policy_patch.selected_action", "gateway_claim.decisions.selected_action", "claims.policy_patch_verified"]
                + (["external_assurance_evidence.hitl_audit"] if hitl_audited else []),
            },
            "workload_identity": {
                "status": "external_identity_bound" if workload_identity_attested else "localhost_jwt_subject",
                "external_workload_identity_attested": workload_identity_attested,
                "evidence": ["assurance.local_jwt_auth", "signature.key_id", "subject.run_id"]
                + (["external_assurance_evidence.workload_identity"] if workload_identity_attested else []),
            },
            "protocol_gateway_attestation": {
                "status": "external_cmcp_gateway_attested" if cmcp_certified else "not_attested",
                "cmcp_gateway_attested": cmcp_certified,
                "evidence": ["external_assurance_evidence.cmcp_certification"] if cmcp_certified else [],
                "evidence_required_for_upgrade": None
                if cmcp_certified
                else "external cMCP gateway certificate or protocol-level gateway attestation",
            },
            "runtime_attestation": {
                "status": "tee_attested" if tee_attestation_included else "software_only_no_tee_attestation",
                "tee_attestation_included": tee_attestation_included,
                "evidence": ["external_assurance_evidence.hardware_attestation"] if hardware_attested else [],
                "evidence_required_for_upgrade": None
                if tee_attestation_included
                else "hardware TEE attestation evidence bound to the manifest hash",
            },
            "hardware_attestation": {
                "status": "hardware_attested"
                if hardware_attested
                else "operator_asserted_tee_profile"
                if assurance_profile == "tee_attested"
                else "not_attested",
                "hardware_attestation_included": tee_attestation_included,
                "external_hardware_attested": hardware_attested,
                "evidence": ["external_assurance_evidence.hardware_attestation"] if hardware_attested else [],
            },
            "plaintext_exclusion": {
                "status": "verified_safe_metadata_only",
                "plaintext_payloads_included": False,
                "evidence": ["redaction_attestation.contains_plaintext_payloads=false", "customer_report.privacy_summary"],
            },
            "auth_posture": {
                "status": "localhost_jwt_hs256",
                "raw_session_token_default": False,
                "browser_secret_handling": "jwt stored in session storage and removed from URL after load",
            },
        },
        "external_certification": {
            "trace_certified": trace_certified,
            "cmcp_certified": cmcp_certified,
            "slsa_attested": slsa_attested,
            "sbom_aibom_attested": sbom_aibom_attested,
            "cbom_attested": cbom_attested,
            "transparency_anchored": transparency_anchored,
            "hardware_attested": hardware_attested,
        },
    }


def trace_claim_payload(record: dict[str, Any], evidence: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    contents = evidence.get("contents") if isinstance(evidence.get("contents"), dict) else {}
    safe_trace = contents.get("safe_trace") if isinstance(contents.get("safe_trace"), dict) else {}
    privacy_map = contents.get("privacy_map") if isinstance(contents.get("privacy_map"), dict) else {}
    spans = safe_trace.get("spans") if isinstance(safe_trace.get("spans"), list) else []
    findings = privacy_map.get("findings") if isinstance(privacy_map.get("findings"), list) else []
    destinations = record.get("destinations") if isinstance(record.get("destinations"), list) else []
    claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
    return {
        "iss": record.get("issuer"),
        "sub": (record.get("subject") or {}).get("run_id"),
        "iat": int(time.time()),
        "jti": "trace_claim_%s" % secrets.token_hex(8),
        "claim_type": TRACE_CLAIM_TYPE,
        "claim_version": TRACE_CLAIM_VERSION,
        "profile": TRACE_CLAIM_PROFILE,
        "created_at": now_iso(),
        "package_id": record.get("package_id"),
        "review_session": record.get("review_session"),
        "subject": record.get("subject"),
        "assurance": record.get("assurance"),
        "assurance_matrix": record.get("assurance_matrix"),
        "agent_manifest": record.get("agent_manifest"),
        "evidence": {
            "safe_trace_sha256": sha256_bytes(canonical_json(safe_trace)),
            "privacy_map_sha256": sha256_bytes(canonical_json(privacy_map)),
            "span_count": len(spans),
            "destination_count": len(destinations),
            "finding_count": len(findings),
            "observed_data_classes": claims.get("observed_data_classes", []),
            "raw_payloads_excluded": True,
            "plaintext_payloads_included": False,
            "redaction_profile": (evidence.get("redaction_attestation") or {}).get("safe_trace_profile"),
        },
        "policy": {
            "policy_patch_verified": claims.get("policy_patch_verified"),
            "ci_command": claims.get("ci_command"),
            "customer_status": claims.get("customer_status"),
        },
        "destinations": destinations,
        "artifacts": copy.deepcopy(record.get("artifacts", [])),
        "compatibility": {
            "trace_tests_status": "profile-compatible-claim",
            "external_trace_certified": bool(claims.get("external_trace_certified")),
            "cmcp_gateway_attested": bool(claims.get("external_cmcp_certified")),
        },
    }


def sign_trace_claim(payload: dict[str, Any], secret: str, key_id: str) -> dict[str, Any]:
    header = {
        "alg": SIGNATURE_ALGORITHM,
        "typ": "JWT",
        "kid": key_id,
        "cty": "application/agent-capsule-trace-claim+json",
    }
    signing_input = "%s.%s" % (jwt_json(header), jwt_json(payload))
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    return {
        "jwt": "%s.%s" % (signing_input, jwt_b64url(signature)),
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "payload_sha256": sha256_bytes(canonical_json(payload)),
    }


def trace_claim_summary(payload: dict[str, Any], signed_claim: dict[str, Any], artifact: dict[str, Any]) -> dict[str, Any]:
    compatibility = payload.get("compatibility") if isinstance(payload.get("compatibility"), dict) else {}
    return {
        "profile": TRACE_CLAIM_PROFILE,
        "claim_type": TRACE_CLAIM_TYPE,
        "claim_version": TRACE_CLAIM_VERSION,
        "package_id": payload.get("package_id"),
        "jwt_relative_path": artifact.get("relative_path"),
        "jwt_sha256": artifact.get("sha256"),
        "sidecar_relative_path": artifact.get("sidecar_relative_path"),
        "payload_sha256": signed_claim.get("payload_sha256"),
        "signature_algorithm": signed_claim.get("algorithm"),
        "key_id": signed_claim.get("key_id"),
        "external_trace_certified": bool(compatibility.get("external_trace_certified")),
        "trace_tests_status": "profile-compatible-claim",
    }


def gateway_claim_payload(record: dict[str, Any], evidence: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    policy_patch = evidence.get("policy_patch") if isinstance(evidence.get("policy_patch"), dict) else {}
    policy_patch_artifact = policy_patch.get("artifact") if isinstance(policy_patch.get("artifact"), dict) else {}
    ci_gate = report.get("ci_gate") or evidence.get("ci_gate") or {}
    manifest = record.get("agent_manifest") if isinstance(record.get("agent_manifest"), dict) else {}
    subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
    claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
    destinations = record.get("destinations") if isinstance(record.get("destinations"), list) else []
    external_assurance = record.get("external_assurance_evidence") if isinstance(record.get("external_assurance_evidence"), dict) else {}
    cmcp_certified = external_assurance_has(external_assurance, "cmcp_certification")
    hardware_attested = external_assurance_has(external_assurance, "hardware_attestation")
    policy_bundle = {
        "policy_hash": manifest.get("policy_hash"),
        "policy_version": manifest.get("policy_version"),
        "policy_patch_sha256": (
            policy_patch_artifact.get("sha256")
            or ci_gate.get("policy_patch_sha256")
        ),
        "selected_action": policy_patch.get("selected_action"),
        "policy_patch_verified": bool(ci_gate.get("policy_patch_verified")),
        "ci_command": ci_gate.get("ci_command") or policy_patch.get("ci_command"),
    }
    decisions = gateway_policy_decisions(destinations, policy_patch.get("selected_action"))
    decision_chain = gateway_policy_decision_chain(policy_bundle, decisions, record.get("package_id"))
    return {
        "iss": record.get("issuer"),
        "sub": subject.get("run_id"),
        "iat": int(time.time()),
        "jti": "gateway_claim_%s" % secrets.token_hex(8),
        "claim_type": GATEWAY_CLAIM_TYPE,
        "claim_version": GATEWAY_CLAIM_VERSION,
        "profile": GATEWAY_CLAIM_PROFILE,
        "created_at": now_iso(),
        "package_id": record.get("package_id"),
        "review_session": record.get("review_session"),
        "subject": subject,
        "assurance_matrix": record.get("assurance_matrix"),
        "gateway": {
            "mode": "software_local_policy_hooks",
            "enforcement_points": sorted(set(
                [str(item) for item in subject.get("instrumentation", []) if item]
                + ["policy_engine.generate_privacy_map", "agent_capsule_cli ci check"]
            )),
            "cmcp_gateway_attested": cmcp_certified,
            "external_cmcp_certified": cmcp_certified,
            "hardware_attestation_included": hardware_attested,
            "statement": (
                "Agent Capsule records policy enforcement through local SDK/CLI hooks and binds attached external cMCP evidence."
                if cmcp_certified
                else "Agent Capsule records policy enforcement through local SDK/CLI hooks; "
                "this is a signed software gateway claim, not an external cMCP gateway certificate."
            ),
            "external_assurance_evidence": external_assurance.get("cmcp_certification") if cmcp_certified else None,
        },
        "policy_bundle": policy_bundle,
        "decisions": decisions,
        "decision_audit_chain": decision_chain,
        "data_controls": {
            "plaintext_payloads_included": False,
            "safe_metadata_only": True,
            "raw_payloads_excluded": True,
            "observed_data_classes": claims.get("observed_data_classes", []),
            "destination_count": len(destinations),
        },
        "artifacts": copy.deepcopy(record.get("artifacts", [])),
    }


def gateway_policy_decisions(destinations: list[Any], selected_action: Any) -> list[dict[str, Any]]:
    decisions = []
    for destination in destinations:
        if not isinstance(destination, dict):
            continue
        decisions.append({
            "destination_id": destination.get("id"),
            "domain": destination.get("domain"),
            "egress_risk": destination.get("egress_risk"),
            "declared_in_policy": bool(destination.get("declared_in_policy")),
            "observed_data_classes": destination.get("observed_data_classes", []),
            "findings": destination.get("findings", []),
            "actions": destination.get("actions", []),
            "selected_action": selected_action,
        })
    return decisions


def gateway_policy_decision_chain(
    policy_bundle: dict[str, Any],
    decisions: list[dict[str, Any]],
    package_id: Any,
) -> dict[str, Any]:
    root_payload = {
        "profile": "agent_capsule.gateway_decision_audit_chain.v1",
        "package_id": package_id,
        "policy_bundle": policy_bundle,
    }
    root_hash = sha256_bytes(canonical_json(root_payload))
    previous_hash = root_hash
    links = []
    for index, decision in enumerate(decisions):
        link_payload = {
            "index": index,
            "previous_sha256": previous_hash,
            "decision": decision,
        }
        link_hash = sha256_bytes(canonical_json(link_payload))
        links.append({
            "index": index,
            "destination_id": decision.get("destination_id"),
            "previous_sha256": previous_hash,
            "decision_sha256": sha256_bytes(canonical_json(decision)),
            "link_sha256": link_hash,
        })
        previous_hash = link_hash
    return {
        "profile": "agent_capsule.gateway_decision_audit_chain.v1",
        "algorithm": "sha256-canonical-json-linked-list",
        "policy_bundle_sha256": sha256_bytes(canonical_json(policy_bundle)),
        "root_sha256": root_hash,
        "tip_sha256": previous_hash,
        "decision_count": len(decisions),
        "links": links,
    }


def sign_gateway_claim(payload: dict[str, Any], secret: str, key_id: str) -> dict[str, Any]:
    header = {
        "alg": SIGNATURE_ALGORITHM,
        "typ": "JWT",
        "kid": key_id,
        "cty": "application/agent-capsule-gateway-claim+json",
    }
    signing_input = "%s.%s" % (jwt_json(header), jwt_json(payload))
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    return {
        "jwt": "%s.%s" % (signing_input, jwt_b64url(signature)),
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "payload_sha256": sha256_bytes(canonical_json(payload)),
    }


def gateway_claim_summary(payload: dict[str, Any], signed_claim: dict[str, Any], artifact: dict[str, Any]) -> dict[str, Any]:
    gateway = payload.get("gateway") if isinstance(payload.get("gateway"), dict) else {}
    decision_chain = payload.get("decision_audit_chain") if isinstance(payload.get("decision_audit_chain"), dict) else {}
    return {
        "profile": GATEWAY_CLAIM_PROFILE,
        "claim_type": GATEWAY_CLAIM_TYPE,
        "claim_version": GATEWAY_CLAIM_VERSION,
        "package_id": payload.get("package_id"),
        "jwt_relative_path": artifact.get("relative_path"),
        "jwt_sha256": artifact.get("sha256"),
        "sidecar_relative_path": artifact.get("sidecar_relative_path"),
        "payload_sha256": signed_claim.get("payload_sha256"),
        "signature_algorithm": signed_claim.get("algorithm"),
        "key_id": signed_claim.get("key_id"),
        "gateway_mode": gateway.get("mode"),
        "external_cmcp_certified": bool(gateway.get("external_cmcp_certified")),
        "cmcp_gateway_attested": bool(gateway.get("cmcp_gateway_attested")),
        "policy_patch_sha256": (payload.get("policy_bundle") or {}).get("policy_patch_sha256"),
        "decision_audit_chain_profile": decision_chain.get("profile"),
        "decision_chain_root_sha256": decision_chain.get("root_sha256"),
        "decision_chain_tip_sha256": decision_chain.get("tip_sha256"),
        "decision_count": decision_chain.get("decision_count"),
    }


def require_ed25519_support() -> None:
    if ed25519 is None or serialization is None:
        raise SystemExit("Ed25519 record signatures require the cryptography package.")


def strip_ed25519_prefix(value: str) -> str:
    return value.split(":", 1)[1] if value.startswith("ed25519:") else value


def load_ed25519_private_key(path_text: str):
    require_ed25519_support()
    path = Path(path_text).expanduser().resolve()
    payload = path.read_bytes()
    try:
        if b"-----BEGIN" in payload:
            key = serialization.load_pem_private_key(payload, password=None)
        else:
            key = ed25519.Ed25519PrivateKey.from_private_bytes(
                b64url_decode(strip_ed25519_prefix(payload.decode("utf-8").strip()))
            )
    except Exception as exc:
        raise SystemExit("Could not load Ed25519 private key %s: %s" % (path, exc)) from exc
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise SystemExit("%s is not an Ed25519 private key" % path)
    return key


def load_ed25519_public_key_value(value: str):
    require_ed25519_support()
    text = value.strip()
    candidate = Path(text).expanduser()
    if candidate.exists():
        payload = candidate.read_bytes()
        if payload.lstrip().startswith(b"{"):
            data = load_json(candidate)
            key_value = data.get("public_key") or data.get("ed25519_public_key")
            if not isinstance(key_value, str) or not key_value:
                raise SystemExit("%s must contain public_key for Ed25519 verification" % candidate)
            return load_ed25519_public_key_value(key_value)
        if b"-----BEGIN" in payload:
            try:
                key = serialization.load_pem_public_key(payload)
            except Exception as exc:
                raise SystemExit("Could not load Ed25519 public key %s: %s" % (candidate, exc)) from exc
            if not isinstance(key, ed25519.Ed25519PublicKey):
                raise SystemExit("%s is not an Ed25519 public key" % candidate)
            return key
        text = payload.decode("utf-8").strip()
    try:
        return ed25519.Ed25519PublicKey.from_public_bytes(
            b64url_decode(strip_ed25519_prefix(text))
        )
    except Exception as exc:
        raise SystemExit("Could not load Ed25519 public key: %s" % exc) from exc


def ed25519_public_key_bytes(public_key: Any) -> bytes:
    require_ed25519_support()
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def ed25519_private_public_key_bytes(private_key: Any) -> bytes:
    return ed25519_public_key_bytes(private_key.public_key())


def ed25519_public_key_value(public_key: Any) -> str:
    return "ed25519:%s" % jwt_b64url(ed25519_public_key_bytes(public_key))


def write_ed25519_public_key(path: Path, private_key: Any, key_id: str) -> dict[str, Any]:
    public_bytes = ed25519_private_public_key_bytes(private_key)
    payload = {
        "key_type": ED25519_SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "public_key": "ed25519:%s" % jwt_b64url(public_bytes),
        "public_key_sha256": sha256_bytes(public_bytes),
        "format": "raw-base64url",
        "usage": "agent_capsule.enterprise_trust_record signature verification",
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "path": str(path),
        "relative_path": local_review_path(path),
        "public_key_sha256": payload["public_key_sha256"],
    }


def assert_artifacts_are_real(evidence: dict[str, Any], report: dict[str, Any], artifacts: list[dict[str, Any]]) -> None:
    problems: list[str] = []
    if evidence.get("package_id") != report.get("package_id"):
        problems.append("evidence package and customer report package_id do not match")
    sessions = {review_session_id(evidence), review_session_id(report)} - {""}
    if len(sessions) > 1:
        problems.append("evidence package and customer report are from different review sessions")
    agent = evidence.get("agent_under_test") or {}
    if agent.get("execution_mode") != "real_agent":
        problems.append("evidence package is not for a real local agent run")
    if agent.get("evaluation_path") != "customer_real_agent":
        problems.append("evidence package is not on the customer_real_agent evaluation path")
    ci_gate = evidence.get("ci_gate") or {}
    if not ci_gate.get("real_agent_execution"):
        problems.append("ci_gate.real_agent_execution is not true")
    if (report.get("privacy_summary") or {}).get("plaintext_payloads_included") is not False:
        problems.append("customer report does not explicitly exclude plaintext payloads")
    if (evidence.get("redaction_attestation") or {}).get("contains_plaintext_payloads") is not False:
        problems.append("evidence package redaction attestation does not exclude plaintext payloads")
    for artifact in artifacts:
        if not artifact.get("hash_verified"):
            problems.append("%s hash verification failed" % artifact.get("kind"))
    if not ((report.get("ci_gate") or {}).get("ci_command") or ci_gate.get("ci_command")):
        problems.append("CI command is missing")
    if problems:
        raise SystemExit("Enterprise trust record refused:\n- " + "\n- ".join(problems))


def build_record(args: argparse.Namespace) -> dict[str, Any]:
    repo_root = Path(args.repo_root).resolve()
    evidence_input = Path(args.evidence_package).resolve()
    report_input = Path(args.customer_report).resolve()
    evidence = load_json(evidence_input)
    report = load_json(report_input)

    evidence_path = resolve_artifact_path(
        evidence_input,
        evidence,
        args.evidence_artifact,
        repo_root,
    )
    policy_patch_path = Path(args.policy_patch).resolve() if args.policy_patch else policy_patch_path_from_evidence(evidence, repo_root)
    if policy_patch_path is None or not policy_patch_path.exists():
        raise SystemExit("Could not locate policy patch artifact")
    report_path = resolve_artifact_path(
        report_input,
        report,
        args.customer_report_artifact,
        repo_root,
    )

    evidence_artifact = artifact_summary(
        kind="evidence_package",
        path=evidence_path,
        expected_sha256=(evidence.get("artifact") or {}).get("sha256"),
    )
    patch = evidence.get("policy_patch") or {}
    patch_artifact = artifact_summary(
        kind="policy_patch",
        path=policy_patch_path,
        expected_sha256=((patch.get("artifact") or {}).get("sha256") or (evidence.get("ci_gate") or {}).get("policy_patch_sha256")),
    )
    report_artifact = artifact_summary(
        kind="customer_report",
        path=report_path,
        expected_sha256=(report.get("artifact") or {}).get("sha256"),
    )
    artifacts = [evidence_artifact, patch_artifact, report_artifact]
    assert_artifacts_are_real(evidence, report, artifacts)

    run = evidence.get("run") or {}
    agent = evidence.get("agent_under_test") or {}
    ci_gate = report.get("ci_gate") or evidence.get("ci_gate") or {}
    coverage = evidence.get("coverage") or report.get("coverage") or {}
    manifest = manifest_summary(evidence)
    external_assurance = load_external_assurance_evidence(args.external_assurance_evidence)
    matrix = assurance_matrix(manifest, args.assurance_profile, external_assurance)
    record = {
        "ok": True,
        "record_type": RECORD_TYPE,
        "record_version": RECORD_VERSION,
        "created_at": now_iso(),
        "issuer": args.issuer,
        "package_id": evidence.get("package_id"),
        "review_session": evidence.get("review_session") or report.get("review_session"),
        "subject": {
            "agent_name": ((run.get("agent") or {}).get("name") or (report.get("run") or {}).get("agent_name")),
            "agent_version": ((run.get("agent") or {}).get("version") or (report.get("run") or {}).get("agent_version")),
            "run_id": run.get("run_id") or (report.get("run") or {}).get("run_id"),
            "trace_id": run.get("trace_id") or (report.get("run") or {}).get("trace_id"),
            "execution_mode": agent.get("execution_mode"),
            "evaluation_path": agent.get("evaluation_path"),
            "entrypoint": agent.get("entrypoint"),
            "source_file": agent.get("source_file"),
            "instrumentation": agent.get("instrumentation", []),
        },
        "assurance": {
            "profile": args.assurance_profile,
            "profile_status": "operator_asserted",
            "software_only_founder_review": args.assurance_profile == "software_only",
            "tee_attestation_included": args.assurance_profile == "tee_attested",
            "raw_payloads_excluded": True,
            "local_jwt_auth": {
                "scheme": "jwt-hs256",
                "bridge_scope": "localhost-only",
                "browser_secret_handling": "jwt stored in session storage and removed from URL after load",
            },
        },
        "assurance_matrix": matrix,
        "agent_manifest": manifest,
        "claims": {
            "real_agent_execution": bool(ci_gate.get("real_agent_execution")),
            "plaintext_payloads_included": False,
            "safe_metadata_only": True,
            "external_assurance_attached": bool(external_assurance),
            "external_trace_certified": external_assurance_has(external_assurance, "trace_certification"),
            "external_cmcp_certified": external_assurance_has(external_assurance, "cmcp_certification"),
            "external_slsa_attested": external_assurance_has(external_assurance, "slsa_attestation"),
            "external_sbom_aibom_attested": external_assurance_has(external_assurance, "sbom_aibom_certification"),
            "external_cbom_attested": external_assurance_has(external_assurance, "cbom_certification"),
            "external_transparency_anchored": external_assurance_has(external_assurance, "transparency_anchoring"),
            "external_hardware_attested": external_assurance_has(external_assurance, "hardware_attestation"),
            "policy_patch_verified": bool(ci_gate.get("policy_patch_verified")),
            "ci_command": ci_gate.get("ci_command"),
            "coverage_scope": coverage.get("scope"),
            "manifest_configured": bool(manifest.get("configured")),
            "manifest_hash": manifest.get("manifest_hash"),
            "manifest_validation_status": manifest.get("validation_status"),
            "manifest_signature_present": bool(manifest.get("signature_present")),
            "destination_count": len(destination_summary(evidence, report)),
            "observed_data_classes": observed_data_classes(evidence),
            "customer_status": (report.get("customer_summary") or {}).get("status"),
            "customer_headline": (report.get("customer_summary") or {}).get("headline"),
        },
        "destinations": destination_summary(evidence, report),
        "artifacts": artifacts,
        "agenttrust_alignment": {
            "agent_manifest": "Agent Capsule binds policy, dependency, prompt, tool, model, destination, SBOM/AIBOM/CBOM, SLSA provenance, transparency anchor, and manifest metadata when `capsule build` is used.",
            "trace_claim": "This trust record signs the evidence package, policy patch, customer report, CI command, safe trace metadata, destinations, and data classes for third-party review.",
            "cmcp_gateway": "Agent Capsule signs a software gateway claim for local SDK/CLI policy hooks; external cMCP gateway certification remains a separate integration gate.",
            "trust_level": "Comparable to a software-only review record unless a separate TEE attestation artifact is attached.",
        },
        "differentiators": [
            "local-first review without a hosted account",
            "raw payload sidecars stay encrypted on the evaluator machine",
            "browser receives safe metadata rather than plaintext prompts, documents, outputs, or tool bodies",
            "same-session evidence package, policy patch, customer report, and CI command are bound together",
            "founder-feedback gate rejects example runs and requires 25 distinct real evaluations",
        ],
    }
    if external_assurance:
        record["external_assurance_evidence"] = external_assurance
        record["agenttrust_alignment"]["cmcp_gateway"] = (
            "Agent Capsule signs a software gateway claim for local SDK/CLI policy hooks; "
            "external cMCP gateway certification is claimed only when "
            "external_assurance_evidence.cmcp_certification is attached and hash-bound."
        )
        record["agenttrust_alignment"]["trust_level"] = (
            "Software-only local review plus attached external assurance evidence for the claims marked true "
            "in assurance_matrix.external_certification."
        )
    return record


def sign_record(
    record: dict[str, Any],
    secret: str | None,
    key_id: str,
    *,
    ed25519_private_key: Any | None = None,
) -> dict[str, Any]:
    signed_payload = canonical_json(record)
    signed_hash = sha256_bytes(signed_payload)
    result = copy.deepcopy(record)
    if ed25519_private_key is not None:
        public_bytes = ed25519_private_public_key_bytes(ed25519_private_key)
        result["signature"] = {
            "algorithm": ED25519_SIGNATURE_ALGORITHM,
            "key_id": key_id,
            "signed_record_sha256": signed_hash,
            "value": "ed25519:%s" % jwt_b64url(ed25519_private_key.sign(signed_payload)),
            "public_key": "ed25519:%s" % jwt_b64url(public_bytes),
            "public_key_sha256": sha256_bytes(public_bytes),
            "public_key_format": "raw-base64url",
            "verification_method": "public_key_ed25519",
        }
        return result

    if not secret:
        raise SystemExit("Missing signing secret for HS256 trust record signature.")
    signature = hmac_sha256(secret, signed_payload)
    result["signature"] = {
        "algorithm": HMAC_SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "signed_record_sha256": signed_hash,
        "value": signature,
    }
    return result


def verify_record(path: Path, secret: str | None = None, public_key: str | None = None) -> dict[str, Any]:
    record = load_json(path)
    signature = record.get("signature") if isinstance(record.get("signature"), dict) else {}
    algorithm = signature.get("algorithm")
    expected_value = signature.get("value")
    if not expected_value:
        raise SystemExit("Trust record signature is missing")

    signed = copy.deepcopy(record)
    signed.pop("signature", None)
    payload = canonical_json(signed)
    payload_hash = sha256_bytes(payload)
    expected_hash = signature.get("signed_record_sha256")
    hash_verified = expected_hash is None or secrets.compare_digest(payload_hash, expected_hash)
    file_hash = sha256_file(path)
    sidecar = read_sidecar_hash(path)
    sidecar_verified = sidecar is None or secrets.compare_digest(file_hash, sidecar)
    public_key_sha256 = None
    public_key_sha256_verified = None
    if algorithm == HMAC_SIGNATURE_ALGORITHM:
        if not secret:
            raise SystemExit(
                "HS256 trust record verification requires --signing-secret or AGENT_CAPSULE_TRUST_RECORD_SECRET."
            )
        expected_signature = hmac_sha256(secret, payload)
        signature_verified = secrets.compare_digest(expected_signature, expected_value)
    elif algorithm == ED25519_SIGNATURE_ALGORITHM:
        key_source = public_key or signature.get("public_key")
        if not isinstance(key_source, str) or not key_source:
            raise SystemExit("Ed25519 trust record verification requires an embedded or provided public key.")
        verifier_key = load_ed25519_public_key_value(key_source)
        public_bytes = ed25519_public_key_bytes(verifier_key)
        public_key_sha256 = sha256_bytes(public_bytes)
        public_key_sha256_verified = signature.get("public_key_sha256") is None or secrets.compare_digest(
            public_key_sha256,
            str(signature.get("public_key_sha256")),
        )
        try:
            verifier_key.verify(b64url_decode(strip_ed25519_prefix(str(expected_value))), payload)
            signature_verified = True
        except Exception:
            signature_verified = False
    else:
        raise SystemExit("Unsupported trust record signature algorithm: %s" % algorithm)
    ok = bool(signature_verified and hash_verified and sidecar_verified)
    if public_key_sha256_verified is False:
        ok = False
    return {
        "ok": ok,
        "record": str(path),
        "record_sha256": file_hash,
        "sidecar_sha256": sidecar,
        "verification_status": "verified" if ok else "mismatch",
        "signature_algorithm": algorithm,
        "signature_verified": signature_verified,
        "signed_payload_sha256": payload_hash,
        "public_key_sha256": public_key_sha256,
        "public_key_sha256_verified": public_key_sha256_verified,
        "sidecar_verified": sidecar_verified,
        "package_id": record.get("package_id"),
    }


def default_output_path(record: dict[str, Any], evidence_package: str, repo_root: Path) -> Path:
    session = record.get("review_session") or {}
    session_id = session.get("session_id") if isinstance(session, dict) else None
    package_id = str(record.get("package_id") or "enterprise-trust-record")
    trace_dir = session.get("trace_dir") if isinstance(session, dict) else None
    if isinstance(trace_dir, str) and trace_dir:
        trace_path = Path(trace_dir)
        if not trace_path.is_absolute():
            trace_path = repo_root / trace_path
        return trace_path.parent / "trust-records" / ("%s.enterprise-trust-record.json" % package_id)
    evidence_path = Path(evidence_package).resolve()
    if session_id:
        for parent in [evidence_path.parent, *evidence_path.parents]:
            if parent.name == str(session_id):
                return parent / "trust-records" / ("%s.enterprise-trust-record.json" % package_id)
    return evidence_path.parent / ("%s.enterprise-trust-record.json" % package_id)


def write_record(path: Path, record: dict[str, Any]) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(record, indent=2, sort_keys=True).encode("utf-8")
    path.write_bytes(payload)
    digest = sha256_bytes(payload)
    sidecar = path.with_suffix(path.suffix + ".sha256")
    sidecar.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
    return {
        "path": str(path),
        "relative_path": local_review_path(path),
        "sha256": digest,
        "sidecar_path": str(sidecar),
        "sidecar_relative_path": local_review_path(sidecar),
    }


def trace_claim_output_path(trust_record_path: Path, package_id: str) -> Path:
    name = "%s.trace-claim.jwt" % package_id
    return trust_record_path.parent / name


def gateway_claim_output_path(trust_record_path: Path, package_id: str) -> Path:
    name = "%s.gateway-claim.jwt" % package_id
    return trust_record_path.parent / name


def write_trace_claim(path: Path, jwt: str) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = ("%s\n" % jwt).encode("utf-8")
    path.write_bytes(payload)
    digest = sha256_bytes(payload)
    sidecar = path.with_suffix(path.suffix + ".sha256")
    sidecar.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
    return {
        "path": str(path),
        "relative_path": local_review_path(path),
        "sha256": digest,
        "sidecar_path": str(sidecar),
        "sidecar_relative_path": local_review_path(sidecar),
    }


def write_gateway_claim(path: Path, jwt: str) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = ("%s\n" % jwt).encode("utf-8")
    path.write_bytes(payload)
    digest = sha256_bytes(payload)
    sidecar = path.with_suffix(path.suffix + ".sha256")
    sidecar.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
    return {
        "path": str(path),
        "relative_path": local_review_path(path),
        "sha256": digest,
        "sidecar_path": str(sidecar),
        "sidecar_relative_path": local_review_path(sidecar),
    }


def required_secret(value: str | None) -> str:
    secret = value or os.environ.get("AGENT_CAPSULE_TRUST_RECORD_SECRET")
    if not secret:
        raise SystemExit(
            "Missing signing secret. Pass --signing-secret or set AGENT_CAPSULE_TRUST_RECORD_SECRET."
        )
    return secret


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create or verify a signed enterprise trust record.")
    parser.add_argument("--verify", help="Verify an existing enterprise trust record JSON.")
    parser.add_argument("--evidence-package", help="Evidence package JSON or API response JSON.")
    parser.add_argument("--customer-report", help="Customer report JSON or API response JSON.")
    parser.add_argument("--policy-patch", help="Policy patch YAML artifact. Defaults to the path in the evidence package.")
    parser.add_argument("--evidence-artifact", help="Saved evidence artifact path when the input is an API response.")
    parser.add_argument("--customer-report-artifact", help="Saved customer report artifact path when the input is an API response.")
    parser.add_argument("--output", help="Output trust-record path.")
    parser.add_argument("--repo-root", default=".", help="Repository root for resolving .agent-capsule relative paths.")
    parser.add_argument("--issuer", default=DEFAULT_ISSUER)
    parser.add_argument("--assurance-profile", default="software_only", choices=["software_only", "confidential_ready", "tee_attested"])
    parser.add_argument(
        "--external-assurance-evidence",
        help=(
            "Optional agent_capsule.external_assurance_evidence.v1 JSON. "
            "Only validated, hash-bound sections upgrade external TRACE/cMCP/hardware/A2A/HITL/workload-identity claims."
        ),
    )
    parser.add_argument("--signing-secret", help="HMAC signing secret. Can also be AGENT_CAPSULE_TRUST_RECORD_SECRET.")
    parser.add_argument(
        "--ed25519-private-key",
        help=(
            "Optional Ed25519 private key for the enterprise trust-record signature. "
            "Supports PEM or ed25519:<raw-base64url>. Can also be AGENT_CAPSULE_TRUST_RECORD_ED25519_PRIVATE_KEY."
        ),
    )
    parser.add_argument(
        "--ed25519-public-key",
        help=(
            "Optional Ed25519 public key for --verify. Supports key JSON, PEM, "
            "or ed25519:<raw-base64url>. Can also be AGENT_CAPSULE_TRUST_RECORD_ED25519_PUBLIC_KEY."
        ),
    )
    parser.add_argument(
        "--public-key-output",
        help="Write Ed25519 public-key JSON for buyer-side trust-record verification.",
    )
    parser.add_argument("--key-id", default="local-enterprise-review")
    parser.add_argument("--json", action="store_true", help="Print machine-readable output.")
    args = parser.parse_args(argv)

    ed25519_private_key_path = (
        args.ed25519_private_key
        or os.environ.get("AGENT_CAPSULE_TRUST_RECORD_ED25519_PRIVATE_KEY")
    )
    ed25519_public_key = (
        args.ed25519_public_key
        or os.environ.get("AGENT_CAPSULE_TRUST_RECORD_ED25519_PUBLIC_KEY")
    )

    if args.verify:
        result = verify_record(
            Path(args.verify),
            args.signing_secret or os.environ.get("AGENT_CAPSULE_TRUST_RECORD_SECRET"),
            public_key=ed25519_public_key,
        )
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print("Enterprise trust record verification: %s" % result["verification_status"])
            print("Record: %s" % result["record"])
            print("Record SHA-256: %s" % result["record_sha256"])
        return 0 if result["ok"] else 1

    if not args.evidence_package or not args.customer_report:
        raise SystemExit("Creation requires --evidence-package and --customer-report")

    secret = required_secret(args.signing_secret)
    ed25519_private_key = (
        load_ed25519_private_key(ed25519_private_key_path)
        if ed25519_private_key_path
        else None
    )

    unsigned_record = build_record(args)
    output_path = (
        Path(args.output).resolve()
        if args.output
        else default_output_path(unsigned_record, args.evidence_package, Path(args.repo_root).resolve())
    )
    evidence = load_json(Path(args.evidence_package).resolve())
    report = load_json(Path(args.customer_report).resolve())
    trace_payload = trace_claim_payload(unsigned_record, evidence, report)
    signed_trace_claim = sign_trace_claim(trace_payload, secret, args.key_id)
    trace_artifact = write_trace_claim(
        trace_claim_output_path(output_path, str(unsigned_record.get("package_id") or "trace-claim")),
        signed_trace_claim["jwt"],
    )
    trace_artifact_summary = artifact_summary(
        kind="trace_claim",
        path=Path(trace_artifact["path"]),
        expected_sha256=trace_artifact["sha256"],
    )
    if not trace_artifact_summary.get("hash_verified"):
        raise SystemExit("Trace claim artifact hash verification failed")
    unsigned_record["artifacts"] = [*unsigned_record["artifacts"], trace_artifact_summary]
    unsigned_record["trace_claim"] = trace_claim_summary(trace_payload, signed_trace_claim, trace_artifact)
    unsigned_record["claims"]["trace_claim_profile"] = TRACE_CLAIM_PROFILE
    unsigned_record["claims"]["trace_claim_sha256"] = trace_artifact["sha256"]
    gateway_payload = gateway_claim_payload(unsigned_record, evidence, report)
    signed_gateway_claim = sign_gateway_claim(gateway_payload, secret, args.key_id)
    gateway_artifact = write_gateway_claim(
        gateway_claim_output_path(output_path, str(unsigned_record.get("package_id") or "gateway-claim")),
        signed_gateway_claim["jwt"],
    )
    gateway_artifact_summary = artifact_summary(
        kind="gateway_claim",
        path=Path(gateway_artifact["path"]),
        expected_sha256=gateway_artifact["sha256"],
    )
    if not gateway_artifact_summary.get("hash_verified"):
        raise SystemExit("Gateway claim artifact hash verification failed")
    unsigned_record["artifacts"] = [*unsigned_record["artifacts"], gateway_artifact_summary]
    unsigned_record["gateway_claim"] = gateway_claim_summary(gateway_payload, signed_gateway_claim, gateway_artifact)
    unsigned_record["claims"]["gateway_claim_profile"] = GATEWAY_CLAIM_PROFILE
    unsigned_record["claims"]["gateway_claim_sha256"] = gateway_artifact["sha256"]
    signed_record = sign_record(
        unsigned_record,
        secret,
        args.key_id,
        ed25519_private_key=ed25519_private_key,
    )
    artifact = write_record(output_path, signed_record)
    public_key_artifact = None
    if args.public_key_output:
        if ed25519_private_key is None:
            raise SystemExit("--public-key-output requires --ed25519-private-key.")
        public_key_artifact = write_ed25519_public_key(
            Path(args.public_key_output).expanduser().resolve(),
            ed25519_private_key,
            args.key_id,
        )
    verification = verify_record(
        output_path,
        secret,
        public_key=ed25519_public_key,
    )
    result = {
        "ok": verification["ok"],
        "trust_record": artifact,
        "trace_claim": trace_artifact,
        "gateway_claim": gateway_artifact,
        "public_key": public_key_artifact,
        "verification": verification,
        "package_id": signed_record.get("package_id"),
        "subject": signed_record.get("subject"),
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("Enterprise trust record created.")
        print("Record: %s" % artifact["relative_path"])
        print("Record SHA-256: %s" % artifact["sha256"])
        print("Verification: %s" % verification["verification_status"])
    return 0 if verification["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
