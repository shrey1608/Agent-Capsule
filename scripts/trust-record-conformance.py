#!/usr/bin/env python3
"""Validate Agent Capsule enterprise trust records against the public profile."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import json
import secrets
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
RECORD_SIGNATURE_ALGORITHMS = {HMAC_SIGNATURE_ALGORITHM, ED25519_SIGNATURE_ALGORITHM}
PROFILE_ID = "agent_capsule.enterprise_trust_record.v1"
ASSURANCE_MATRIX_PROFILE = "agent_capsule.enterprise_assurance_matrix.v1"
EXTERNAL_ASSURANCE_EVIDENCE_PROFILE = "agent_capsule.external_assurance_evidence.v1"
GATEWAY_DECISION_AUDIT_CHAIN_PROFILE = "agent_capsule.gateway_decision_audit_chain.v1"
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
REQUIRED_ARTIFACT_KINDS = {"evidence_package", "policy_patch", "customer_report", "trace_claim", "gateway_claim"}
REQUIRED_ALIGNMENT_KEYS = {"agent_manifest", "trace_claim", "cmcp_gateway", "trust_level"}
REQUIRED_ASSURANCE_CHECKS = {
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
SOURCE_CHECKOUT_MARKERS = {
    "source_checkout_example",
    "source_checkout_validation",
    "examples/claims-triage-python",
}
TRACE_TESTS_READINESS_PROFILE = "agent_capsule.trace_tests_readiness.v1"
TRACE_TEST_MODULES = {
    "TR-ENV": "Envelope",
    "TR-SIG": "Signature",
    "TR-RTE": "Runtime",
    "TR-POL": "Policy",
    "TR-TXN": "Transcript",
    "TR-ANC": "Transparency",
    "TR-SCA": "Provenance",
}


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


def hmac_sha256(secret: str, value: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), value, hashlib.sha256).hexdigest()
    return "hmac-sha256:%s" % digest


def b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def read_sidecar_hash(path: Path) -> str | None:
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if not sidecar.exists():
        return None
    text = sidecar.read_text(encoding="utf-8").strip()
    return text.split()[0] if text else None


def decode_jwt_payload(jwt: str) -> dict[str, Any] | None:
    parts = jwt.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def resolve_artifact_file(record_path: Path, *references: Any) -> Path | None:
    candidates: list[Path] = []
    for reference in references:
        if not isinstance(reference, str) or not reference:
            continue
        path = Path(reference)
        if path.is_absolute():
            candidates.append(path)
            continue
        for base in [record_path.parent, *record_path.parents]:
            candidates.append(base / path)
    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return candidate
    return None


def gateway_payload_from_artifact(
    record_path: Path,
    gateway_claim: dict[str, Any],
    gateway_artifact: dict[str, Any] | None,
) -> dict[str, Any] | None:
    artifact_path = resolve_artifact_file(
        record_path,
        gateway_claim.get("jwt_relative_path"),
        gateway_artifact.get("relative_path") if isinstance(gateway_artifact, dict) else None,
        gateway_artifact.get("path") if isinstance(gateway_artifact, dict) else None,
    )
    if artifact_path is None:
        return None
    try:
        jwt = artifact_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return decode_jwt_payload(jwt)


def looks_like_sha256(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    digest = value.split(":", 1)[1]
    return len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)


def looks_like_hmac_sha256(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("hmac-sha256:"):
        return False
    digest = value.split(":", 1)[1]
    return len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)


def strip_ed25519_prefix(value: str) -> str:
    return value.split(":", 1)[1] if value.startswith("ed25519:") else value


def looks_like_ed25519_value(value: Any, expected_bytes: int) -> bool:
    if not isinstance(value, str) or not value.startswith("ed25519:"):
        return False
    try:
        return len(b64url_decode(strip_ed25519_prefix(value))) == expected_bytes
    except Exception:
        return False


def require_ed25519_support() -> bool:
    return ed25519 is not None and serialization is not None


def load_ed25519_public_key_value(value: str):
    if not require_ed25519_support():
        raise ValueError("cryptography package is not available")
    text = value.strip()
    candidate = Path(text).expanduser()
    if candidate.exists():
        payload = candidate.read_bytes()
        if payload.lstrip().startswith(b"{"):
            data = load_json(candidate)
            key_value = data.get("public_key") or data.get("ed25519_public_key")
            if not isinstance(key_value, str) or not key_value:
                raise ValueError("%s must contain public_key" % candidate)
            return load_ed25519_public_key_value(key_value)
        if b"-----BEGIN" in payload:
            key = serialization.load_pem_public_key(payload)
            if not isinstance(key, ed25519.Ed25519PublicKey):
                raise ValueError("%s is not an Ed25519 public key" % candidate)
            return key
        text = payload.decode("utf-8").strip()
    return ed25519.Ed25519PublicKey.from_public_bytes(
        b64url_decode(strip_ed25519_prefix(text))
    )


def ed25519_public_key_bytes(public_key: Any) -> bytes:
    if not require_ed25519_support():
        raise ValueError("cryptography package is not available")
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def external_evidence(record: dict[str, Any]) -> dict[str, Any]:
    value = record.get("external_assurance_evidence")
    return value if isinstance(value, dict) else {}


def external_evidence_section_valid(record: dict[str, Any], section: str) -> bool:
    evidence = external_evidence(record)
    if evidence.get("profile") != EXTERNAL_ASSURANCE_EVIDENCE_PROFILE:
        return False
    value = evidence.get(section)
    if not isinstance(value, dict):
        return False
    accepted_flags = EXTERNAL_ASSURANCE_SECTIONS.get(section, ("attested",))
    issuer = value.get("provider") or value.get("issuer")
    issued_at = value.get("issued_at")
    return (
        any(value.get(flag) is True for flag in accepted_flags)
        and isinstance(issuer, str)
        and bool(issuer.strip())
        and isinstance(issued_at, str)
        and bool(issued_at.strip())
        and looks_like_sha256(value.get("evidence_sha256"))
    )


def check(checks: list[dict[str, Any]], check_id: str, ok: bool, detail: str) -> None:
    checks.append({
        "id": check_id,
        "status": "pass" if ok else "fail",
        "detail": detail,
    })


def checks_passed(checks: list[dict[str, Any]], *check_ids: str) -> bool:
    statuses = {item.get("id"): item.get("status") for item in checks if isinstance(item, dict)}
    return all(statuses.get(check_id) == "pass" for check_id in check_ids)


def check_was_run(checks: list[dict[str, Any]], check_id: str) -> bool:
    return any(item.get("id") == check_id for item in checks if isinstance(item, dict))


def trace_tests_readiness(record: dict[str, Any], checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Map this profile to AgentTrust trace-tests modules without claiming certification."""
    trace_claim = record.get("trace_claim") if isinstance(record.get("trace_claim"), dict) else {}
    gateway_claim = record.get("gateway_claim") if isinstance(record.get("gateway_claim"), dict) else {}
    assurance = record.get("assurance") if isinstance(record.get("assurance"), dict) else {}
    external_trace = (
        trace_claim.get("external_trace_certified") is True
        and external_evidence_section_valid(record, "trace_certification")
    )
    external_cmcp = (
        gateway_claim.get("external_cmcp_certified") is True
        and gateway_claim.get("cmcp_gateway_attested") is True
        and external_evidence_section_valid(record, "cmcp_certification")
    )
    external_hardware = external_evidence_section_valid(record, "hardware_attestation")
    external_transparency = external_evidence_section_valid(record, "transparency_anchoring")

    signature_verified = check_was_run(checks, "signature_verified") and checks_passed(checks, "signature_verified")
    signature_structured = checks_passed(checks, "signature_algorithm", "signed_payload_hash", "signature_value_shape")
    signature_status = "covered" if signature_verified else ("partial" if signature_structured else "blocked")
    signature_detail = (
        "Record signature verifies with provided signing material."
        if signature_verified
        else "Record has a signed payload hash and supported signature shape; provide a signing secret or Ed25519 public key for verifier-side signature proof."
        if signature_structured
        else "Record signature shape is not valid."
    )

    runtime_status = "external_evidence_attached" if external_hardware else (
        "partial" if assurance.get("profile") == "tee_attested" else "not_claimed"
    )
    runtime_detail = (
        "External hardware attestation evidence is hash-bound through external_assurance_evidence."
        if external_hardware
        else "Operator-selected TEE profile is present but not independently verified."
        if assurance.get("profile") == "tee_attested"
        else "No external TEE runtime attestation is claimed."
    )

    policy_status = "external_evidence_attached" if external_cmcp else (
        "partial" if checks_passed(checks, "gateway_claim_mode", "assurance_matrix_policy_gateway") else "blocked"
    )
    policy_detail = (
        "External cMCP gateway evidence is hash-bound through external_assurance_evidence."
        if external_cmcp
        else "Software-local policy hooks, gateway claim, policy decisions, and destination evidence are bound; external cMCP certification is not claimed."
        if policy_status == "partial"
        else "Gateway policy binding failed."
    )

    transcript_status = (
        "partial"
        if checks_passed(
            checks,
            "artifact_kinds",
            "trace_claim_profile",
            "trace_claim_jwt_hash",
            "claim_data_classes",
            "claim_plaintext_excluded",
        )
        else "blocked"
    )

    provenance_status = (
        "covered"
        if checks_passed(
            checks,
            "agent_manifest_hash",
            "agent_manifest_valid",
            "agent_manifest_signed",
            "assurance_matrix_supply_chain",
        )
        else "partial"
        if checks_passed(checks, "assurance_matrix_supply_chain")
        else "blocked"
    )

    modules = [
        {
            "id": "TR-ENV",
            "name": TRACE_TEST_MODULES["TR-ENV"],
            "status": "covered" if checks_passed(checks, "record_type", "record_version", "package_id", "subject_real_agent", "claim_safe_metadata") else "blocked",
            "evidence": ["record_type", "record_version", "package_id", "subject_real_agent", "claim_safe_metadata"],
            "detail": "Agent Capsule enterprise trust-record envelope is present, typed, versioned, real-agent scoped, and safe-metadata only.",
        },
        {
            "id": "TR-SIG",
            "name": TRACE_TEST_MODULES["TR-SIG"],
            "status": signature_status,
            "evidence": ["signature_algorithm", "signed_payload_hash", "signature_value_shape", "signature_verified"],
            "detail": signature_detail,
        },
        {
            "id": "TR-RTE",
            "name": TRACE_TEST_MODULES["TR-RTE"],
            "status": runtime_status,
            "evidence": ["assurance_profile", "assurance_matrix_hardware"],
            "detail": runtime_detail,
        },
        {
            "id": "TR-POL",
            "name": TRACE_TEST_MODULES["TR-POL"],
            "status": policy_status,
            "evidence": ["gateway_claim_mode", "assurance_matrix_policy_gateway"],
            "detail": policy_detail,
        },
        {
            "id": "TR-TXN",
            "name": TRACE_TEST_MODULES["TR-TXN"],
            "status": transcript_status,
            "evidence": ["artifact_kinds", "trace_claim_jwt_hash", "claim_data_classes", "claim_plaintext_excluded"],
            "detail": "Safe trace, data-class, and artifact hashes are bound; raw tool-call transcripts stay local and are not exported in reviewer packets.",
        },
        {
            "id": "TR-ANC",
            "name": TRACE_TEST_MODULES["TR-ANC"],
            "status": "external_evidence_attached" if external_transparency else "not_claimed",
            "evidence": ["external_assurance_evidence.transparency_anchoring"] if external_transparency else [],
            "detail": "External SCITT or transparency anchoring evidence is hash-bound through external_assurance_evidence."
            if external_transparency
            else "SCITT transparency anchoring is not claimed by this local-first profile unless external anchoring evidence is attached.",
        },
        {
            "id": "TR-SCA",
            "name": TRACE_TEST_MODULES["TR-SCA"],
            "status": provenance_status,
            "evidence": ["agent_manifest_signed", "assurance_matrix_supply_chain"],
            "detail": "Supply-chain evidence is manifest-bound when a valid signed manifest is attached; external SLSA/SBOM/AIBOM/CBOM attestation and transparency anchoring remain separate non-claims.",
        },
    ]
    return {
        "profile": TRACE_TESTS_READINESS_PROFILE,
        "source_baseline": {
            "repo": "trace-tests",
            "url": "https://github.com/agentrust-io/trace-tests",
            "modules": TRACE_TEST_MODULES,
        },
        "status": "external_trace_evidence_attached" if external_trace else "readiness_map_only",
        "external_trace_certification_claimed": bool(external_trace),
        "external_trace_tests_passed": bool(external_trace),
        "modules": modules,
        "non_claims": [
            "This readiness map is not a TRACE conformance certificate.",
            "TR-RTE hardware runtime attestation, TR-ANC transparency anchoring, and external TRACE compliance require independent verifier evidence.",
            "Raw prompts, documents, model outputs, and tool payload bodies are not exported to satisfy transcript review.",
        ],
    }


def review_session_id(record: dict[str, Any]) -> str:
    session = record.get("review_session") if isinstance(record.get("review_session"), dict) else {}
    value = session.get("id") or session.get("session_id") or ""
    return str(value)


def path_contains_review_session(path: str, session_id: str) -> bool:
    if not session_id:
        return True
    needle = ".agent-capsule/review-sessions/%s/" % session_id
    return needle in path


def validate_signature(
    record: dict[str, Any],
    signing_secret: str | None,
    ed25519_public_key: str | None,
    checks: list[dict[str, Any]],
) -> None:
    signature = record.get("signature") if isinstance(record.get("signature"), dict) else {}
    algorithm = signature.get("algorithm")
    check(
        checks,
        "signature_algorithm",
        algorithm in RECORD_SIGNATURE_ALGORITHMS,
        "signature.algorithm must be one of %s" % ", ".join(sorted(RECORD_SIGNATURE_ALGORITHMS)),
    )

    unsigned = copy.deepcopy(record)
    unsigned.pop("signature", None)
    payload = canonical_json(unsigned)
    payload_hash = sha256_bytes(payload)
    expected_payload_hash = signature.get("signed_record_sha256")
    check(
        checks,
        "signed_payload_hash",
        looks_like_sha256(expected_payload_hash) and secrets.compare_digest(payload_hash, expected_payload_hash),
        "signature.signed_record_sha256 must match the canonical unsigned record",
    )

    if algorithm == HMAC_SIGNATURE_ALGORITHM:
        check(
            checks,
            "signature_value_shape",
            looks_like_hmac_sha256(signature.get("value")),
            "signature.value must be hmac-sha256:<64 hex chars>",
        )
        if not signing_secret:
            return
        expected = hmac_sha256(signing_secret, payload)
        check(
            checks,
            "signature_verified",
            secrets.compare_digest(expected, signature.get("value", "")),
            "signature.value must verify with the provided signing secret",
        )
        return

    if algorithm != ED25519_SIGNATURE_ALGORITHM:
        check(checks, "signature_value_shape", False, "signature.value must use a supported signature format")
        return

    value_shape_ok = looks_like_ed25519_value(signature.get("value"), 64)
    embedded_public_key = signature.get("public_key")
    embedded_key_shape_ok = looks_like_ed25519_value(embedded_public_key, 32)
    check(
        checks,
        "signature_value_shape",
        value_shape_ok,
        "signature.value must be ed25519:<raw-base64url-64-byte-signature>",
    )
    check(
        checks,
        "signature_public_key",
        bool(ed25519_public_key) or embedded_key_shape_ok,
        "Ed25519 records must include signature.public_key or be checked with --ed25519-public-key",
    )

    if not require_ed25519_support():
        check(
            checks,
            "signature_verified",
            False,
            "Ed25519 verification requires the cryptography package",
        )
        return

    key_source = ed25519_public_key or (embedded_public_key if isinstance(embedded_public_key, str) else None)
    if not key_source or not value_shape_ok:
        check(checks, "signature_public_key_sha256", False, "public key hash cannot be verified without a valid public key")
        check(checks, "signature_verified", False, "signature cannot be verified without a valid public key and signature")
        return

    try:
        verifier_key = load_ed25519_public_key_value(key_source)
        public_bytes = ed25519_public_key_bytes(verifier_key)
        public_key_sha256 = sha256_bytes(public_bytes)
        expected_public_key_sha256 = signature.get("public_key_sha256")
        public_key_hash_ok = looks_like_sha256(expected_public_key_sha256) and secrets.compare_digest(
            public_key_sha256,
            str(expected_public_key_sha256),
        )
        check(
            checks,
            "signature_public_key_sha256",
            public_key_hash_ok,
            "signature.public_key_sha256 must match the Ed25519 public key used for verification",
        )
        verifier_key.verify(
            b64url_decode(strip_ed25519_prefix(str(signature.get("value")))),
            payload,
        )
        signature_verified = True
    except Exception:
        if "signature_public_key_sha256" not in {item["id"] for item in checks}:
            check(
                checks,
                "signature_public_key_sha256",
                False,
                "signature.public_key_sha256 must match the Ed25519 public key used for verification",
            )
        signature_verified = False
    check(
        checks,
        "signature_verified",
        signature_verified,
        "signature.value must verify with the Ed25519 public key",
    )


def validate_artifacts(record: dict[str, Any], checks: list[dict[str, Any]]) -> None:
    artifacts = record.get("artifacts") if isinstance(record.get("artifacts"), list) else []
    kinds = {
        artifact.get("kind")
        for artifact in artifacts
        if isinstance(artifact, dict)
    }
    check(
        checks,
        "artifact_kinds",
        REQUIRED_ARTIFACT_KINDS.issubset(kinds),
        "artifacts must include evidence_package, policy_patch, customer_report, trace_claim, and gateway_claim",
    )
    session_id = review_session_id(record)
    for kind in REQUIRED_ARTIFACT_KINDS:
        artifact = next(
            (
                item
                for item in artifacts
                if isinstance(item, dict) and item.get("kind") == kind
            ),
            None,
        )
        prefix = "artifact_%s" % kind
        if artifact is None:
            check(checks, prefix, False, "%s artifact is missing" % kind)
            continue
        relative_path = artifact.get("relative_path")
        check(
            checks,
            "%s_path" % prefix,
            isinstance(relative_path, str)
            and bool(relative_path)
            and path_contains_review_session(relative_path, session_id),
            "%s artifact must include a same-session relative_path" % kind,
        )
        check(
            checks,
            "%s_sha256" % prefix,
            looks_like_sha256(artifact.get("sha256")),
            "%s artifact must include sha256:<64 hex chars>" % kind,
        )
        check(
            checks,
            "%s_sidecar" % prefix,
            artifact.get("sidecar_sha256") is None or looks_like_sha256(artifact.get("sidecar_sha256")),
            "%s artifact sidecar hash must be absent or a valid SHA-256" % kind,
        )
        check(
            checks,
            "%s_hash_verified" % prefix,
            artifact.get("hash_verified") is True,
            "%s artifact hash_verified must be true" % kind,
        )


def validate_manifest_binding(record: dict[str, Any], claims: dict[str, Any], checks: list[dict[str, Any]]) -> None:
    manifest = record.get("agent_manifest") if isinstance(record.get("agent_manifest"), dict) else {}
    configured = bool(manifest.get("configured") or claims.get("manifest_configured"))
    if not configured:
        check(
            checks,
            "agent_manifest_optional",
            True,
            "agent_manifest may be missing for first local review when no signed manifest is attached",
        )
        return

    manifest_hash = manifest.get("manifest_hash")
    claim_hash = claims.get("manifest_hash")
    validation_status = manifest.get("validation_status")
    claim_validation_status = claims.get("manifest_validation_status")
    signature_present = bool(manifest.get("signature_present"))

    check(
        checks,
        "agent_manifest_hash",
        looks_like_sha256(manifest_hash),
        "configured agent_manifest.manifest_hash must be sha256:<64 hex chars>",
    )
    check(
        checks,
        "agent_manifest_valid",
        validation_status == "valid",
        "configured agent_manifest.validation_status must be valid",
    )
    check(
        checks,
        "agent_manifest_signed",
        signature_present,
        "configured agent_manifest.signature_present must be true",
    )
    check(
        checks,
        "claim_manifest_configured",
        claims.get("manifest_configured") is True,
        "claims.manifest_configured must be true when agent_manifest is configured",
    )
    check(
        checks,
        "claim_manifest_hash",
        looks_like_sha256(claim_hash) and claim_hash == manifest_hash,
        "claims.manifest_hash must match agent_manifest.manifest_hash",
    )
    check(
        checks,
        "claim_manifest_valid",
        claim_validation_status == validation_status,
        "claims.manifest_validation_status must match agent_manifest.validation_status",
    )
    check(
        checks,
        "claim_manifest_signed",
        claims.get("manifest_signature_present") is True,
        "claims.manifest_signature_present must be true when agent_manifest is configured",
    )
    slsa_hash = manifest.get("slsa_provenance_hash")
    slsa_level = manifest.get("slsa_level")
    supply_chain_counts_ok = all(
        isinstance(manifest.get(field), int)
        and not isinstance(manifest.get(field), bool)
        and manifest.get(field) >= 0
        for field in (
            "dependency_hash_count",
            "sbom_hash_count",
            "aibom_hash_count",
            "cbom_hash_count",
            "transparency_log_anchor_count",
        )
    )
    check(
        checks,
        "agent_manifest_supply_chain_fields",
        supply_chain_counts_ok
        and (slsa_hash is None or looks_like_sha256(slsa_hash))
        and (
            slsa_level is None
            or (
                isinstance(slsa_level, int)
                and not isinstance(slsa_level, bool)
                and 0 <= slsa_level <= 4
            )
        ),
        "configured agent_manifest must include valid dependency/SBOM/AIBOM/CBOM/transparency counts and optional SLSA provenance hash/level",
    )


def validate_trace_claim_binding(record: dict[str, Any], claims: dict[str, Any], checks: list[dict[str, Any]]) -> None:
    trace_claim = record.get("trace_claim") if isinstance(record.get("trace_claim"), dict) else {}
    artifacts = record.get("artifacts") if isinstance(record.get("artifacts"), list) else []
    trace_artifact = next(
        (
            item
            for item in artifacts
            if isinstance(item, dict) and item.get("kind") == "trace_claim"
        ),
        None,
    )
    trace_sha = trace_claim.get("jwt_sha256")
    artifact_sha = trace_artifact.get("sha256") if isinstance(trace_artifact, dict) else None
    check(
        checks,
        "trace_claim_profile",
        trace_claim.get("profile") == "agent_capsule.trace_claim.v1",
        "trace_claim.profile must be agent_capsule.trace_claim.v1",
    )
    check(
        checks,
        "trace_claim_type",
        trace_claim.get("claim_type") == "agent_capsule.trace_claim",
        "trace_claim.claim_type must be agent_capsule.trace_claim",
    )
    check(
        checks,
        "trace_claim_jwt_hash",
        looks_like_sha256(trace_sha) and trace_sha == artifact_sha,
        "trace_claim.jwt_sha256 must match the trace_claim artifact sha256",
    )
    check(
        checks,
        "trace_claim_payload_hash",
        looks_like_sha256(trace_claim.get("payload_sha256")),
        "trace_claim.payload_sha256 must be sha256:<64 hex chars>",
    )
    check(
        checks,
        "trace_claim_signature_algorithm",
        trace_claim.get("signature_algorithm") == SIGNATURE_ALGORITHM,
        "trace_claim.signature_algorithm must be HS256",
    )
    check(
        checks,
        "trace_claim_external_certification",
        trace_claim.get("external_trace_certified") is False
        or (
            trace_claim.get("external_trace_certified") is True
            and external_evidence_section_valid(record, "trace_certification")
        ),
        "trace_claim must only claim external TRACE certification with valid external evidence",
    )
    check(
        checks,
        "claim_trace_claim_hash",
        claims.get("trace_claim_profile") == trace_claim.get("profile")
        and claims.get("trace_claim_sha256") == trace_sha,
        "claims must mirror trace_claim profile and JWT hash",
    )


def validate_gateway_claim_binding(
    record: dict[str, Any],
    claims: dict[str, Any],
    checks: list[dict[str, Any]],
    record_path: Path,
) -> None:
    gateway_claim = record.get("gateway_claim") if isinstance(record.get("gateway_claim"), dict) else {}
    artifacts = record.get("artifacts") if isinstance(record.get("artifacts"), list) else []
    cmcp_evidence_valid = external_evidence_section_valid(record, "cmcp_certification")
    gateway_artifact = next(
        (
            item
            for item in artifacts
            if isinstance(item, dict) and item.get("kind") == "gateway_claim"
        ),
        None,
    )
    gateway_sha = gateway_claim.get("jwt_sha256")
    artifact_sha = gateway_artifact.get("sha256") if isinstance(gateway_artifact, dict) else None
    gateway_payload = gateway_payload_from_artifact(record_path, gateway_claim, gateway_artifact)
    signed_decision_chain = (
        gateway_payload.get("decision_audit_chain")
        if isinstance(gateway_payload, dict) and isinstance(gateway_payload.get("decision_audit_chain"), dict)
        else None
    )
    check(
        checks,
        "gateway_claim_profile",
        gateway_claim.get("profile") == "agent_capsule.gateway_claim.v1",
        "gateway_claim.profile must be agent_capsule.gateway_claim.v1",
    )
    check(
        checks,
        "gateway_claim_type",
        gateway_claim.get("claim_type") == "agent_capsule.gateway_claim",
        "gateway_claim.claim_type must be agent_capsule.gateway_claim",
    )
    check(
        checks,
        "gateway_claim_jwt_hash",
        looks_like_sha256(gateway_sha) and gateway_sha == artifact_sha,
        "gateway_claim.jwt_sha256 must match the gateway_claim artifact sha256",
    )
    check(
        checks,
        "gateway_claim_payload_hash",
        looks_like_sha256(gateway_claim.get("payload_sha256")),
        "gateway_claim.payload_sha256 must be sha256:<64 hex chars>",
    )
    check(
        checks,
        "gateway_claim_signature_algorithm",
        gateway_claim.get("signature_algorithm") == SIGNATURE_ALGORITHM,
        "gateway_claim.signature_algorithm must be HS256",
    )
    check(
        checks,
        "gateway_claim_mode",
        gateway_claim.get("gateway_mode") == "software_local_policy_hooks"
        and (
            gateway_claim.get("external_cmcp_certified") is False
            or (
                gateway_claim.get("external_cmcp_certified") is True
                and gateway_claim.get("cmcp_gateway_attested") is True
                and cmcp_evidence_valid
            )
        ),
        "gateway_claim must state software_local_policy_hooks and only claim external cMCP certification with valid evidence",
    )
    decision_count = gateway_claim.get("decision_count")
    check(
        checks,
        "gateway_claim_decision_audit_chain",
        gateway_claim.get("decision_audit_chain_profile") == GATEWAY_DECISION_AUDIT_CHAIN_PROFILE
        and looks_like_sha256(gateway_claim.get("decision_chain_root_sha256"))
        and looks_like_sha256(gateway_claim.get("decision_chain_tip_sha256"))
        and isinstance(decision_count, int)
        and not isinstance(decision_count, bool)
        and decision_count >= 0,
        "gateway_claim must include a valid gateway decision audit-chain profile, root, tip, and decision count",
    )
    if signed_decision_chain is not None:
        check(
            checks,
            "gateway_claim_signed_decision_audit_chain",
            signed_decision_chain.get("profile") == gateway_claim.get("decision_audit_chain_profile")
            and signed_decision_chain.get("root_sha256") == gateway_claim.get("decision_chain_root_sha256")
            and signed_decision_chain.get("tip_sha256") == gateway_claim.get("decision_chain_tip_sha256")
            and signed_decision_chain.get("decision_count") == gateway_claim.get("decision_count"),
            "gateway_claim decision audit-chain summary must match the signed JWT payload",
        )
    else:
        check(
            checks,
            "gateway_claim_signed_decision_audit_chain",
            True,
            "gateway_claim JWT payload was not available locally; summary shape was still validated",
        )
    check(
        checks,
        "claim_gateway_claim_hash",
        claims.get("gateway_claim_profile") == gateway_claim.get("profile")
        and claims.get("gateway_claim_sha256") == gateway_sha,
        "claims must mirror gateway_claim profile and JWT hash",
    )


def validate_assurance_matrix(record: dict[str, Any], checks: list[dict[str, Any]]) -> None:
    matrix = record.get("assurance_matrix") if isinstance(record.get("assurance_matrix"), dict) else {}
    matrix_checks = matrix.get("checks") if isinstance(matrix.get("checks"), dict) else {}
    external = matrix.get("external_certification") if isinstance(matrix.get("external_certification"), dict) else {}
    check(
        checks,
        "assurance_matrix_profile",
        matrix.get("profile") == ASSURANCE_MATRIX_PROFILE,
        "assurance_matrix.profile must be %s" % ASSURANCE_MATRIX_PROFILE,
    )
    check(
        checks,
        "assurance_matrix_checks",
        REQUIRED_ASSURANCE_CHECKS.issubset(set(matrix_checks.keys())),
        "assurance_matrix.checks must cover identity, trace, policy, supply chain, model config, prompt/tool inventory, A2A, HITL, workload identity, gateway, runtime, hardware, plaintext, and auth posture",
    )
    agent_identity = matrix_checks.get("agent_identity") if isinstance(matrix_checks.get("agent_identity"), dict) else {}
    check(
        checks,
        "assurance_matrix_identity_status",
        agent_identity.get("status") in {"signed_manifest_bound", "observed_trace_subject"},
        "agent_identity status must be signed_manifest_bound or observed_trace_subject",
    )
    trace = matrix_checks.get("trace_evidence") if isinstance(matrix_checks.get("trace_evidence"), dict) else {}
    policy = matrix_checks.get("tool_policy_enforcement") if isinstance(matrix_checks.get("tool_policy_enforcement"), dict) else {}
    supply_chain = matrix_checks.get("supply_chain_provenance") if isinstance(matrix_checks.get("supply_chain_provenance"), dict) else {}
    model_config = matrix_checks.get("model_configuration") if isinstance(matrix_checks.get("model_configuration"), dict) else {}
    prompt_tools = matrix_checks.get("prompt_tool_inventory") if isinstance(matrix_checks.get("prompt_tool_inventory"), dict) else {}
    retrieval_corpus = matrix_checks.get("retrieval_corpus_inventory") if isinstance(matrix_checks.get("retrieval_corpus_inventory"), dict) else {}
    memory_baseline = matrix_checks.get("memory_baseline_inventory") if isinstance(matrix_checks.get("memory_baseline_inventory"), dict) else {}
    delegation_chain = matrix_checks.get("delegation_chain_inventory") if isinstance(matrix_checks.get("delegation_chain_inventory"), dict) else {}
    hitl_policy = matrix_checks.get("hitl_policy_inventory") if isinstance(matrix_checks.get("hitl_policy_inventory"), dict) else {}
    a2a = matrix_checks.get("a2a_delegation") if isinstance(matrix_checks.get("a2a_delegation"), dict) else {}
    hitl = matrix_checks.get("hitl_approval_controls") if isinstance(matrix_checks.get("hitl_approval_controls"), dict) else {}
    workload_identity = matrix_checks.get("workload_identity") if isinstance(matrix_checks.get("workload_identity"), dict) else {}
    gateway = matrix_checks.get("protocol_gateway_attestation") if isinstance(matrix_checks.get("protocol_gateway_attestation"), dict) else {}
    hardware = matrix_checks.get("hardware_attestation") if isinstance(matrix_checks.get("hardware_attestation"), dict) else {}
    plaintext = matrix_checks.get("plaintext_exclusion") if isinstance(matrix_checks.get("plaintext_exclusion"), dict) else {}
    auth = matrix_checks.get("auth_posture") if isinstance(matrix_checks.get("auth_posture"), dict) else {}
    assurance = record.get("assurance") if isinstance(record.get("assurance"), dict) else {}
    attached_external = external_evidence(record)
    trace_evidence_valid = external_evidence_section_valid(record, "trace_certification")
    cmcp_evidence_valid = external_evidence_section_valid(record, "cmcp_certification")
    hardware_evidence_valid = external_evidence_section_valid(record, "hardware_attestation")
    slsa_evidence_valid = external_evidence_section_valid(record, "slsa_attestation")
    sbom_aibom_evidence_valid = external_evidence_section_valid(record, "sbom_aibom_certification")
    cbom_evidence_valid = external_evidence_section_valid(record, "cbom_certification")
    transparency_evidence_valid = external_evidence_section_valid(record, "transparency_anchoring")
    a2a_evidence_valid = external_evidence_section_valid(record, "a2a_delegation")
    hitl_evidence_valid = external_evidence_section_valid(record, "hitl_audit")
    workload_identity_evidence_valid = external_evidence_section_valid(record, "workload_identity")
    if attached_external:
        check(
            checks,
            "external_assurance_evidence_profile",
            attached_external.get("profile") == EXTERNAL_ASSURANCE_EVIDENCE_PROFILE,
            "external_assurance_evidence.profile must be %s when attached" % EXTERNAL_ASSURANCE_EVIDENCE_PROFILE,
        )
    check(
        checks,
        "assurance_matrix_trace_external",
        trace.get("status") == "signed_profile_claim"
        and (
            trace.get("external_trace_certified") is False
            or (trace.get("external_trace_certified") is True and trace_evidence_valid)
        ),
        "trace_evidence must be a signed profile claim and only claim external TRACE certification with valid evidence",
    )
    check(
        checks,
        "assurance_matrix_policy_gateway",
        policy.get("status") == "software_local_policy_hooks"
        and (
            (
                policy.get("external_cmcp_certified") is False
                and gateway.get("cmcp_gateway_attested") is False
            )
            or (
                policy.get("external_cmcp_certified") is True
                and gateway.get("cmcp_gateway_attested") is True
                and cmcp_evidence_valid
            )
        ),
        "policy and gateway posture must be software-local and only claim external cMCP attestation with valid evidence",
    )
    check(
        checks,
        "assurance_matrix_supply_chain",
        supply_chain.get("status") in {"signed_manifest_bound", "not_configured"}
        and isinstance(supply_chain.get("dependency_hash_count", 0), int)
        and not isinstance(supply_chain.get("dependency_hash_count", 0), bool)
        and supply_chain.get("dependency_hash_count", 0) >= 0
        and isinstance(supply_chain.get("sbom_hash_count", 0), int)
        and not isinstance(supply_chain.get("sbom_hash_count", 0), bool)
        and supply_chain.get("sbom_hash_count", 0) >= 0
        and isinstance(supply_chain.get("aibom_hash_count", 0), int)
        and not isinstance(supply_chain.get("aibom_hash_count", 0), bool)
        and supply_chain.get("aibom_hash_count", 0) >= 0
        and isinstance(supply_chain.get("cbom_hash_count", 0), int)
        and not isinstance(supply_chain.get("cbom_hash_count", 0), bool)
        and supply_chain.get("cbom_hash_count", 0) >= 0
        and isinstance(supply_chain.get("transparency_log_anchor_count", 0), int)
        and not isinstance(supply_chain.get("transparency_log_anchor_count", 0), bool)
        and supply_chain.get("transparency_log_anchor_count", 0) >= 0
        and (
            supply_chain.get("slsa_provenance_hash") is None
            or looks_like_sha256(supply_chain.get("slsa_provenance_hash"))
        )
        and (
            supply_chain.get("slsa_level") is None
            or (
                isinstance(supply_chain.get("slsa_level"), int)
                and not isinstance(supply_chain.get("slsa_level"), bool)
                and 0 <= supply_chain.get("slsa_level") <= 4
            )
        )
        and (
            supply_chain.get("external_slsa_attested") is False
            or (supply_chain.get("external_slsa_attested") is True and slsa_evidence_valid)
        )
        and (
            supply_chain.get("external_sbom_aibom_attested") is False
            or (supply_chain.get("external_sbom_aibom_attested") is True and sbom_aibom_evidence_valid)
        )
        and (
            supply_chain.get("external_cbom_attested") is False
            or (supply_chain.get("external_cbom_attested") is True and cbom_evidence_valid)
        )
        and (
            supply_chain.get("external_transparency_anchored") is False
            or (supply_chain.get("external_transparency_anchored") is True and transparency_evidence_valid)
        ),
        "supply-chain provenance must be manifest-bound or explicitly not configured with valid SBOM/AIBOM/CBOM/SLSA/transparency evidence fields and only claim external attestation with valid evidence",
    )
    check(
        checks,
        "assurance_matrix_model_configuration",
        model_config.get("status") in {"manifest_bound", "not_configured"},
        "model configuration must be manifest-bound or explicitly not configured",
    )
    check(
        checks,
        "assurance_matrix_prompt_tool_inventory",
        prompt_tools.get("status") in {"manifest_bound", "not_configured"},
        "prompt/tool inventory must be manifest-bound or explicitly not configured",
    )
    check(
        checks,
        "assurance_matrix_retrieval_corpus_inventory",
        retrieval_corpus.get("status") in {"manifest_bound", "not_configured"},
        "retrieval corpus inventory must be manifest-bound or explicitly not configured",
    )
    check(
        checks,
        "assurance_matrix_memory_baseline_inventory",
        memory_baseline.get("status") in {"manifest_bound", "not_configured"},
        "memory baseline inventory must be manifest-bound or explicitly not configured",
    )
    check(
        checks,
        "assurance_matrix_delegation_chain_inventory",
        delegation_chain.get("status") in {"manifest_bound", "not_configured"},
        "delegation chain inventory must be manifest-bound or explicitly not configured",
    )
    check(
        checks,
        "assurance_matrix_hitl_policy_inventory",
        hitl_policy.get("status") in {"manifest_bound", "not_configured"},
        "HITL policy inventory must be manifest-bound or explicitly not configured",
    )
    check(
        checks,
        "assurance_matrix_a2a_delegation",
        (
            a2a.get("status") == "not_observed"
            and a2a.get("external_a2a_attested") is False
        )
        or (
            a2a.get("status") == "signed_delegation_bound"
            and a2a.get("external_a2a_attested") is True
            and a2a_evidence_valid
        ),
        "A2A delegation must not be claimed without signed delegation evidence",
    )
    check(
        checks,
        "assurance_matrix_hitl",
        (
            hitl.get("status") == "policy_response_bound"
            and hitl.get("external_hitl_audit_attested") is False
        )
        or (
            hitl.get("status") == "externally_audited_policy_response"
            and hitl.get("external_hitl_audit_attested") is True
            and hitl_evidence_valid
        ),
        "HITL controls must be bound to policy response evidence and only claim external audit attestation with valid evidence",
    )
    check(
        checks,
        "assurance_matrix_workload_identity",
        (
            workload_identity.get("status") == "localhost_jwt_subject"
            and workload_identity.get("external_workload_identity_attested") is False
        )
        or (
            workload_identity.get("status") == "external_identity_bound"
            and workload_identity.get("external_workload_identity_attested") is True
            and workload_identity_evidence_valid
        ),
        "workload identity must be localhost JWT subject only unless valid external identity evidence is attached",
    )
    check(
        checks,
        "assurance_matrix_hardware",
        (
            hardware.get("hardware_attestation_included") is False
            and external.get("hardware_attested") is False
        )
        or (
            assurance.get("profile") == "tee_attested"
            and hardware.get("hardware_attestation_included") is True
            and external.get("hardware_attested") is False
        )
        or (
            hardware.get("hardware_attestation_included") is True
            and external.get("hardware_attested") is True
            and hardware.get("external_hardware_attested") is True
            and hardware_evidence_valid
        ),
        "hardware attestation must be absent, operator-asserted TEE profile only, or backed by valid external evidence",
    )
    check(
        checks,
        "assurance_matrix_plaintext",
        plaintext.get("status") == "verified_safe_metadata_only"
        and plaintext.get("plaintext_payloads_included") is False,
        "plaintext exclusion must be verified safe metadata only",
    )
    check(
        checks,
        "assurance_matrix_auth",
        auth.get("status") == "localhost_jwt_hs256"
        and auth.get("raw_session_token_default") is False,
        "auth posture must be localhost JWT with raw session-token auth off by default",
    )
    check(
        checks,
        "assurance_matrix_external_certification",
        (external.get("trace_certified") is False or (external.get("trace_certified") is True and trace_evidence_valid))
        and (external.get("cmcp_certified") is False or (external.get("cmcp_certified") is True and cmcp_evidence_valid))
        and (external.get("slsa_attested") is False or (external.get("slsa_attested") is True and slsa_evidence_valid))
        and (
            external.get("sbom_aibom_attested") is False
            or (external.get("sbom_aibom_attested") is True and sbom_aibom_evidence_valid)
        )
        and (external.get("cbom_attested") is False or (external.get("cbom_attested") is True and cbom_evidence_valid))
        and (
            external.get("transparency_anchored") is False
            or (external.get("transparency_anchored") is True and transparency_evidence_valid)
        )
        and (external.get("hardware_attested") is False or (external.get("hardware_attested") is True and hardware_evidence_valid)),
        "external TRACE, cMCP, SLSA, SBOM/AIBOM, CBOM, transparency, and hardware claims must not be made without valid external evidence",
    )


def validate_record(
    record_path: Path,
    signing_secret: str | None = None,
    ed25519_public_key: str | None = None,
) -> dict[str, Any]:
    record = load_json(record_path)
    checks: list[dict[str, Any]] = []

    file_hash = sha256_bytes(record_path.read_bytes())
    sidecar_hash = read_sidecar_hash(record_path)
    check(
        checks,
        "record_sidecar_hash",
        sidecar_hash is not None and secrets.compare_digest(file_hash, sidecar_hash),
        "record .sha256 sidecar must exist and match the record file",
    )
    check(checks, "record_type", record.get("record_type") == RECORD_TYPE, "record_type must be %s" % RECORD_TYPE)
    check(checks, "record_version", record.get("record_version") == RECORD_VERSION, "record_version must be %s" % RECORD_VERSION)
    check(
        checks,
        "package_id",
        isinstance(record.get("package_id"), str) and record["package_id"].startswith("evidence_"),
        "package_id must identify an evidence package",
    )

    subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
    check(checks, "subject_run_id", isinstance(subject.get("run_id"), str) and subject["run_id"].startswith("run_"), "subject.run_id is required")
    check(checks, "subject_trace_id", isinstance(subject.get("trace_id"), str) and subject["trace_id"], "subject.trace_id is required")
    check(checks, "subject_real_agent", subject.get("execution_mode") == "real_agent", "subject.execution_mode must be real_agent")
    check(checks, "subject_customer_path", subject.get("evaluation_path") == "customer_real_agent", "subject.evaluation_path must be customer_real_agent")
    instrumentation = subject.get("instrumentation") if isinstance(subject.get("instrumentation"), list) else []
    check(checks, "subject_instrumentation", bool(instrumentation), "subject.instrumentation must be non-empty")

    assurance = record.get("assurance") if isinstance(record.get("assurance"), dict) else {}
    check(checks, "assurance_profile", assurance.get("profile") in {"software_only", "confidential_ready", "tee_attested"}, "assurance.profile must be supported")
    check(checks, "raw_payloads_excluded", assurance.get("raw_payloads_excluded") is True, "assurance.raw_payloads_excluded must be true")
    local_auth = assurance.get("local_jwt_auth") if isinstance(assurance.get("local_jwt_auth"), dict) else {}
    check(checks, "local_jwt_auth", local_auth.get("scheme") == "jwt-hs256" and local_auth.get("bridge_scope") == "localhost-only", "local auth posture must be localhost JWT HS256")

    claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
    check(checks, "claim_real_agent", claims.get("real_agent_execution") is True, "claims.real_agent_execution must be true")
    check(checks, "claim_plaintext_excluded", claims.get("plaintext_payloads_included") is False, "claims.plaintext_payloads_included must be false")
    check(checks, "claim_safe_metadata", claims.get("safe_metadata_only") is True, "claims.safe_metadata_only must be true")
    check(checks, "claim_policy_patch", claims.get("policy_patch_verified") is True, "claims.policy_patch_verified must be true")
    check(checks, "claim_ci_command", isinstance(claims.get("ci_command"), str) and "agent_capsule_cli ci check" in claims["ci_command"], "claims.ci_command must include agent_capsule_cli ci check")
    observed_data_classes = claims.get("observed_data_classes") if isinstance(claims.get("observed_data_classes"), list) else []
    check(checks, "claim_data_classes", bool(observed_data_classes), "claims.observed_data_classes must be non-empty")

    validate_manifest_binding(record, claims, checks)
    validate_trace_claim_binding(record, claims, checks)
    validate_gateway_claim_binding(record, claims, checks, record_path)
    validate_assurance_matrix(record, checks)

    destinations = record.get("destinations") if isinstance(record.get("destinations"), list) else []
    check(checks, "destination_count", len(destinations) == claims.get("destination_count") and len(destinations) > 0, "destination_count must match non-empty destinations")
    check(
        checks,
        "destination_fields",
        all(isinstance(item, dict) and item.get("id") and item.get("domain") and item.get("egress_risk") for item in destinations),
        "each destination must include id, domain, and egress_risk",
    )

    validate_artifacts(record, checks)

    alignment = record.get("agenttrust_alignment") if isinstance(record.get("agenttrust_alignment"), dict) else {}
    check(
        checks,
        "agenttrust_alignment",
        REQUIRED_ALIGNMENT_KEYS.issubset(set(alignment.keys())),
        "agenttrust_alignment must include manifest, trace, gateway, and trust-level fields",
    )
    differentiators = record.get("differentiators") if isinstance(record.get("differentiators"), list) else []
    check(checks, "differentiators", bool(differentiators), "differentiators must be present")

    serialized = json.dumps(record, sort_keys=True)
    check(
        checks,
        "no_source_checkout_markers",
        not any(marker in serialized for marker in SOURCE_CHECKOUT_MARKERS),
        "record must not contain source-checkout/example markers",
    )

    validate_signature(record, signing_secret, ed25519_public_key, checks)
    ok = all(item["status"] == "pass" for item in checks)
    return {
        "ok": ok,
        "profile": PROFILE_ID,
        "record": str(record_path),
        "record_sha256": file_hash,
        "sidecar_sha256": sidecar_hash,
        "package_id": record.get("package_id"),
        "subject": subject,
        "checks": checks,
        "trace_tests_readiness": trace_tests_readiness(record, checks),
        "summary": "%s/%s checks passed" % (
            sum(1 for item in checks if item["status"] == "pass"),
            len(checks),
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate an Agent Capsule enterprise trust record conformance profile.")
    parser.add_argument("record", help="Path to an enterprise trust record JSON file.")
    parser.add_argument("--signing-secret", help="Optional HS256 signing secret for signature verification.")
    parser.add_argument(
        "--ed25519-public-key",
        help="Optional Ed25519 public key JSON, PEM, or ed25519:<raw-base64url> for public signature verification.",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable conformance results.")
    args = parser.parse_args(argv)

    result = validate_record(Path(args.record), args.signing_secret, args.ed25519_public_key)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        status = "passed" if result["ok"] else "failed"
        print("Trust record conformance %s: %s" % (status, result["profile"]))
        print("Record: %s" % result["record"])
        print("Record SHA-256: %s" % result["record_sha256"])
        print(result["summary"])
        for item in result["checks"]:
            prefix = "ok" if item["status"] == "pass" else "fail"
            print("%s %s: %s" % (prefix, item["id"], item["detail"]))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
