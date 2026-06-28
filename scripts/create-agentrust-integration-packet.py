#!/usr/bin/env python3
"""Create or verify an AgentTrust-style integration packet from a trust record."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_ROOT = Path(".agent-capsule/agentrust-integration-packets")
PACKET_TYPE = "agent_capsule.agentrust_integration_packet"
PACKET_VERSION = 1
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
REQUIRED_ARTIFACT_KINDS = {
    "evidence_package",
    "policy_patch",
    "customer_report",
    "trace_claim",
    "gateway_claim",
}
AGENTTRUST_INTEGRATION_KEYS = {
    "name",
    "vendor",
    "integrates_with",
    "description",
    "maintainer",
    "repository",
    "homepage",
    "license",
    "tier",
    "trace_conformance_level",
    "tested_against",
}
AGENTTRUST_REQUIRED_INTEGRATION_KEYS = {
    "name",
    "vendor",
    "integrates_with",
    "description",
    "maintainer",
    "repository",
    "license",
    "tier",
}
AGENTTRUST_TARGETS = {"cmcp", "trace", "agent-manifest"}
AGENTTRUST_TESTED_AGAINST_KEYS = {"cmcp-runtime", "agentrust-trace", "agent-manifest"}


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


def sha256_bytes(value: bytes) -> str:
    return "sha256:%s" % hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_sidecar_hash(path: Path) -> str | None:
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if not sidecar.exists():
        return None
    text = sidecar.read_text(encoding="utf-8").strip()
    return text.split()[0] if text else None


def looks_like_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def gateway_decision_chain_summary_valid(gateway_claim: dict[str, Any]) -> bool:
    decision_count = gateway_claim.get("decision_count")
    return (
        gateway_claim.get("decision_audit_chain_profile") == GATEWAY_DECISION_AUDIT_CHAIN_PROFILE
        and looks_like_sha256(gateway_claim.get("decision_chain_root_sha256"))
        and looks_like_sha256(gateway_claim.get("decision_chain_tip_sha256"))
        and isinstance(decision_count, int)
        and not isinstance(decision_count, bool)
        and decision_count >= 0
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


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return slug or "agent-capsule"


def local_path(path: Path) -> str:
    parts = Path(path).parts
    for index, part in enumerate(parts):
        if part == ".agent-capsule":
            return Path(*parts[index:]).as_posix()
    return Path(path).as_posix()


def yaml_scalar(value: Any) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return json.dumps(str(value))


def validate_agenttrust_integration_manifest(manifest: dict[str, Any]) -> None:
    """Local guard for the public agentrust-io integrations schema shape."""
    extra = sorted(set(manifest) - AGENTTRUST_INTEGRATION_KEYS)
    if extra:
        raise SystemExit("integration manifest has schema-disallowed keys: %s" % ", ".join(extra))
    missing = sorted(AGENTTRUST_REQUIRED_INTEGRATION_KEYS - set(manifest))
    if missing:
        raise SystemExit("integration manifest is missing required keys: %s" % ", ".join(missing))

    for key in ("name", "vendor"):
        value = manifest.get(key)
        if not isinstance(value, str) or not (2 <= len(value) <= 64):
            raise SystemExit("integration manifest %s must be a 2-64 character string" % key)
    description = manifest.get("description")
    if not isinstance(description, str) or not (10 <= len(description) <= 200):
        raise SystemExit("integration manifest description must be a 10-200 character string")

    integrates_with = manifest.get("integrates_with")
    if (
        not isinstance(integrates_with, list)
        or not integrates_with
        or not all(isinstance(item, str) and item in AGENTTRUST_TARGETS for item in integrates_with)
        or len(set(integrates_with)) != len(integrates_with)
    ):
        raise SystemExit("integration manifest integrates_with must list unique AgentTrust targets")
    if "trace" in integrates_with and manifest.get("trace_conformance_level") is None:
        raise SystemExit(
            "AgentTrust integration submissions that include trace must declare trace_conformance_level after trace-tests pass"
        )
    if "trace" not in integrates_with and manifest.get("trace_conformance_level") is not None:
        raise SystemExit("trace_conformance_level requires integrates_with to include trace")

    maintainer = manifest.get("maintainer")
    if not isinstance(maintainer, dict):
        raise SystemExit("integration manifest maintainer must be an object")
    maintainer_extra = sorted(set(maintainer) - {"github", "email"})
    if maintainer_extra:
        raise SystemExit("integration maintainer has schema-disallowed keys: %s" % ", ".join(maintainer_extra))
    github = maintainer.get("github")
    if not isinstance(github, str) or re.fullmatch(r"[A-Za-z0-9-]{1,39}", github) is None:
        raise SystemExit("integration maintainer.github must be a valid GitHub username")
    email = maintainer.get("email")
    if email is not None and (not isinstance(email, str) or "@" not in email):
        raise SystemExit("integration maintainer.email must be an email string when provided")

    for key in ("repository", "homepage"):
        value = manifest.get(key)
        if value is not None and (not isinstance(value, str) or not value.startswith("https://")):
            raise SystemExit("integration manifest %s must start with https://" % key)
    license_value = manifest.get("license")
    if not isinstance(license_value, str) or len(license_value) < 2:
        raise SystemExit("integration manifest license must be an SPDX identifier")
    if manifest.get("tier") != "community":
        raise SystemExit("new AgentTrust integration packets must use tier: community; maintainers set verified")
    trace_level = manifest.get("trace_conformance_level")
    if trace_level is not None and (not isinstance(trace_level, int) or trace_level < 0 or trace_level > 2):
        raise SystemExit("trace_conformance_level must be 0, 1, or 2")

    tested_against = manifest.get("tested_against")
    if tested_against is not None:
        if not isinstance(tested_against, dict):
            raise SystemExit("tested_against must be an object")
        tested_extra = sorted(set(tested_against) - AGENTTRUST_TESTED_AGAINST_KEYS)
        if tested_extra:
            raise SystemExit("tested_against has schema-disallowed keys: %s" % ", ".join(tested_extra))
        if not all(isinstance(value, str) and value for value in tested_against.values()):
            raise SystemExit("tested_against values must be non-empty strings")


def render_simple_yaml(value: dict[str, Any], indent: int = 0) -> str:
    lines: list[str] = []
    prefix = " " * indent
    for key, item in value.items():
        if isinstance(item, dict):
            lines.append("%s%s:" % (prefix, key))
            lines.append(render_simple_yaml(item, indent + 2).rstrip())
        elif isinstance(item, list):
            lines.append("%s%s:" % (prefix, key))
            for entry in item:
                lines.append("%s  - %s" % (prefix, yaml_scalar(entry)))
        else:
            lines.append("%s%s: %s" % (prefix, key, yaml_scalar(item)))
    return "\n".join(lines) + "\n"


def normalize_integration_targets(values: list[str] | None) -> list[str]:
    raw_values = values or ["agent-manifest"]
    normalized: list[str] = []
    for value in raw_values:
        for item in value.split(","):
            target = item.strip()
            if not target:
                continue
            if target not in AGENTTRUST_TARGETS:
                raise SystemExit("unsupported AgentTrust integration target: %s" % target)
            if target not in normalized:
                normalized.append(target)
    return normalized


def parse_tested_against(values: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise SystemExit("--tested-against must use package=version")
        key, version = value.split("=", 1)
        key = key.strip()
        version = version.strip()
        if key not in AGENTTRUST_TESTED_AGAINST_KEYS:
            raise SystemExit("unsupported tested_against package: %s" % key)
        if not version:
            raise SystemExit("tested_against version cannot be empty for %s" % key)
        result[key] = version
    return result


def record_artifacts(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    artifacts = record.get("artifacts")
    if not isinstance(artifacts, list):
        raise SystemExit("trust record artifacts must be a list")
    result: dict[str, dict[str, Any]] = {}
    for item in artifacts:
        if isinstance(item, dict) and isinstance(item.get("kind"), str):
            result[item["kind"]] = item
    return result


def validate_record(record: dict[str, Any], record_path: Path) -> None:
    if record.get("record_type") != "agent_capsule.enterprise_trust_record":
        raise SystemExit("trust record must have record_type agent_capsule.enterprise_trust_record")
    if record.get("record_version") != 1:
        raise SystemExit("trust record version must be 1")

    subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
    claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
    trace_claim = record.get("trace_claim") if isinstance(record.get("trace_claim"), dict) else {}
    gateway_claim = record.get("gateway_claim") if isinstance(record.get("gateway_claim"), dict) else {}
    assurance_matrix = record.get("assurance_matrix") if isinstance(record.get("assurance_matrix"), dict) else {}
    assurance_checks = assurance_matrix.get("checks") if isinstance(assurance_matrix.get("checks"), dict) else {}
    external = assurance_matrix.get("external_certification") if isinstance(assurance_matrix.get("external_certification"), dict) else {}
    trace_evidence_valid = external_evidence_section_valid(record, "trace_certification")
    cmcp_evidence_valid = external_evidence_section_valid(record, "cmcp_certification")
    slsa_evidence_valid = external_evidence_section_valid(record, "slsa_attestation")
    sbom_aibom_evidence_valid = external_evidence_section_valid(record, "sbom_aibom_certification")
    cbom_evidence_valid = external_evidence_section_valid(record, "cbom_certification")
    transparency_evidence_valid = external_evidence_section_valid(record, "transparency_anchoring")
    hardware_evidence_valid = external_evidence_section_valid(record, "hardware_attestation")

    if subject.get("execution_mode") != "real_agent" or subject.get("evaluation_path") != "customer_real_agent":
        raise SystemExit("AgentTrust-style packets require a real customer agent trust record")
    if claims.get("plaintext_payloads_included") is not False or claims.get("safe_metadata_only") is not True:
        raise SystemExit("trust record must prove plaintext exclusion and safe metadata only")
    if trace_claim.get("profile") != "agent_capsule.trace_claim.v1":
        raise SystemExit("trust record is missing agent_capsule.trace_claim.v1")
    if trace_claim.get("external_trace_certified") is True and not trace_evidence_valid:
        raise SystemExit("trace claim must only claim external TRACE certification with valid evidence")
    if gateway_claim.get("profile") != "agent_capsule.gateway_claim.v1":
        raise SystemExit("trust record is missing agent_capsule.gateway_claim.v1")
    if gateway_claim.get("external_cmcp_certified") is not False and not (
        gateway_claim.get("external_cmcp_certified") is True
        and gateway_claim.get("cmcp_gateway_attested") is True
        and cmcp_evidence_valid
    ):
        raise SystemExit("gateway claim must only claim external cMCP certification with valid evidence")
    if not gateway_decision_chain_summary_valid(gateway_claim):
        raise SystemExit("gateway claim must include a valid decision audit-chain summary")
    if assurance_matrix.get("profile") != ASSURANCE_MATRIX_PROFILE:
        raise SystemExit("trust record is missing %s" % ASSURANCE_MATRIX_PROFILE)
    if (assurance_checks.get("tool_policy_enforcement") or {}).get("status") != "software_local_policy_hooks":
        raise SystemExit("assurance matrix must include software-local tool policy enforcement")
    supply_chain = (
        assurance_checks.get("supply_chain_provenance")
        if isinstance(assurance_checks.get("supply_chain_provenance"), dict)
        else {}
    )
    if supply_chain.get("external_slsa_attested") is True and not slsa_evidence_valid:
        raise SystemExit("supply-chain matrix must only claim external SLSA attestation with valid evidence")
    if supply_chain.get("external_sbom_aibom_attested") is True and not sbom_aibom_evidence_valid:
        raise SystemExit("supply-chain matrix must only claim external SBOM/AIBOM attestation with valid evidence")
    if supply_chain.get("external_cbom_attested") is True and not cbom_evidence_valid:
        raise SystemExit("supply-chain matrix must only claim external CBOM attestation with valid evidence")
    if supply_chain.get("external_transparency_anchored") is True and not transparency_evidence_valid:
        raise SystemExit("supply-chain matrix must only claim external transparency anchoring with valid evidence")
    if external.get("trace_certified") is True and not trace_evidence_valid:
        raise SystemExit("assurance matrix must only claim external TRACE certification with valid evidence")
    if external.get("cmcp_certified") is True and not cmcp_evidence_valid:
        raise SystemExit("assurance matrix must only claim external cMCP certification with valid evidence")
    if external.get("slsa_attested") is True and not slsa_evidence_valid:
        raise SystemExit("assurance matrix must only claim external SLSA attestation with valid evidence")
    if external.get("sbom_aibom_attested") is True and not sbom_aibom_evidence_valid:
        raise SystemExit("assurance matrix must only claim external SBOM/AIBOM attestation with valid evidence")
    if external.get("cbom_attested") is True and not cbom_evidence_valid:
        raise SystemExit("assurance matrix must only claim external CBOM attestation with valid evidence")
    if external.get("transparency_anchored") is True and not transparency_evidence_valid:
        raise SystemExit("assurance matrix must only claim external transparency anchoring with valid evidence")
    if external.get("hardware_attested") is True and not hardware_evidence_valid:
        raise SystemExit("assurance matrix must only claim hardware attestation with valid evidence")

    artifact_kinds = set(record_artifacts(record))
    missing = sorted(REQUIRED_ARTIFACT_KINDS - artifact_kinds)
    if missing:
        raise SystemExit("trust record is missing required artifacts: %s" % ", ".join(missing))

    actual_record_sha = sha256_file(record_path)
    sidecar_sha = read_sidecar_hash(record_path)
    if sidecar_sha is not None and sidecar_sha != actual_record_sha:
        raise SystemExit("trust record .sha256 sidecar does not match %s" % record_path)


def resolve_artifact_path(artifact: dict[str, Any], repo_root: Path) -> Path:
    candidates: list[str] = []
    for key in ("path", "relative_path"):
        value = artifact.get(key)
        if isinstance(value, str) and value:
            candidates.append(value)
    for candidate in candidates:
        path = Path(candidate)
        if not path.is_absolute():
            path = repo_root / path
        if path.exists():
            return path
    raise SystemExit("could not locate artifact path for %s" % artifact.get("kind", "unknown"))


def copy_with_sidecar(source: Path, destination_dir: Path) -> dict[str, Any]:
    destination = destination_dir / source.name
    shutil.copy2(source, destination)
    actual_sha = sha256_file(source)

    sidecar_source = source.with_suffix(source.suffix + ".sha256")
    sidecar_destination = None
    sidecar_sha = None
    if sidecar_source.exists():
        sidecar_destination = destination_dir / sidecar_source.name
        shutil.copy2(sidecar_source, sidecar_destination)
        sidecar_sha = read_sidecar_hash(source)
        if sidecar_sha != actual_sha:
            raise SystemExit("sidecar hash does not match artifact: %s" % source)

    return {
        "packet_path": destination.relative_to(destination_dir.parent).as_posix(),
        "sha256": actual_sha,
        "sidecar_packet_path": sidecar_destination.relative_to(destination_dir.parent).as_posix()
        if sidecar_destination
        else None,
    }


def render_integration_yaml(
    *,
    name: str,
    repository_url: str,
    homepage_url: str | None,
    vendor: str,
    maintainer_github: str,
    maintainer_email: str | None,
    integrates_with: list[str],
    trace_conformance_level: int | None,
    tested_against: dict[str, str],
) -> str:
    integration_manifest: dict[str, Any] = {
        "name": name,
        "vendor": vendor,
        "integrates_with": integrates_with,
        "description": "Creates local plaintext-excluding evidence packets and manifest-bound trust records for real AI agent reviews.",
        "maintainer": {"github": maintainer_github},
        "repository": repository_url,
        "license": "MIT",
        "tier": "community",
    }
    if maintainer_email:
        integration_manifest["maintainer"]["email"] = maintainer_email
    if homepage_url:
        integration_manifest["homepage"] = homepage_url
    if trace_conformance_level is not None:
        integration_manifest["trace_conformance_level"] = trace_conformance_level
    if tested_against:
        integration_manifest["tested_against"] = tested_against
    validate_agenttrust_integration_manifest(integration_manifest)
    return render_simple_yaml(integration_manifest)


def render_readme(record: dict[str, Any], packet_manifest: dict[str, Any], repository_url: str, docs_url: str) -> str:
    subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
    claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
    gateway_claim = record.get("gateway_claim") if isinstance(record.get("gateway_claim"), dict) else {}
    assurance_matrix = record.get("assurance_matrix") if isinstance(record.get("assurance_matrix"), dict) else {}
    external = assurance_matrix.get("external_certification") if isinstance(assurance_matrix.get("external_certification"), dict) else {}
    certification_lines = "\n".join([
        "- External TRACE certification: `%s`." % ("attached" if external.get("trace_certified") is True else "not claimed"),
        "- External cMCP gateway certification: `%s`." % ("attached" if external.get("cmcp_certified") is True else "not claimed"),
        "- Hardware-backed attestation: `%s`." % ("attached" if external.get("hardware_attested") is True else "not claimed"),
    ])
    artifact_lines = "\n".join(
        "- `%s`: `%s` `%s`" % (artifact["kind"], artifact["packet_path"], artifact["sha256"])
        for artifact in packet_manifest["artifacts"]
    )
    integration_manifest = packet_manifest.get("integration_manifest") if isinstance(packet_manifest.get("integration_manifest"), dict) else {}
    integrates_with = ", ".join(integration_manifest.get("integrates_with") or [])
    return """# Agent Capsule AgentTrust-Style Integration Packet

This packet was generated from a real Agent Capsule enterprise trust record. It is meant for external governance review and integration submission preparation.

## AgentTrust Submission Shape

- `integration.yaml` is intentionally limited to the public `agentrust-io/integrations` schema fields.
- Default `integrates_with`: `{integrates_with}`.
- Rich Agent Capsule proof details live in `ARTIFACTS.json` and `artifacts/`, not in `integration.yaml`.
- Add `--integrates-with trace --trace-conformance-level <0|1|2>` only after AgentTrust trace tests pass for the exact submitted integration.
- Add `--integrates-with cmcp` only when the submitted code/config integrates with released cMCP packages.

## What It Proves

- Real local agent run: `{agent_name}` / `{run_id}`.
- Safe metadata only: plaintext prompts, documents, model outputs, tool payloads, secrets, and user identifiers are excluded.
- TRACE-style JWT profile: `{trace_profile}`.
- Gateway-style JWT profile: `{gateway_profile}`.
- Gateway mode: `{gateway_mode}`.
- Assurance matrix profile: `{assurance_matrix_profile}`.
- Enterprise trust record hash: `{trust_record_sha}`.

## External Certification Status

- It does not claim third-party AgentTrust acceptance.
{certification_lines}

## Files

- `integration.yaml`: structure-checked integration metadata.
- `ARTIFACTS.json`: portable artifact manifest with hashes.
- `artifacts/`: copied share-safe artifacts and `.sha256` sidecars.

{artifact_lines}

## Verify

From the Agent Capsule repository root:

```bash
python3 scripts/create-agentrust-integration-packet.py --verify <packet-directory>
python3 scripts/trust-record-conformance.py <packet-directory>/{trust_record_path}
```

Repository: {repository_url}
Docs: {docs_url}
""".format(
        agent_name=subject.get("agent_name", "unknown"),
        run_id=subject.get("run_id", "unknown"),
        trace_profile=claims.get("trace_claim_profile", "unknown"),
        gateway_profile=claims.get("gateway_claim_profile", "unknown"),
        gateway_mode=gateway_claim.get("gateway_mode", "unknown"),
        assurance_matrix_profile=assurance_matrix.get("profile", "unknown"),
        trust_record_sha=packet_manifest["trust_record"]["sha256"],
        certification_lines=certification_lines,
        artifact_lines=artifact_lines,
        trust_record_path=packet_manifest["trust_record"]["packet_path"],
        integrates_with=integrates_with,
        repository_url=repository_url,
        docs_url=docs_url,
    )


def create_packet(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    record_path = Path(args.trust_record)
    if not record_path.is_absolute():
        record_path = repo_root / record_path
    record_path = record_path.resolve()
    record = load_json(record_path)
    validate_record(record, record_path)

    slug = slugify(args.slug or args.name)
    integrates_with = normalize_integration_targets(args.integrates_with)
    tested_against = parse_tested_against(args.tested_against)
    package_id = str(record.get("package_id") or "trust-record")
    created = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output_dir = Path(args.output_root) / ("%s-%s" % (created, slugify(package_id)))
    if not output_dir.is_absolute():
        output_dir = repo_root / output_dir
    output_dir.mkdir(parents=True, exist_ok=False)
    artifacts_dir = output_dir / "artifacts"
    artifacts_dir.mkdir()

    copied_artifacts: list[dict[str, Any]] = []
    for kind, artifact in sorted(record_artifacts(record).items()):
        source = resolve_artifact_path(artifact, repo_root)
        copy_summary = copy_with_sidecar(source, artifacts_dir)
        expected_sha = artifact.get("sha256") or artifact.get("expected_sha256")
        if looks_like_sha256(expected_sha) and expected_sha != copy_summary["sha256"]:
            raise SystemExit("artifact hash mismatch for %s" % kind)
        copied_artifacts.append({
            "kind": kind,
            "source_relative_path": artifact.get("relative_path") or local_path(source),
            **copy_summary,
        })

    trust_record_summary = {
        "source_relative_path": local_path(record_path),
        **copy_with_sidecar(record_path, artifacts_dir),
    }
    trust_record_summary["kind"] = "enterprise_trust_record"
    assurance_matrix = record.get("assurance_matrix") if isinstance(record.get("assurance_matrix"), dict) else {}
    external = assurance_matrix.get("external_certification") if isinstance(assurance_matrix.get("external_certification"), dict) else {}

    packet_manifest = {
        "packet_type": PACKET_TYPE,
        "packet_version": PACKET_VERSION,
        "created_at": now_iso(),
        "name": args.name,
        "slug": slug,
        "repository_url": args.repository_url,
        "docs_url": args.docs_url,
        "package_id": package_id,
        "review_session": record.get("review_session"),
        "subject": record.get("subject"),
        "claims": {
            "real_agent_execution": record.get("claims", {}).get("real_agent_execution"),
            "safe_metadata_only": record.get("claims", {}).get("safe_metadata_only"),
            "plaintext_payloads_included": record.get("claims", {}).get("plaintext_payloads_included"),
            "trace_claim_profile": record.get("claims", {}).get("trace_claim_profile"),
            "trace_claim_sha256": record.get("claims", {}).get("trace_claim_sha256"),
            "gateway_claim_profile": record.get("claims", {}).get("gateway_claim_profile"),
            "gateway_claim_sha256": record.get("claims", {}).get("gateway_claim_sha256"),
        },
        "trust_record": trust_record_summary,
        "gateway_claim": record.get("gateway_claim"),
        "assurance_matrix": assurance_matrix,
        "external_assurance_evidence": record.get("external_assurance_evidence"),
        "artifacts": copied_artifacts,
        "non_certification": {
            "external_trace_certified": external.get("trace_certified") is True,
            "external_cmcp_certified": external.get("cmcp_certified") is True,
            "external_slsa_attested": external.get("slsa_attested") is True,
            "external_sbom_aibom_attested": external.get("sbom_aibom_attested") is True,
            "external_cbom_attested": external.get("cbom_attested") is True,
            "external_transparency_anchored": external.get("transparency_anchored") is True,
            "hardware_attestation_included": external.get("hardware_attested") is True,
        },
        "certification_claims": {
            "external_trace_certified": external.get("trace_certified") is True,
            "external_cmcp_certified": external.get("cmcp_certified") is True,
            "external_slsa_attested": external.get("slsa_attested") is True,
            "external_sbom_aibom_attested": external.get("sbom_aibom_attested") is True,
            "external_cbom_attested": external.get("cbom_attested") is True,
            "external_transparency_anchored": external.get("transparency_anchored") is True,
            "hardware_attestation_included": external.get("hardware_attested") is True,
        },
    }

    integration_yaml = render_integration_yaml(
        name=args.name,
        repository_url=args.repository_url,
        homepage_url=args.homepage_url,
        vendor=args.vendor,
        maintainer_github=args.maintainer_github,
        maintainer_email=args.maintainer_email,
        integrates_with=integrates_with,
        trace_conformance_level=args.trace_conformance_level,
        tested_against=tested_against,
    )
    (output_dir / "integration.yaml").write_text(integration_yaml, encoding="utf-8")
    packet_manifest["integration_yaml_sha256"] = sha256_file(output_dir / "integration.yaml")
    packet_manifest["integration_manifest"] = {
        "name": args.name,
        "vendor": args.vendor,
        "integrates_with": integrates_with,
        "description": "Creates local plaintext-excluding evidence packets and manifest-bound trust records for real AI agent reviews.",
        "maintainer": {
            key: value
            for key, value in {
                "github": args.maintainer_github,
                "email": args.maintainer_email,
            }.items()
            if value
        },
        "repository": args.repository_url,
        **({"homepage": args.homepage_url} if args.homepage_url else {}),
        "license": "MIT",
        "tier": "community",
        **({"trace_conformance_level": args.trace_conformance_level} if args.trace_conformance_level is not None else {}),
        **({"tested_against": tested_against} if tested_against else {}),
    }
    validate_agenttrust_integration_manifest(packet_manifest["integration_manifest"])
    packet_manifest["agenttrust_integration_schema"] = {
        "source": "https://github.com/agentrust-io/integrations/schema/integration.schema.json",
        "status": "passes_local_schema_guard",
        "guard": "top-level keys, required fields, enum values, maintainer shape, HTTPS links, community tier, and trace conformance requirement",
    }
    write_json(output_dir / "ARTIFACTS.json", packet_manifest)
    (output_dir / "README.md").write_text(
        render_readme(record, packet_manifest, args.repository_url, args.docs_url),
        encoding="utf-8",
    )

    verify_packet(output_dir)
    if args.json:
        print(json.dumps({
            "ok": True,
            "packet_dir": str(output_dir),
            "integration_yaml": str(output_dir / "integration.yaml"),
            "artifact_manifest": str(output_dir / "ARTIFACTS.json"),
            "trust_record_sha256": trust_record_summary["sha256"],
        }, indent=2, sort_keys=True))
    else:
        print("AgentTrust-style integration packet created.")
        print("Packet: %s" % output_dir)
        print("Integration metadata: %s" % (output_dir / "integration.yaml"))
        print("Artifact manifest: %s" % (output_dir / "ARTIFACTS.json"))
    return 0


def verify_packet(packet_dir: Path) -> dict[str, Any]:
    packet_dir = packet_dir.resolve()
    manifest_path = packet_dir / "ARTIFACTS.json"
    integration_path = packet_dir / "integration.yaml"
    readme_path = packet_dir / "README.md"
    if not manifest_path.exists():
        raise SystemExit("missing packet ARTIFACTS.json: %s" % manifest_path)
    if not integration_path.exists():
        raise SystemExit("missing packet integration.yaml: %s" % integration_path)
    if not readme_path.exists():
        raise SystemExit("missing packet README.md: %s" % readme_path)

    manifest = load_json(manifest_path)
    if manifest.get("packet_type") != PACKET_TYPE or manifest.get("packet_version") != PACKET_VERSION:
        raise SystemExit("packet manifest has the wrong type or version")
    evidence_record = {"external_assurance_evidence": manifest.get("external_assurance_evidence")}
    trace_evidence_valid = external_evidence_section_valid(evidence_record, "trace_certification")
    cmcp_evidence_valid = external_evidence_section_valid(evidence_record, "cmcp_certification")
    slsa_evidence_valid = external_evidence_section_valid(evidence_record, "slsa_attestation")
    sbom_aibom_evidence_valid = external_evidence_section_valid(evidence_record, "sbom_aibom_certification")
    cbom_evidence_valid = external_evidence_section_valid(evidence_record, "cbom_certification")
    transparency_evidence_valid = external_evidence_section_valid(evidence_record, "transparency_anchoring")
    hardware_evidence_valid = external_evidence_section_valid(evidence_record, "hardware_attestation")
    if manifest.get("non_certification", {}).get("external_trace_certified") is True and not trace_evidence_valid:
        raise SystemExit("packet must only claim external TRACE certification with valid evidence")
    if manifest.get("non_certification", {}).get("external_cmcp_certified") is True and not cmcp_evidence_valid:
        raise SystemExit("packet must only claim external cMCP certification with valid evidence")
    if manifest.get("non_certification", {}).get("external_slsa_attested") is True and not slsa_evidence_valid:
        raise SystemExit("packet must only claim external SLSA attestation with valid evidence")
    if manifest.get("non_certification", {}).get("external_sbom_aibom_attested") is True and not sbom_aibom_evidence_valid:
        raise SystemExit("packet must only claim external SBOM/AIBOM attestation with valid evidence")
    if manifest.get("non_certification", {}).get("external_cbom_attested") is True and not cbom_evidence_valid:
        raise SystemExit("packet must only claim external CBOM attestation with valid evidence")
    if manifest.get("non_certification", {}).get("external_transparency_anchored") is True and not transparency_evidence_valid:
        raise SystemExit("packet must only claim external transparency anchoring with valid evidence")
    if manifest.get("non_certification", {}).get("hardware_attestation_included") is True and not hardware_evidence_valid:
        raise SystemExit("packet must only claim hardware attestation with valid evidence")
    matrix = manifest.get("assurance_matrix") if isinstance(manifest.get("assurance_matrix"), dict) else {}
    gateway_claim = manifest.get("gateway_claim") if isinstance(manifest.get("gateway_claim"), dict) else {}
    external = matrix.get("external_certification") if isinstance(matrix.get("external_certification"), dict) else {}
    if matrix.get("profile") != ASSURANCE_MATRIX_PROFILE:
        raise SystemExit("packet manifest is missing %s" % ASSURANCE_MATRIX_PROFILE)
    if not gateway_decision_chain_summary_valid(gateway_claim):
        raise SystemExit("packet manifest gateway claim must include a valid decision audit-chain summary")
    matrix_checks = matrix.get("checks") if isinstance(matrix.get("checks"), dict) else {}
    supply_chain = (
        matrix_checks.get("supply_chain_provenance")
        if isinstance(matrix_checks.get("supply_chain_provenance"), dict)
        else {}
    )
    if supply_chain.get("external_slsa_attested") is True and not slsa_evidence_valid:
        raise SystemExit("packet supply-chain matrix must only claim external SLSA attestation with valid evidence")
    if supply_chain.get("external_sbom_aibom_attested") is True and not sbom_aibom_evidence_valid:
        raise SystemExit("packet supply-chain matrix must only claim external SBOM/AIBOM attestation with valid evidence")
    if supply_chain.get("external_cbom_attested") is True and not cbom_evidence_valid:
        raise SystemExit("packet supply-chain matrix must only claim external CBOM attestation with valid evidence")
    if supply_chain.get("external_transparency_anchored") is True and not transparency_evidence_valid:
        raise SystemExit("packet supply-chain matrix must only claim external transparency anchoring with valid evidence")
    if external.get("trace_certified") is True and not trace_evidence_valid:
        raise SystemExit("packet assurance matrix must only claim external TRACE certification with valid evidence")
    if external.get("cmcp_certified") is True and not cmcp_evidence_valid:
        raise SystemExit("packet assurance matrix must only claim external cMCP certification with valid evidence")
    if external.get("slsa_attested") is True and not slsa_evidence_valid:
        raise SystemExit("packet assurance matrix must only claim external SLSA attestation with valid evidence")
    if external.get("sbom_aibom_attested") is True and not sbom_aibom_evidence_valid:
        raise SystemExit("packet assurance matrix must only claim external SBOM/AIBOM attestation with valid evidence")
    if external.get("cbom_attested") is True and not cbom_evidence_valid:
        raise SystemExit("packet assurance matrix must only claim external CBOM attestation with valid evidence")
    if external.get("transparency_anchored") is True and not transparency_evidence_valid:
        raise SystemExit("packet assurance matrix must only claim external transparency anchoring with valid evidence")
    if external.get("hardware_attested") is True and not hardware_evidence_valid:
        raise SystemExit("packet assurance matrix must only claim hardware attestation with valid evidence")
    if manifest.get("integration_yaml_sha256") != sha256_file(integration_path):
        raise SystemExit("integration.yaml hash does not match ARTIFACTS.json")
    integration_manifest = manifest.get("integration_manifest")
    if not isinstance(integration_manifest, dict):
        raise SystemExit("packet manifest is missing integration_manifest")
    validate_agenttrust_integration_manifest(integration_manifest)
    schema_guard = manifest.get("agenttrust_integration_schema")
    if not isinstance(schema_guard, dict) or schema_guard.get("status") != "passes_local_schema_guard":
        raise SystemExit("packet manifest is missing AgentTrust integration schema guard status")

    all_artifacts = list(manifest.get("artifacts") or [])
    trust_record = manifest.get("trust_record")
    if isinstance(trust_record, dict):
        all_artifacts.append(trust_record)
    if not all(isinstance(item, dict) for item in all_artifacts):
        raise SystemExit("packet artifacts must be objects")

    checked = 0
    for artifact in all_artifacts:
        packet_path = artifact.get("packet_path")
        expected_sha = artifact.get("sha256")
        if not isinstance(packet_path, str) or not looks_like_sha256(expected_sha):
            raise SystemExit("packet artifact is missing path or sha256")
        artifact_path = packet_dir / packet_path
        if not artifact_path.exists():
            raise SystemExit("packet artifact is missing: %s" % artifact_path)
        if sha256_file(artifact_path) != expected_sha:
            raise SystemExit("packet artifact hash mismatch: %s" % artifact_path)
        sidecar_packet_path = artifact.get("sidecar_packet_path")
        if sidecar_packet_path:
            sidecar_path = packet_dir / str(sidecar_packet_path)
            if not sidecar_path.exists():
                raise SystemExit("packet sidecar is missing: %s" % sidecar_path)
            sidecar_hash = sidecar_path.read_text(encoding="utf-8").strip().split()[0]
            if sidecar_hash != expected_sha:
                raise SystemExit("packet sidecar hash mismatch: %s" % sidecar_path)
        checked += 1

    return {"ok": True, "packet_dir": str(packet_dir), "artifacts_checked": checked}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create or verify an AgentTrust-style integration packet.")
    parser.add_argument("trust_record", nargs="?", help="Enterprise trust record JSON to package.")
    parser.add_argument("--verify", metavar="PACKET_DIR", help="Verify an existing packet directory instead of creating one.")
    parser.add_argument("--repo-root", default=str(ROOT), help="Repository root used to resolve artifact paths.")
    parser.add_argument("--output-root", default=str(DEFAULT_OUTPUT_ROOT), help="Directory for generated packets.")
    parser.add_argument("--name", default="Agent Capsule Local Evidence Bridge", help="Integration display name.")
    parser.add_argument("--vendor", default="Agent Capsule", help="Vendor/project name for AgentTrust integration.yaml.")
    parser.add_argument("--slug", default=None, help="Integration slug. Defaults to a slug from --name.")
    parser.add_argument("--version", default="0.1.0", help="Integration packet version label.")
    parser.add_argument("--repository-url", default="https://github.com/agent-capsule/agent-capsule", help="Public repository URL to include in integration.yaml.")
    parser.add_argument("--docs-url", default="https://github.com/agent-capsule/agent-capsule#readme", help="Public documentation URL to include in integration.yaml.")
    parser.add_argument("--homepage-url", default=None, help="Optional HTTPS homepage URL for AgentTrust integration.yaml.")
    parser.add_argument("--maintainer-github", default="agent-capsule", help="GitHub username accountable for the integration.")
    parser.add_argument("--maintainer-email", default=None, help="Optional maintainer email for integration.yaml.")
    parser.add_argument(
        "--integrates-with",
        action="append",
        default=None,
        help="AgentTrust target: agent-manifest, cmcp, or trace. Repeat or comma-separate. Defaults to agent-manifest.",
    )
    parser.add_argument(
        "--trace-conformance-level",
        type=int,
        choices=(0, 1, 2),
        default=None,
        help="Required when --integrates-with includes trace; set only after agentrust-trace-tests pass.",
    )
    parser.add_argument(
        "--tested-against",
        action="append",
        default=[],
        help="Released AgentTrust package version, package=version. Allowed packages: cmcp-runtime, agentrust-trace, agent-manifest.",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable output.")
    args = parser.parse_args(argv)

    if args.verify:
        result = verify_packet(Path(args.verify))
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print("AgentTrust-style integration packet verified.")
            print("Packet: %s" % result["packet_dir"])
            print("Artifacts checked: %s" % result["artifacts_checked"])
        return 0

    if not args.trust_record:
        parser.error("trust_record is required unless --verify is used")
    return create_packet(args)


if __name__ == "__main__":
    raise SystemExit(main())
