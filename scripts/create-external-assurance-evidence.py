#!/usr/bin/env python3
"""Build hash-bound external assurance evidence for enterprise trust records."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROFILE = "agent_capsule.external_assurance_evidence.v1"
HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SECTION_SPECS = {
    "trace_certification": ("trace-certification", "attested"),
    "cmcp_certification": ("cmcp-certification", "attested"),
    "slsa_attestation": ("slsa-attestation", "attested"),
    "sbom_aibom_certification": ("sbom-aibom-certification", "attested"),
    "cbom_certification": ("cbom-certification", "attested"),
    "transparency_anchoring": ("transparency-anchoring", "anchored"),
    "hardware_attestation": ("hardware-attestation", "attested"),
    "a2a_delegation": ("a2a-delegation", "observed"),
    "workload_identity": ("workload-identity", "attested"),
    "hitl_audit": ("hitl-audit", "attested"),
}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(value: bytes) -> str:
    return "sha256:%s" % hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def sidecar_hash(path: Path) -> str | None:
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if not sidecar.exists():
        return None
    text = sidecar.read_text(encoding="utf-8").strip()
    return text.split()[0] if text else None


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("%s is not valid JSON: %s" % (path, exc)) from exc
    if not isinstance(value, dict):
        raise SystemExit("%s must contain a JSON object" % path)
    return value


def section_attr(prefix: str, suffix: str) -> str:
    return "%s_%s" % (prefix.replace("-", "_"), suffix)


def evidence_path_for(args: argparse.Namespace, prefix: str) -> Path | None:
    value = getattr(args, prefix.replace("-", "_"))
    if not value:
        return None
    path = Path(value)
    if not path.exists() or not path.is_file():
        raise SystemExit("external evidence file does not exist: %s" % path)
    return path


def value_for(args: argparse.Namespace, prefix: str, suffix: str, fallback: str | None = None) -> str:
    value = getattr(args, section_attr(prefix, suffix), None)
    return str(value or fallback or "").strip()


def validate_section(section: str, value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise SystemExit("external assurance section %s must be an object" % section)
    _prefix, flag = SECTION_SPECS[section]
    if value.get(flag) is not True:
        raise SystemExit("external assurance section %s must set %s=true" % (section, flag))
    provider = value.get("provider") or value.get("issuer")
    if not isinstance(provider, str) or not provider.strip():
        raise SystemExit("external assurance section %s requires provider or issuer" % section)
    if not isinstance(value.get("issued_at"), str) or not str(value.get("issued_at")).strip():
        raise SystemExit("external assurance section %s requires issued_at" % section)
    if not HASH_RE.fullmatch(str(value.get("evidence_sha256") or "")):
        raise SystemExit("external assurance section %s requires evidence_sha256=sha256:<64 hex>" % section)
    allowed = {
        flag,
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
    return {
        key: item
        for key, item in value.items()
        if key in allowed and item not in ("", None)
    }


def validate_payload(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("profile") != PROFILE:
        raise SystemExit("external assurance evidence must use profile %s" % PROFILE)
    normalized: dict[str, Any] = {"profile": PROFILE}
    sections = 0
    for section in SECTION_SPECS:
        section_value = validate_section(section, payload.get(section))
        if section_value is not None:
            normalized[section] = section_value
            sections += 1
    if sections == 0:
        raise SystemExit("external assurance evidence must include at least one attested section")
    return normalized


def build_payload(args: argparse.Namespace) -> dict[str, Any]:
    payload: dict[str, Any] = {"profile": PROFILE}
    generated_from: dict[str, Any] = {}
    for section, (prefix, flag) in SECTION_SPECS.items():
        evidence_path = evidence_path_for(args, prefix)
        if evidence_path is None:
            continue
        digest = sha256_file(evidence_path)
        existing_sidecar = sidecar_hash(evidence_path)
        if existing_sidecar is not None and existing_sidecar != digest:
            raise SystemExit(
                "sidecar hash mismatch for %s: sidecar=%s computed=%s"
                % (evidence_path, existing_sidecar, digest)
            )
        provider = value_for(args, prefix, "provider", args.default_provider)
        issuer = value_for(args, prefix, "issuer")
        if not provider and not issuer:
            raise SystemExit("%s requires --%s-provider, --%s-issuer, or --default-provider" % (section, prefix, prefix))
        issued_at = value_for(args, prefix, "issued_at", args.default_issued_at)
        if not issued_at:
            raise SystemExit("%s requires --%s-issued-at or --default-issued-at" % (section, prefix))
        section_payload: dict[str, Any] = {
            flag: True,
            "evidence_sha256": digest,
            "issued_at": issued_at,
        }
        if provider:
            section_payload["provider"] = provider
        if issuer:
            section_payload["issuer"] = issuer
        for suffix, key in [
            ("uri", "evidence_uri"),
            ("subject", "subject"),
            ("status", "status"),
            ("scope", "scope"),
            ("expires_at", "expires_at"),
        ]:
            value = value_for(args, prefix, suffix)
            if value:
                section_payload[key] = value
        payload[section] = section_payload
        generated_from[section] = {
            "path": evidence_path.as_posix(),
            "sha256": digest,
            "sidecar_verified": existing_sidecar == digest if existing_sidecar else False,
        }
    normalized = validate_payload(payload)
    normalized["generated_at"] = args.generated_at or now_iso()
    normalized["generated_from"] = generated_from
    return normalized


def write_payload(path: Path, payload: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")
    digest = sha256_bytes(text.encode("utf-8"))
    path.with_suffix(path.suffix + ".sha256").write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
    return digest


def add_section_args(parser: argparse.ArgumentParser) -> None:
    for _section, (prefix, _flag) in SECTION_SPECS.items():
        parser.add_argument("--%s" % prefix, dest=prefix.replace("-", "_"), help="Verifier output file for %s." % prefix)
        parser.add_argument("--%s-provider" % prefix, dest=section_attr(prefix, "provider"))
        parser.add_argument("--%s-issuer" % prefix, dest=section_attr(prefix, "issuer"))
        parser.add_argument("--%s-issued-at" % prefix, dest=section_attr(prefix, "issued_at"))
        parser.add_argument("--%s-uri" % prefix, dest=section_attr(prefix, "uri"))
        parser.add_argument("--%s-subject" % prefix, dest=section_attr(prefix, "subject"))
        parser.add_argument("--%s-status" % prefix, dest=section_attr(prefix, "status"))
        parser.add_argument("--%s-scope" % prefix, dest=section_attr(prefix, "scope"))
        parser.add_argument("--%s-expires-at" % prefix, dest=section_attr(prefix, "expires_at"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", help="Write external assurance JSON to this path.")
    parser.add_argument("--verify", help="Validate an existing external assurance JSON file and print a receipt.")
    parser.add_argument("--default-provider", help="Provider to use for sections that do not specify one.")
    parser.add_argument("--default-issued-at", help="Issued-at timestamp to use for sections that do not specify one.")
    parser.add_argument("--generated-at", help="Override generated_at in the created JSON.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable output.")
    add_section_args(parser)
    args = parser.parse_args(argv)

    if args.verify:
        path = Path(args.verify)
        normalized = validate_payload(load_json(path))
        digest = sha256_file(path)
        receipt = {
            "receipt_type": "agent_capsule.external_assurance_evidence_verification",
            "receipt_version": 1,
            "status": "passed",
            "profile": PROFILE,
            "path": path.as_posix(),
            "sha256": digest,
            "sections": [section for section in SECTION_SPECS if section in normalized],
        }
        print(json.dumps(receipt, indent=2, sort_keys=True) if args.json else "External assurance evidence verified: %s" % path)
        return 0

    if not args.output:
        raise SystemExit("Missing --output, or use --verify for an existing external assurance file.")
    payload = build_payload(args)
    digest = write_payload(Path(args.output), payload)
    result = {
        "receipt_type": "agent_capsule.external_assurance_evidence_creation",
        "receipt_version": 1,
        "status": "created",
        "profile": PROFILE,
        "path": Path(args.output).as_posix(),
        "sha256": digest,
        "sections": [section for section in SECTION_SPECS if section in payload],
        "next_step": "Set AGENT_CAPSULE_EXTERNAL_ASSURANCE=%s before start-local-review.sh or verify-real-agent-review.sh." % Path(args.output).as_posix(),
    }
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else "External assurance evidence written: %s" % args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
