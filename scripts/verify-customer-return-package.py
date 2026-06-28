#!/usr/bin/env python3
"""Verify an evidence-only customer return package before storing it."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


RECEIPT_TYPE = "agent_capsule.customer_return_package_verification"
RETURN_TYPE = "agent_capsule.customer_return_package"
EXPECTED_ARTIFACT_KINDS = {
    "evidence_package",
    "policy_patch",
    "customer_report",
    "trace_claim",
    "gateway_claim",
    "enterprise_trust_record",
}
FORBIDDEN_CONTENT_PATTERNS = [
    (re.compile(r"jwt=", re.IGNORECASE), "private review link or JWT query parameter"),
    (re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "bearer token"),
    (re.compile(r"evaluation_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "evaluation token"),
    (re.compile(r"session_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "session token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
]
FORBIDDEN_SUFFIXES = {".enc", ".log"}
SHA256_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return "sha256:%s" % hashlib.sha256(data).hexdigest()


def normalize_sha256(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    normalized = value.strip().lower()
    if not normalized:
        return ""
    if not normalized.startswith("sha256:"):
        normalized = "sha256:%s" % normalized
    return normalized if SHA256_PATTERN.fullmatch(normalized) else ""


def sidecar_digest_from_bytes(data: bytes) -> str:
    try:
        first = data.decode("utf-8").split()[0]
    except (UnicodeDecodeError, IndexError):
        return ""
    return normalize_sha256(first)


def safe_text(label: str, text: str) -> None:
    for pattern, reason in FORBIDDEN_CONTENT_PATTERNS:
        if pattern.search(text):
            raise SystemExit("Refusing to verify %s because it contains %s" % (label, reason))


def safe_archive_relative(name: str, data: bytes) -> tuple[str, str]:
    path = PurePosixPath(name)
    if path.is_absolute():
        raise SystemExit("Customer return zip contains an absolute path: %s" % name)
    parts = path.parts
    if len(parts) < 2:
        raise SystemExit("Customer return zip entry must be under one packet root: %s" % name)
    if any(part in {"", ".", ".."} for part in parts):
        raise SystemExit("Customer return zip entry contains unsafe path segment: %s" % name)
    relative = PurePosixPath(*parts[1:]).as_posix()
    if any(part.endswith(tuple(FORBIDDEN_SUFFIXES)) for part in PurePosixPath(relative).parts):
        raise SystemExit("Customer return zip contains forbidden local artifact type: %s" % name)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit("Refusing to verify non-text customer return artifact: %s" % name) from exc
    safe_text(name, text)
    return parts[0], relative


def require_relative_reference(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SystemExit("%s must be a non-empty relative path" % field)
    normalized = value.replace("\\", "/")
    path = PurePosixPath(normalized)
    if path.is_absolute():
        raise SystemExit("%s must not be an absolute path: %s" % (field, value))
    if any(part in {"", ".", ".."} for part in path.parts):
        raise SystemExit("%s must not contain unsafe path segments: %s" % (field, value))
    if any(part.endswith(tuple(FORBIDDEN_SUFFIXES)) for part in path.parts):
        raise SystemExit("%s must not reference forbidden local artifact types: %s" % (field, value))
    return path.as_posix()


def load_archive_files(customer_return_zip: Path) -> tuple[str, dict[str, bytes]]:
    if not customer_return_zip.exists() or not customer_return_zip.is_file():
        raise SystemExit("Customer return zip does not exist: %s" % customer_return_zip)
    roots: set[str] = set()
    files: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(customer_return_zip) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                data = archive.read(info)
                root, relative = safe_archive_relative(info.filename, data)
                roots.add(root)
                if relative in files:
                    raise SystemExit("Customer return zip contains duplicate file: %s" % relative)
                files[relative] = data
    except zipfile.BadZipFile as exc:
        raise SystemExit("Customer return zip is not a valid zip file: %s" % customer_return_zip) from exc
    if len(roots) != 1:
        raise SystemExit("Customer return zip must contain exactly one packet root")
    return next(iter(roots)), files


def load_manifest(files: dict[str, bytes]) -> dict[str, Any]:
    manifest_data = files.get("RETURN_MANIFEST.json")
    if manifest_data is None:
        raise SystemExit("Customer return zip is missing RETURN_MANIFEST.json")
    try:
        manifest = json.loads(manifest_data.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("Customer return manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise SystemExit("Customer return manifest must be a JSON object")
    if manifest.get("return_type") != RETURN_TYPE:
        raise SystemExit("Customer return manifest must have return_type %s" % RETURN_TYPE)
    if manifest.get("return_version") != 1:
        raise SystemExit("Customer return manifest version must be 1")
    package_id = manifest.get("package_id")
    if not isinstance(package_id, str) or not package_id.strip():
        raise SystemExit("Customer return manifest must include package_id")
    verification = manifest.get("verification")
    if not isinstance(verification, dict):
        raise SystemExit("Customer return manifest must include verification")
    required_checks = {
        "all_artifact_hashes_verified",
        "plaintext_payloads_excluded",
        "verifier_claim_artifacts_do_not_grant_console_access",
    }
    missing_checks = sorted(name for name in required_checks if verification.get(name) is not True)
    if missing_checks:
        raise SystemExit("Customer return manifest verification checks are not all true: %s" % ", ".join(missing_checks))
    manifest_text = json.dumps(manifest, sort_keys=True)
    safe_text("RETURN_MANIFEST.json", manifest_text)
    if "absolute_path" in manifest or "sidecar_absolute_path" in manifest:
        raise SystemExit("Customer return manifest must not include operator absolute paths")
    send_only = manifest.get("send_only")
    if not isinstance(send_only, list):
        raise SystemExit("Customer return manifest must include send_only")
    send_only_text = " ".join(str(item) for item in send_only)
    if ".customer-return.zip" not in send_only_text or ".sha256" not in send_only_text:
        raise SystemExit("Customer return manifest send_only must include the customer return zip and .sha256 sidecar")
    do_not_send = manifest.get("do_not_send")
    if not isinstance(do_not_send, list):
        raise SystemExit("Customer return manifest must include do_not_send")
    do_not_send_text = " ".join(str(item) for item in do_not_send)
    if "review access JWTs or bearer tokens" not in do_not_send_text:
        raise SystemExit("Customer return manifest must warn against sharing review access JWTs or bearer tokens")
    return manifest


def verify_outer_sidecar(customer_return_zip: Path, sidecar: Path) -> dict[str, Any]:
    if not sidecar.exists() or not sidecar.is_file():
        raise SystemExit("Customer return sidecar does not exist: %s" % sidecar)
    zip_digest = sha256_bytes(customer_return_zip.read_bytes())
    sidecar_bytes = sidecar.read_bytes()
    sidecar_digest = sidecar_digest_from_bytes(sidecar_bytes)
    if sidecar_digest != zip_digest:
        raise SystemExit("Customer return zip sidecar hash mismatch: expected %s but sidecar has %s" % (zip_digest, sidecar_digest or "invalid"))
    return {
        "path": customer_return_zip.as_posix(),
        "sha256": zip_digest,
        "sidecar_path": sidecar.as_posix(),
        "sidecar_sha256": sha256_bytes(sidecar_bytes),
        "sidecar_verified": True,
    }


def verify_artifacts(manifest: dict[str, Any], files: dict[str, bytes]) -> list[dict[str, Any]]:
    raw_artifacts = manifest.get("artifacts")
    if not isinstance(raw_artifacts, list):
        raise SystemExit("Customer return manifest must include artifacts")
    artifacts: list[dict[str, Any]] = []
    seen_kinds: set[str] = set()
    seen_paths: set[str] = set()
    for index, raw in enumerate(raw_artifacts):
        if not isinstance(raw, dict):
            raise SystemExit("Customer return artifact %d must be an object" % index)
        if "absolute_path" in raw or "sidecar_absolute_path" in raw:
            raise SystemExit("Customer return artifact %d must not include operator absolute paths" % index)
        kind = raw.get("kind")
        if kind not in EXPECTED_ARTIFACT_KINDS:
            raise SystemExit("Customer return artifact has unexpected kind: %s" % kind)
        if kind in seen_kinds:
            raise SystemExit("Customer return artifact kind is duplicated: %s" % kind)
        seen_kinds.add(kind)
        package_path = require_relative_reference(raw.get("package_path"), "%s package_path" % kind)
        sidecar_package_path = require_relative_reference(raw.get("sidecar_package_path"), "%s sidecar_package_path" % kind)
        if sidecar_package_path != "%s.sha256" % package_path:
            raise SystemExit("%s sidecar_package_path must be package_path plus .sha256" % kind)
        if package_path in seen_paths or sidecar_package_path in seen_paths:
            raise SystemExit("Customer return package path is duplicated for %s" % kind)
        seen_paths.add(package_path)
        seen_paths.add(sidecar_package_path)
        relative_path = raw.get("relative_path")
        sidecar_relative_path = raw.get("sidecar_relative_path")
        if relative_path is not None:
            require_relative_reference(relative_path, "%s relative_path" % kind)
        if sidecar_relative_path is not None:
            require_relative_reference(sidecar_relative_path, "%s sidecar_relative_path" % kind)
        data = files.get(package_path)
        if data is None:
            raise SystemExit("Customer return zip missing artifact file: %s" % package_path)
        sidecar_data = files.get(sidecar_package_path)
        if sidecar_data is None:
            raise SystemExit("Customer return zip missing artifact sidecar: %s" % sidecar_package_path)
        digest = sha256_bytes(data)
        expected_digest = normalize_sha256(raw.get("sha256"))
        if expected_digest != digest:
            raise SystemExit("%s artifact hash mismatch: expected %s but got %s" % (kind, expected_digest or "invalid", digest))
        sidecar_digest = sidecar_digest_from_bytes(sidecar_data)
        if sidecar_digest != digest:
            raise SystemExit("%s artifact sidecar hash mismatch: expected %s but sidecar has %s" % (kind, digest, sidecar_digest or "invalid"))
        expected_sidecar_digest = normalize_sha256(raw.get("sidecar_sha256"))
        actual_sidecar_digest = sha256_bytes(sidecar_data)
        if expected_sidecar_digest != actual_sidecar_digest:
            raise SystemExit("%s sidecar file hash mismatch: expected %s but got %s" % (kind, expected_sidecar_digest or "invalid", actual_sidecar_digest))
        if raw.get("hash_verified") is not True:
            raise SystemExit("%s manifest entry must set hash_verified true" % kind)
        artifacts.append({
            "kind": kind,
            "package_path": package_path,
            "sha256": digest,
            "sidecar_package_path": sidecar_package_path,
            "sidecar_sha256": actual_sidecar_digest,
            "hash_verified": True,
        })
    missing = sorted(EXPECTED_ARTIFACT_KINDS - seen_kinds)
    extra = sorted(seen_kinds - EXPECTED_ARTIFACT_KINDS)
    if missing or extra:
        raise SystemExit("Customer return artifact kind set mismatch; missing=%s extra=%s" % (missing, extra))
    unexpected_files = sorted(
        relative
        for relative in files
        if relative != "RETURN_MANIFEST.json" and relative not in seen_paths
    )
    if unexpected_files:
        raise SystemExit("Customer return zip contains files not listed in the manifest: %s" % ", ".join(unexpected_files))
    return sorted(artifacts, key=lambda item: item["kind"])


def verify_customer_return_package(
    customer_return_zip: Path,
    sidecar: Path,
    expected_package_id: str | None = None,
    expected_review_session_id: str | None = None,
) -> dict[str, Any]:
    zip_info = verify_outer_sidecar(customer_return_zip, sidecar)
    root, files = load_archive_files(customer_return_zip)
    manifest = load_manifest(files)
    if expected_package_id and manifest.get("package_id") != expected_package_id:
        raise SystemExit("Customer return package_id mismatch: expected %s but got %s" % (expected_package_id, manifest.get("package_id")))
    review_session = manifest.get("review_session") if isinstance(manifest.get("review_session"), dict) else {}
    if expected_review_session_id and review_session.get("review_session_id") != expected_review_session_id:
        raise SystemExit(
            "Customer return review_session_id mismatch: expected %s but got %s"
            % (expected_review_session_id, review_session.get("review_session_id"))
        )
    artifacts = verify_artifacts(manifest, files)
    return {
        "receipt_type": RECEIPT_TYPE,
        "receipt_version": 1,
        "status": "verified_customer_return_package",
        "verified_at": now_iso(),
        "packet_root": root,
        "zip": zip_info,
        "manifest": {
            "return_type": manifest.get("return_type"),
            "return_version": manifest.get("return_version"),
            "package_id": manifest.get("package_id"),
            "review_session": review_session,
            "verification": manifest.get("verification"),
        },
        "artifacts": artifacts,
        "checks": {
            "outer_sha256_sidecar_verified": True,
            "single_packet_root": True,
            "return_manifest_verified": True,
            "artifact_hashes_verified": True,
            "artifact_sidecars_verified": True,
            "unexpected_files_rejected": True,
            "private_access_material_rejected": True,
        },
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify an evidence-only Agent Capsule customer return zip.")
    parser.add_argument("customer_return_zip", help="Console-generated .customer-return.zip returned by the evaluator.")
    parser.add_argument("--sidecar", help="Path to the returned .customer-return.zip.sha256 sidecar. Defaults to the adjacent sidecar.")
    parser.add_argument("--package-id", help="Optional package_id that must match RETURN_MANIFEST.json.")
    parser.add_argument("--review-session-id", help="Optional review_session_id that must match RETURN_MANIFEST.json.")
    parser.add_argument("--receipt-output", help="Write the verification receipt JSON to this path.")
    parser.add_argument("--json", action="store_true", help="Print the full verification receipt as JSON.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    zip_path = Path(args.customer_return_zip)
    sidecar = Path(args.sidecar) if args.sidecar else zip_path.with_suffix(zip_path.suffix + ".sha256")
    receipt = verify_customer_return_package(
        zip_path,
        sidecar,
        expected_package_id=args.package_id,
        expected_review_session_id=args.review_session_id,
    )
    if args.receipt_output:
        output = Path(args.receipt_output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print("Verified customer return package: %s" % zip_path)
        print("Package ID: %s" % receipt["manifest"]["package_id"])
        review_session = receipt["manifest"].get("review_session") or {}
        if review_session.get("review_session_id"):
            print("Review session: %s" % review_session["review_session_id"])
        print("Artifacts verified: %d" % len(receipt["artifacts"]))
        if args.receipt_output:
            print("Receipt: %s" % args.receipt_output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
