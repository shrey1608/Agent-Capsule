#!/usr/bin/env python3
"""Package a completed founder review return without local secrets."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SCORER_SCRIPT = ROOT / "scripts" / "founder-feedback-summary.py"
DEFAULT_OUTPUT_ROOT = Path(".agent-capsule/founder-review-returns")
FORBIDDEN_CONTENT_PATTERNS = [
    (re.compile(r"jwt=", re.IGNORECASE), "private review link or JWT query parameter"),
    (re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "bearer token"),
    (re.compile(r"evaluation_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "evaluation token"),
    (re.compile(r"session_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "session token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
]
FORBIDDEN_SUFFIXES = {".enc", ".log"}
AUTOFILL_DISABLED = {
    "enabled": False,
    "verification_summary": "",
    "updated_fields": [],
}
CUSTOMER_RETURN_IMPORT_DISABLED = {
    "enabled": False,
    "customer_return_zip": "",
    "updated_fields": [],
    "extracted_artifacts": [],
    "verification_summary": "",
}

CUSTOMER_RETURN_ARTIFACT_FIELDS = {
    "evidence_package": ("Evidence package path", "Evidence package SHA-256"),
    "policy_patch": ("Policy patch path", "Policy patch SHA-256"),
    "customer_report": ("Customer report path", "Customer report SHA-256"),
    "trace_claim": ("TRACE claim path", "TRACE claim SHA-256"),
    "gateway_claim": ("Gateway claim path", "Gateway claim SHA-256"),
    "enterprise_trust_record": ("Enterprise trust record path", "Enterprise trust record SHA-256"),
}


def load_scorer() -> Any:
    spec = importlib.util.spec_from_file_location("founder_feedback_summary", SCORER_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load %s" % SCORER_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return slug or "review"


def safe_text(label: str, text: str) -> None:
    for pattern, reason in FORBIDDEN_CONTENT_PATTERNS:
        if pattern.search(text):
            raise SystemExit("Refusing to package %s because it contains %s" % (label, reason))


def ensure_safe_file(path: Path) -> None:
    if not path.exists() or not path.is_file():
        raise SystemExit("Return file does not exist: %s" % path)
    if path.suffix in FORBIDDEN_SUFFIXES:
        raise SystemExit("Refusing to package forbidden local artifact type: %s" % path)
    try:
        safe_text(path.as_posix(), path.read_text(encoding="utf-8"))
    except UnicodeDecodeError as exc:
        raise SystemExit("Refusing to package non-text artifact: %s" % path) from exc


def ensure_safe_archive_entry(name: str, data: bytes) -> str:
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
        raise SystemExit("Refusing to import non-text customer return artifact: %s" % name) from exc
    safe_text(name, text)
    return relative


def require_relative_reference(path_value: str, field: str) -> Path:
    path = Path(path_value)
    if path.is_absolute():
        raise SystemExit("%s must be a portable relative path, not an absolute path: %s" % (field, path_value))
    normalized = path_value.replace("\\", "/")
    if normalized.startswith("../") or "/../" in normalized:
        raise SystemExit("%s must not contain parent-directory traversal: %s" % (field, path_value))
    return Path(normalized)


def sidecar_path(path: Path) -> Path:
    return path.with_suffix(path.suffix + ".sha256")


def sha256_bytes(data: bytes) -> str:
    import hashlib

    return "sha256:%s" % hashlib.sha256(data).hexdigest()


def sidecar_digest_from_bytes(data: bytes) -> str:
    try:
        first = data.decode("utf-8").split()[0]
    except (UnicodeDecodeError, IndexError):
        return ""
    normalized = first.lower()
    if not normalized.startswith("sha256:"):
        normalized = "sha256:%s" % normalized
    return normalized if re.fullmatch(r"sha256:[0-9a-f]{64}", normalized) else ""


def write_bytes_if_safe(path: Path, data: bytes) -> None:
    if path.exists():
        existing = path.read_bytes()
        if existing == data:
            return
        raise SystemExit("Refusing to overwrite existing file with different content: %s" % path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def normalized_reference(scorer: Any, value: str) -> str:
    return scorer.normalize_artifact_reference(value)


def field_matches_summary_value(scorer: Any, field: str, current: str, expected: str) -> bool:
    if field.endswith("SHA-256"):
        return scorer.normalize_sha256(current) == scorer.normalize_sha256(expected)
    return normalized_reference(scorer, current) == normalized_reference(scorer, expected)


def summary_artifact_values(scorer: Any, fields: dict[str, str], artifact_root: Path) -> dict[str, str]:
    summary_value = fields["Real-agent verification summary path"]
    if scorer.is_placeholder(summary_value):
        raise SystemExit("Cannot autofill artifacts because Real-agent verification summary path is missing")

    summary_ref = require_relative_reference(summary_value, "Real-agent verification summary path")
    summary_path = artifact_root / summary_ref
    if not summary_path.exists() or not summary_path.is_file():
        raise SystemExit("Real-agent verification summary does not exist: %s" % summary_path)

    try:
        summary_text = summary_path.read_text(encoding="utf-8")
        safe_text(summary_path.as_posix(), summary_text)
        payload = json.loads(summary_text)
    except UnicodeDecodeError as exc:
        raise SystemExit("Refusing to package non-text verification summary: %s" % summary_path) from exc
    except json.JSONDecodeError as exc:
        raise SystemExit("Real-agent verification summary is not valid JSON: %s" % summary_path) from exc

    expected = {
        "summary_type": "agent_capsule.real_agent_readiness_verification",
        "summary_version": 1,
        "status": "passed",
    }
    for key, value in expected.items():
        if payload.get(key) != value:
            raise SystemExit("Real-agent verification summary must contain %s=%r" % (key, value))

    artifacts = payload.get("artifacts")
    if not isinstance(artifacts, dict):
        raise SystemExit("Real-agent verification summary must include artifacts")

    replacements: dict[str, str] = {}
    for artifact_key, (path_field, sha_field) in scorer.VERIFICATION_ARTIFACT_FIELDS.items():
        artifact = artifacts.get(artifact_key)
        if not isinstance(artifact, dict):
            raise SystemExit("Real-agent verification summary missing artifact %s" % artifact_key)
        path_value = normalized_reference(scorer, str(artifact.get("relative_path") or ""))
        sha_value = scorer.normalize_sha256(str(artifact.get("sha256") or ""))
        if scorer.is_placeholder(path_value):
            raise SystemExit("Real-agent verification summary missing path for artifact %s" % artifact_key)
        if not sha_value:
            raise SystemExit("Real-agent verification summary missing SHA-256 for artifact %s" % artifact_key)
        require_relative_reference(path_value, path_field)
        replacements[path_field] = path_value
        replacements[sha_field] = sha_value
    return replacements


def rewrite_feedback_fields(feedback_form: Path, replacements: dict[str, str]) -> list[str]:
    if not replacements:
        return []

    original = feedback_form.read_text(encoding="utf-8")
    lines = original.splitlines()
    seen: set[str] = set()
    updated_lines: list[str] = []

    for raw_line in lines:
        stripped = raw_line.strip()
        matched_field = None
        for field in replacements:
            if stripped.lower().startswith(field.lower() + ":"):
                matched_field = field
                break
        if matched_field is None:
            updated_lines.append(raw_line)
            continue
        indent = raw_line[: len(raw_line) - len(raw_line.lstrip())]
        updated_lines.append("%s%s: %s" % (indent, matched_field, replacements[matched_field]))
        seen.add(matched_field)

    missing_fields = [field for field in replacements if field not in seen]
    if missing_fields and updated_lines and updated_lines[-1].strip():
        updated_lines.append("")
    for field in missing_fields:
        updated_lines.append("%s: %s" % (field, replacements[field]))

    feedback_form.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
    return sorted(replacements)


def customer_return_files(customer_return_zip: Path) -> tuple[dict[str, Any], dict[str, bytes]]:
    if not customer_return_zip.exists() or not customer_return_zip.is_file():
        raise SystemExit("Customer return zip does not exist: %s" % customer_return_zip)
    files: dict[str, bytes] = {}
    roots: set[str] = set()
    with zipfile.ZipFile(customer_return_zip) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            data = archive.read(info)
            relative = ensure_safe_archive_entry(info.filename, data)
            roots.add(PurePosixPath(info.filename).parts[0])
            if relative in files:
                raise SystemExit("Customer return zip contains duplicate file: %s" % relative)
            files[relative] = data
    if len(roots) != 1:
        raise SystemExit("Customer return zip must contain exactly one packet root")
    manifest_data = files.get("RETURN_MANIFEST.json")
    if manifest_data is None:
        raise SystemExit("Customer return zip is missing RETURN_MANIFEST.json")
    try:
        manifest = json.loads(manifest_data.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("Customer return manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise SystemExit("Customer return manifest must be a JSON object")
    if manifest.get("return_type") != "agent_capsule.customer_return_package":
        raise SystemExit("Customer return manifest must have return_type agent_capsule.customer_return_package")
    if manifest.get("return_version") != 1:
        raise SystemExit("Customer return manifest version must be 1")
    verification = manifest.get("verification")
    if not isinstance(verification, dict) or verification.get("all_artifact_hashes_verified") is not True:
        raise SystemExit("Customer return manifest must prove all artifact hashes were verified")
    return manifest, files


def import_customer_return_zip(
    scorer: Any,
    feedback_form: Path,
    fields: dict[str, str],
    artifact_root: Path,
    customer_return_zip: Path,
) -> tuple[dict[str, str], dict[str, Any]]:
    manifest, files = customer_return_files(customer_return_zip)
    artifact_summaries = manifest.get("artifacts")
    if not isinstance(artifact_summaries, list):
        raise SystemExit("Customer return manifest must include artifacts")
    by_kind = {
        str(item.get("kind")): item
        for item in artifact_summaries
        if isinstance(item, dict)
    }
    missing = sorted(set(CUSTOMER_RETURN_ARTIFACT_FIELDS) - set(by_kind))
    if missing:
        raise SystemExit("Customer return manifest missing artifacts: %s" % ", ".join(missing))

    replacements: dict[str, str] = {}
    extracted_artifacts: list[str] = []
    summary_artifacts: dict[str, dict[str, str]] = {}
    for kind, (path_field, sha_field) in CUSTOMER_RETURN_ARTIFACT_FIELDS.items():
        summary = by_kind[kind]
        if summary.get("hash_verified") is not True:
            raise SystemExit("Customer return artifact is not hash verified: %s" % kind)
        for forbidden_key in ("absolute_path", "sidecar_absolute_path"):
            if forbidden_key in summary:
                raise SystemExit("Customer return manifest must not include %s" % forbidden_key)
        relative_path = normalized_reference(scorer, str(summary.get("relative_path") or ""))
        sidecar_relative_path = normalized_reference(scorer, str(summary.get("sidecar_relative_path") or ""))
        package_path = normalized_reference(scorer, str(summary.get("package_path") or ""))
        sidecar_package_path = normalized_reference(scorer, str(summary.get("sidecar_package_path") or ""))
        expected_sha = scorer.normalize_sha256(str(summary.get("sha256") or ""))
        if not relative_path or not sidecar_relative_path or not package_path or not sidecar_package_path or not expected_sha:
            raise SystemExit("Customer return artifact summary is incomplete: %s" % kind)
        require_relative_reference(relative_path, path_field)
        require_relative_reference(sidecar_relative_path, "%s sidecar" % path_field)
        artifact_data = files.get(package_path)
        sidecar_data = files.get(sidecar_package_path)
        if artifact_data is None or sidecar_data is None:
            raise SystemExit("Customer return zip missing artifact payload for %s" % kind)
        actual_sha = sha256_bytes(artifact_data)
        if actual_sha != expected_sha:
            raise SystemExit("Customer return artifact hash mismatch for %s" % kind)
        sidecar_sha = sidecar_digest_from_bytes(sidecar_data)
        if sidecar_sha != expected_sha:
            raise SystemExit("Customer return sidecar hash mismatch for %s" % kind)
        write_bytes_if_safe(artifact_root / relative_path, artifact_data)
        write_bytes_if_safe(artifact_root / sidecar_relative_path, sidecar_data)
        extracted_artifacts.extend([relative_path, sidecar_relative_path])
        replacements[path_field] = relative_path
        replacements[sha_field] = expected_sha
        summary_artifacts[kind] = {"relative_path": relative_path, "sha256": expected_sha}

    review_session_id = scorer.review_session_id(replacements["Evidence package path"])
    if not review_session_id:
        raise SystemExit("Customer return artifacts must be under .agent-capsule/review-sessions/<id>/")
    package_id = str(manifest.get("package_id") or review_session_id)
    summary_relative = ".agent-capsule/readiness-summaries/%s.real-agent-summary.json" % slugify(package_id)
    summary_payload = {
        "summary_type": "agent_capsule.real_agent_readiness_verification",
        "summary_version": 1,
        "status": "passed",
        "review_session_id": review_session_id,
        "review_session_dir": ".agent-capsule/review-sessions/%s" % review_session_id,
        "trace_dir": ".agent-capsule/review-sessions/%s/traces" % review_session_id,
        "run_id": "not-recorded-in-customer-return-zip",
        "package_id": package_id,
        "artifacts": summary_artifacts,
        "source_customer_return_zip": customer_return_zip.name,
    }
    summary_data = (json.dumps(summary_payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    write_bytes_if_safe(artifact_root / summary_relative, summary_data)
    replacements["Real-agent verification summary path"] = summary_relative

    updated_fields = rewrite_feedback_fields(feedback_form, replacements)
    refreshed_fields = scorer.parse_feedback(feedback_form)
    return refreshed_fields, {
        "enabled": True,
        "customer_return_zip": customer_return_zip.name,
        "updated_fields": updated_fields,
        "extracted_artifacts": sorted(extracted_artifacts),
        "verification_summary": summary_relative,
    }


def autofill_artifact_fields(
    scorer: Any,
    feedback_form: Path,
    fields: dict[str, str],
    artifact_root: Path,
    verification_summary: str | None,
) -> tuple[dict[str, str], dict[str, Any]]:
    replacements: dict[str, str] = {}

    if verification_summary:
        summary_ref = require_relative_reference(verification_summary, "Real-agent verification summary path").as_posix()
        current_summary = fields["Real-agent verification summary path"]
        if scorer.is_placeholder(current_summary):
            replacements["Real-agent verification summary path"] = summary_ref
            fields["Real-agent verification summary path"] = summary_ref
        elif normalized_reference(scorer, current_summary) != normalized_reference(scorer, summary_ref):
            raise SystemExit("Real-agent verification summary path already has a different value")

    summary_values = summary_artifact_values(scorer, fields, artifact_root)
    for field, expected in summary_values.items():
        current = fields[field]
        if scorer.is_placeholder(current):
            replacements[field] = expected
            continue
        if not field_matches_summary_value(scorer, field, current, expected):
            raise SystemExit("%s already has a value that does not match the real-agent verification summary" % field)

    updated_fields = rewrite_feedback_fields(feedback_form, replacements)
    updated_fields_without_summary = [
        field for field in updated_fields if field != "Real-agent verification summary path"
    ]
    refreshed_fields = scorer.parse_feedback(feedback_form) if updated_fields else fields
    return refreshed_fields, {
        "enabled": True,
        "verification_summary": normalized_reference(scorer, refreshed_fields["Real-agent verification summary path"]),
        "updated_fields": updated_fields,
        "artifact_fields_updated": updated_fields_without_summary,
    }


def collect_files(scorer: Any, fields: dict[str, str], artifact_root: Path, feedback_form: Path) -> list[tuple[Path, str]]:
    files: list[tuple[Path, str]] = [(feedback_form, "feedback-form.md")]
    summary_ref = require_relative_reference(fields["Real-agent verification summary path"], "Real-agent verification summary path")
    summary_path = artifact_root / summary_ref
    files.append((summary_path, summary_ref.as_posix()))
    for path_field, _sha_field in scorer.ARTIFACT_FIELD_PAIRS:
        artifact_ref = require_relative_reference(fields[path_field], path_field)
        artifact_path = artifact_root / artifact_ref
        files.append((artifact_path, artifact_ref.as_posix()))
        files.append((sidecar_path(artifact_path), (artifact_ref.as_posix() + ".sha256")))
    for source, _archive_name in files:
        ensure_safe_file(source)
    return files


def package_return(
    feedback_form: Path,
    artifact_root: Path,
    output_root: Path,
    *,
    customer_return_zip: Path | None = None,
    autofill_artifacts: bool = False,
    verification_summary: str | None = None,
) -> dict[str, Any]:
    scorer = load_scorer()
    fields = scorer.parse_feedback(feedback_form)
    customer_return_import: dict[str, Any] = dict(CUSTOMER_RETURN_IMPORT_DISABLED)
    if customer_return_zip is not None:
        fields, customer_return_import = import_customer_return_zip(
            scorer,
            feedback_form,
            fields,
            artifact_root,
            customer_return_zip,
        )
    autofill_result: dict[str, Any] = dict(AUTOFILL_DISABLED)
    if autofill_artifacts or verification_summary:
        fields, autofill_result = autofill_artifact_fields(
            scorer,
            feedback_form,
            fields,
            artifact_root,
            verification_summary,
        )
    if scorer.used_example(fields["Command used after --"]):
        raise SystemExit("Refusing to package feedback that used --example or source-checkout example mode")
    artifact_ok, artifact_issues = scorer.artifact_files_verified(fields, artifact_root)
    summary_ok, summary_issues = scorer.verification_summary_bound(fields, artifact_root)
    if not artifact_ok or not summary_ok:
        raise SystemExit(
            "Founder review return is not verified: %s"
            % "; ".join(artifact_issues + summary_issues)
        )

    company = fields["Company"] or "company"
    evaluator = fields["Evaluator name"] or "reviewer"
    session_id = scorer.review_session_id(fields["Evidence package path"])
    created = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root_name = "agent-capsule-founder-review-return-%s-%s" % (slugify(company), slugify(evaluator))
    output_path = output_root / ("%s-%s-%s.zip" % (created, slugify(company), slugify(session_id)))
    files = collect_files(scorer, fields, artifact_root, feedback_form)
    file_sha256 = {
        archive_name: sha256_bytes(source.read_bytes())
        for source, archive_name in files
    }
    manifest = {
        "return_type": "agent_capsule.founder_review_return_packet",
        "return_version": 1,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "company": company,
        "evaluator_name": evaluator,
        "review_session_id": session_id,
        "feedback_form": "feedback-form.md",
        "artifact_root": ".",
        "zip_filename": output_path.name,
        "ok_to_score": True,
        "artifact_files_verified": True,
        "real_agent_verification_summary_bound": True,
        "artifact_autofill": autofill_result,
        "customer_return_import": customer_return_import,
        "included_files": [archive_name for _source, archive_name in files],
        "file_sha256": file_sha256,
        "safety": {
            "forbidden_suffixes": sorted(FORBIDDEN_SUFFIXES),
            "signed_urls_and_tokens_scanned": True,
            "raw_payload_sidecars_included": False,
            "logs_included": False,
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for source, archive_name in files:
            archive.write(source, "%s/%s" % (root_name, archive_name))
        archive.writestr(
            "%s/RETURN_MANIFEST.json" % root_name,
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        )
    zip_sha256 = sha256_bytes(output_path.read_bytes())
    zip_sidecar = output_path.with_suffix(output_path.suffix + ".sha256")
    zip_sidecar.write_text("%s  %s\n" % (zip_sha256, output_path.name), encoding="utf-8")
    manifest["zip_path"] = output_path.as_posix()
    manifest["zip_sha256"] = zip_sha256
    manifest["zip_sidecar_path"] = zip_sidecar.as_posix()
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package a verified founder review return zip.")
    parser.add_argument("--feedback-form", required=True, help="Completed founder feedback markdown form.")
    parser.add_argument("--artifact-root", default=".", help="Root used to resolve feedback artifact paths.")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_ROOT), help="Directory for return zips.")
    parser.add_argument(
        "--customer-return-zip",
        help="Console-generated .customer-return.zip to import and bind to the completed feedback form.",
    )
    parser.add_argument(
        "--autofill-artifacts",
        action="store_true",
        help="Fill blank artifact path/SHA-256 fields from the real-agent verification summary before packaging.",
    )
    parser.add_argument(
        "--verification-summary",
        help="Portable real-agent verification summary path to write when the feedback form summary path is blank. Also enables artifact autofill.",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable return metadata.")
    args = parser.parse_args(argv)

    result = package_return(
        Path(args.feedback_form),
        Path(args.artifact_root),
        Path(args.output_dir),
        customer_return_zip=Path(args.customer_return_zip) if args.customer_return_zip else None,
        autofill_artifacts=args.autofill_artifacts,
        verification_summary=args.verification_summary,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("Founder review return package created.")
        print("Zip: %s" % result["zip_path"])
        print("SHA-256: %s" % result["zip_sha256"])
        print("Sidecar: %s" % result["zip_sidecar_path"])
        print("Return type: %s" % result["return_type"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
