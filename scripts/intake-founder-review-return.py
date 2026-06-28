#!/usr/bin/env python3
"""Safely intake a returned founder review packet for scoring."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import secrets
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SCORER_SCRIPT = ROOT / "scripts" / "founder-feedback-summary.py"
DEFAULT_BATCH_ROOT = Path(".agent-capsule/founder-review-batches")
DEFAULT_FEEDBACK_ROOT = Path(".agent-capsule/founder-feedback")
DEFAULT_INTAKE_ROOT = Path(".agent-capsule/founder-review-intake")
FORBIDDEN_CONTENT_PATTERNS = [
    (re.compile(r"jwt=", re.IGNORECASE), "private review link or JWT query parameter"),
    (re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "bearer token"),
    (re.compile(r"evaluation_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "evaluation token"),
    (re.compile(r"session_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "session token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
]
FORBIDDEN_SUFFIXES = {".enc", ".log"}


def load_scorer() -> Any:
    spec = importlib.util.spec_from_file_location("founder_feedback_summary_for_intake", SCORER_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load %s" % SCORER_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["founder_feedback_summary_for_intake"] = module
    spec.loader.exec_module(module)
    return module


scorer = load_scorer()


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return slug or "review"


def safe_text(label: str, text: str) -> None:
    for pattern, reason in FORBIDDEN_CONTENT_PATTERNS:
        if pattern.search(text):
            raise SystemExit("Refusing to intake %s because it contains %s" % (label, reason))


def safe_archive_relative(name: str) -> tuple[str, str]:
    path = PurePosixPath(name)
    if path.is_absolute():
        raise SystemExit("Return zip contains an absolute path: %s" % name)
    parts = path.parts
    if len(parts) < 2:
        raise SystemExit("Return zip entry must be under one packet root: %s" % name)
    if any(part in {"", ".", ".."} for part in parts):
        raise SystemExit("Return zip entry contains unsafe path segment: %s" % name)
    relative = PurePosixPath(*parts[1:]).as_posix()
    if any(part.endswith(tuple(FORBIDDEN_SUFFIXES)) for part in PurePosixPath(relative).parts):
        raise SystemExit("Return zip contains forbidden local artifact type: %s" % name)
    return parts[0], relative


def load_json_text(label: str, text: str) -> dict[str, Any]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SystemExit("%s is not valid JSON: %s" % (label, exc)) from exc
    if not isinstance(payload, dict):
        raise SystemExit("%s must contain a JSON object" % label)
    return payload


def sha256_bytes(data: bytes) -> str:
    return "sha256:%s" % hashlib.sha256(data).hexdigest()


def valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"sha256:[0-9a-f]{64}", value.lower()))


def parse_feedback_text(text: str) -> dict[str, str]:
    values: dict[str, str] = {field: "" for field in scorer.FIELDS}
    current_field: str | None = None
    current_lines: list[str] = []

    def flush() -> None:
        nonlocal current_field, current_lines
        if current_field is not None:
            values[current_field] = "\n".join(current_lines).strip()
        current_field = None
        current_lines = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        matched_field = None
        matched_value = ""
        field_candidates = [(field, field) for field in scorer.FIELDS] + [
            (alias, canonical) for alias, canonical in scorer.FIELD_ALIASES.items()
        ]
        for field, canonical_field in field_candidates:
            normalized_line = line.lower()
            normalized_field = field.lower()
            colon_prefix = normalized_field + ":"
            question_prefix = normalized_field + " "
            if normalized_line.startswith(colon_prefix):
                matched_field = canonical_field
                matched_value = line[len(field) + 1:].strip()
                break
            if field.endswith("?") and normalized_line.startswith(question_prefix):
                matched_field = canonical_field
                matched_value = line[len(field):].strip()
                break
        if matched_field is not None:
            flush()
            current_field = matched_field
            current_lines = [matched_value] if matched_value else []
            continue
        if current_field is not None and line:
            current_lines.append(raw_line.rstrip())
    flush()
    return values


def validate_file_hash_manifest(manifest: dict[str, Any], files: dict[str, bytes]) -> None:
    actual = sorted(relative for relative in files if relative != "RETURN_MANIFEST.json")
    file_sha256 = manifest.get("file_sha256")
    if not isinstance(file_sha256, dict):
        raise SystemExit("Return manifest is missing file_sha256 metadata")
    if sorted(file_sha256) != actual:
        raise SystemExit("Return manifest file_sha256 keys do not match zip contents")
    for relative in actual:
        expected = file_sha256.get(relative)
        if not valid_sha256(expected):
            raise SystemExit("Return manifest file_sha256 is invalid for %s" % relative)
        actual_digest = sha256_bytes(files[relative])
        if not secrets.compare_digest(str(expected).lower(), actual_digest):
            raise SystemExit("Return manifest file_sha256 mismatch for %s" % relative)


def validate_return_identity(manifest: dict[str, Any], files: dict[str, bytes]) -> dict[str, str]:
    feedback_data = files.get("feedback-form.md")
    if feedback_data is None:
        raise SystemExit("Return zip is missing feedback-form.md")
    fields = parse_feedback_text(feedback_data.decode("utf-8"))
    company = str(manifest.get("company") or "")
    evaluator = str(manifest.get("evaluator_name") or "")
    session_id = str(manifest.get("review_session_id") or "")
    if scorer.is_placeholder(company) or scorer.normalize(company) != scorer.normalize(fields["Company"]):
        raise SystemExit("Return manifest company does not match feedback form")
    if scorer.is_placeholder(evaluator) or scorer.normalize(evaluator) != scorer.normalize(fields["Evaluator name"]):
        raise SystemExit("Return manifest evaluator_name does not match feedback form")
    artifact_session = scorer.artifact_review_session_id(fields)
    if not artifact_session or session_id != artifact_session:
        raise SystemExit("Return manifest review_session_id does not match feedback artifacts")
    return fields


def read_return_zip(return_zip: Path) -> tuple[dict[str, Any], dict[str, bytes]]:
    if not return_zip.exists() or not return_zip.is_file():
        raise SystemExit("Return zip does not exist: %s" % return_zip)
    files: dict[str, bytes] = {}
    roots: set[str] = set()
    with zipfile.ZipFile(return_zip) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            root, relative = safe_archive_relative(info.filename)
            roots.add(root)
            data = archive.read(info)
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SystemExit("Refusing to intake non-text artifact: %s" % info.filename) from exc
            safe_text(info.filename, text)
            if relative in files:
                raise SystemExit("Return zip contains duplicate file: %s" % relative)
            files[relative] = data
    if len(roots) != 1:
        raise SystemExit("Return zip must contain exactly one packet root")
    manifest_data = files.get("RETURN_MANIFEST.json")
    if manifest_data is None:
        raise SystemExit("Return zip is missing RETURN_MANIFEST.json")
    manifest = load_json_text("RETURN_MANIFEST.json", manifest_data.decode("utf-8"))
    if manifest.get("return_type") != "agent_capsule.founder_review_return_packet":
        raise SystemExit("Return manifest must have return_type agent_capsule.founder_review_return_packet")
    if manifest.get("return_version") != 1:
        raise SystemExit("Return manifest version must be 1")
    if manifest.get("ok_to_score") is not True:
        raise SystemExit("Return manifest must have ok_to_score=true")
    safety = manifest.get("safety")
    if not isinstance(safety, dict):
        raise SystemExit("Return manifest is missing safety metadata")
    if safety.get("raw_payload_sidecars_included") is not False or safety.get("logs_included") is not False:
        raise SystemExit("Return manifest safety metadata indicates unsafe local artifacts")
    included = manifest.get("included_files")
    if not isinstance(included, list) or not all(isinstance(item, str) for item in included):
        raise SystemExit("Return manifest included_files must be a list of strings")
    actual = sorted(relative for relative in files if relative != "RETURN_MANIFEST.json")
    if sorted(included) != actual:
        raise SystemExit("Return manifest included_files does not match zip contents")
    validate_file_hash_manifest(manifest, files)
    validate_return_identity(manifest, files)
    return manifest, files


def write_bytes_if_safe(path: Path, data: bytes, *, overwrite: bool) -> None:
    if path.exists():
        existing = path.read_bytes()
        if secrets.compare_digest(existing, data):
            return
        if not overwrite:
            raise SystemExit("Refusing to overwrite existing file with different content: %s" % path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def existing_feedback_returned(path: Path) -> bool:
    if not path.exists():
        return False
    fields = scorer.parse_feedback(path)
    yes_no_fields = [
        "Did the first screen show your real agent?",
        "Did the private review link open on your real run without Agent Capsule team help?",
        "Did anything feel canned or disconnected from your real agent?",
        "Could you explain where data went after 5 minutes?",
        "Could you identify a policy change to make?",
        "Could you generate and verify customer evidence?",
    ]
    open_fields = [
        "Evaluation date",
        "Evidence package path",
        "Policy patch path",
        "Customer report path",
        "TRACE claim path",
        "Gateway claim path",
        "Enterprise trust record path",
        "What would block using this with a customer?",
        "What would make this sticky enough to use weekly?",
        "What confused you?",
        "What felt production-ready enough for customer review?",
        "Price expectation",
        "Security/procurement concern",
        "Top 3 requested improvements",
    ]
    pay = fields.get("Would you pay for this today?", "")
    return (
        (not scorer.is_placeholder(pay) and (scorer.pay_signal(pay) or scorer.is_no(pay)))
        or any(scorer.is_yes(fields.get(field, "")) or scorer.is_no(fields.get(field, "")) for field in yes_no_fields)
        or any(not scorer.is_placeholder(fields.get(field, "")) for field in open_fields)
    )


def load_batch_manifest(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.exists():
        return None
    return load_json_text(path.as_posix(), path.read_text(encoding="utf-8"))


def feedback_destination(
    *,
    manifest: dict[str, Any],
    batch: str,
    batch_manifest: dict[str, Any] | None,
    slot: str | None,
    feedback_output: Path | None,
    feedback_root: Path,
) -> tuple[Path, str]:
    if feedback_output is not None:
        return feedback_output, "explicit_feedback_output"
    reviewers = batch_manifest.get("reviewers") if isinstance(batch_manifest, dict) else None
    if isinstance(reviewers, list):
        matches = []
        company = scorer.normalize(str(manifest.get("company") or ""))
        evaluator = scorer.normalize(str(manifest.get("evaluator_name") or ""))
        for item in reviewers:
            if not isinstance(item, dict):
                continue
            if slot and str(item.get("slot") or "") != slot:
                continue
            item_company = scorer.normalize(str(item.get("company") or ""))
            item_evaluator = scorer.normalize(str(item.get("evaluator_name") or ""))
            if item_company != company:
                continue
            if item_evaluator and evaluator and item_evaluator != evaluator:
                continue
            matches.append(item)
        if len(matches) == 1 and isinstance(matches[0].get("feedback"), str):
            return Path(str(matches[0]["feedback"])), "batch_manifest"
        if slot:
            raise SystemExit("No unique reviewer entry matched slot %s in batch manifest" % slot)
        if len(matches) > 1:
            raise SystemExit("Multiple reviewer entries matched return manifest; rerun intake with --slot")
        raise SystemExit("No reviewer entry matched return manifest in batch manifest")
    company_slug = slugify(str(manifest.get("company") or "company"))
    evaluator_slug = slugify(str(manifest.get("evaluator_name") or "reviewer"))
    session_slug = slugify(str(manifest.get("review_session_id") or "session"))
    return feedback_root / batch / ("%s-%s-%s.md" % (company_slug, evaluator_slug, session_slug)), "generated"


def verify_copied_return(feedback_path: Path, artifact_root: Path) -> tuple[bool, list[str]]:
    fields = scorer.parse_feedback(feedback_path)
    issues: list[str] = []
    if scorer.used_example(fields["Command used after --"]):
        issues.append("feedback used --example or source-checkout example mode")
    artifact_ok, artifact_issues = scorer.artifact_files_verified(fields, artifact_root)
    summary_ok, summary_issues = scorer.verification_summary_bound(fields, artifact_root)
    if not artifact_ok:
        issues.extend(artifact_issues)
    if not summary_ok:
        issues.extend(summary_issues)
    return not issues, issues


def intake_return(
    *,
    return_zip: Path,
    batch: str,
    artifact_root: Path,
    feedback_root: Path,
    batch_manifest_path: Path | None,
    slot: str | None,
    feedback_output: Path | None,
    intake_root: Path,
    overwrite: bool,
) -> dict[str, Any]:
    manifest, files = read_return_zip(return_zip)
    batch_manifest = load_batch_manifest(batch_manifest_path)
    feedback_dest, feedback_match = feedback_destination(
        manifest=manifest,
        batch=batch,
        batch_manifest=batch_manifest,
        slot=slot,
        feedback_output=feedback_output,
        feedback_root=feedback_root,
    )
    if feedback_dest.exists() and existing_feedback_returned(feedback_dest) and not overwrite:
        raise SystemExit("Refusing to overwrite an already returned feedback form: %s" % feedback_dest)

    intake_dir = intake_root / ("%s-%s-%s" % (
        timestamp(),
        slugify(str(manifest.get("company") or "company")),
        slugify(str(manifest.get("review_session_id") or "session")),
    ))
    copied_artifacts = []
    for relative, data in files.items():
        if relative == "RETURN_MANIFEST.json":
            write_bytes_if_safe(intake_dir / relative, data, overwrite=overwrite)
            continue
        if relative == "feedback-form.md":
            write_bytes_if_safe(intake_dir / relative, data, overwrite=overwrite)
            write_bytes_if_safe(feedback_dest, data, overwrite=True)
            continue
        target = artifact_root / relative
        write_bytes_if_safe(intake_dir / relative, data, overwrite=overwrite)
        write_bytes_if_safe(target, data, overwrite=overwrite)
        copied_artifacts.append(target.as_posix())

    ok, verification_issues = verify_copied_return(feedback_dest, artifact_root)
    if not ok:
        raise SystemExit("Intaked return does not verify after copy: %s" % "; ".join(verification_issues))

    receipt = {
        "receipt_type": "agent_capsule.founder_review_return_intake_receipt",
        "receipt_version": 1,
        "generated_at": now_iso(),
        "status": "intaked_verified_return",
        "batch": batch,
        "return_zip": return_zip.as_posix(),
        "company": manifest.get("company"),
        "evaluator_name": manifest.get("evaluator_name"),
        "review_session_id": manifest.get("review_session_id"),
        "feedback_match": feedback_match,
        "feedback_form": feedback_dest.as_posix(),
        "artifact_root": artifact_root.as_posix(),
        "intake_dir": intake_dir.as_posix(),
        "copied_artifacts": copied_artifacts,
        "artifact_files_verified": True,
        "real_agent_verification_summary_bound": True,
        "safety": manifest.get("safety"),
        "next_commands": [
            "python3 scripts/founder-review-status.py --batch %s --verify-artifacts --require-verification-summary --artifact-root %s" % (batch, artifact_root.as_posix()),
            "bash scripts/score-founder-review-batch.sh --batch %s --artifact-root %s" % (batch, artifact_root.as_posix()),
        ],
        "not_a_claim": [
            "This intake receipt proves one returned packet was safely imported and verified.",
            "Founder readiness is claimable only from agent_capsule.founder_readiness_claim_receipt after the strict 25-30 review gate passes.",
        ],
    }
    write_bytes_if_safe(
        intake_dir / "INTAKE_RECEIPT.json",
        (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        overwrite=overwrite,
    )
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safely intake a returned founder review packet zip.")
    parser.add_argument("--return-zip", required=True, help="Returned agent_capsule.founder_review_return_packet zip.")
    parser.add_argument("--batch", default="batch-1", help="Founder feedback batch id. Defaults to batch-1.")
    parser.add_argument("--batch-manifest", help="Batch manifest path. Defaults under .agent-capsule/founder-review-batches/<batch>/manifest.json when present.")
    parser.add_argument("--slot", help="Reviewer slot to match in the batch manifest when company names are ambiguous.")
    parser.add_argument("--feedback-output", help="Explicit destination path for the completed feedback form.")
    parser.add_argument("--feedback-root", default=str(DEFAULT_FEEDBACK_ROOT), help="Root for feedback forms.")
    parser.add_argument("--artifact-root", default=".", help="Root where returned artifacts should be copied for scoring.")
    parser.add_argument("--intake-root", default=str(DEFAULT_INTAKE_ROOT), help="Audit-copy root for returned packets.")
    parser.add_argument("--receipt-output", help="Optional path for a copy of the intake receipt JSON.")
    parser.add_argument("--overwrite", action="store_true", help="Allow overwriting existing returned feedback or artifacts.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable intake receipt.")
    args = parser.parse_args(argv)

    batch = slugify(args.batch)
    default_manifest = DEFAULT_BATCH_ROOT / batch / "manifest.json"
    batch_manifest_path = Path(args.batch_manifest) if args.batch_manifest else (default_manifest if default_manifest.exists() else None)
    receipt = intake_return(
        return_zip=Path(args.return_zip),
        batch=batch,
        artifact_root=Path(args.artifact_root),
        feedback_root=Path(args.feedback_root),
        batch_manifest_path=batch_manifest_path,
        slot=args.slot,
        feedback_output=Path(args.feedback_output) if args.feedback_output else None,
        intake_root=Path(args.intake_root),
        overwrite=args.overwrite,
    )
    if args.receipt_output:
        receipt_path = Path(args.receipt_output)
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print("Founder review return intaked.")
        print("Status: %s" % receipt["status"])
        print("Feedback form: %s" % receipt["feedback_form"])
        print("Intake receipt: %s/INTAKE_RECEIPT.json" % receipt["intake_dir"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
