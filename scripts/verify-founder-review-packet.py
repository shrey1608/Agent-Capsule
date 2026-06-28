#!/usr/bin/env python3
"""Verify a received founder/customer review packet directory or zip."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


RECEIPT_TYPE = "agent_capsule.founder_review_packet_verification"
EXPORT_TYPE = "agent_capsule.founder_review_packet_export"
SINGLE_MANIFEST_TYPE = "agent_capsule.founder_handoff_packet"
REVIEWER_MANIFEST_TYPE = "agent_capsule.founder_review_reviewer_packet"
REDACTED_READINESS_RECEIPT = "operator-verified-readiness-receipt-not-included"
REQUIRED_COMMON_FILES = {
    "START_HERE.md",
    "LIMITATIONS.md",
    "CUSTOMER_PILOT_HANDOFF.md",
    "handoff.md",
    "ENTERPRISE_REVIEW_CHECKLIST.md",
    "feedback-form.md",
    "EXPORT_MANIFEST.json",
}
FORBIDDEN_SUFFIXES = {".enc", ".log"}
FORBIDDEN_PATH_PARTS = {"payloads", "keys"}
FORBIDDEN_CONTENT_PATTERNS = [
    (re.compile(r"jwt=", re.IGNORECASE), "private review link or JWT query parameter"),
    (
        re.compile(r"https?://(?:127\.0\.0\.1|localhost|\[::1\])[:/?#][^\s\"')>]*(?:jwt|session)=", re.IGNORECASE),
        "private localhost review link",
    ),
    (re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "Authorization bearer token"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9_.-]{24,}", re.IGNORECASE), "bearer token"),
    (re.compile(r"evaluation_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "evaluation token"),
    (re.compile(r"session_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "session token"),
    (re.compile(r"review_jwt[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "review JWT"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (re.compile(r"not a standalone (?:application |app )?bundle", re.IGNORECASE), "unfinished standalone-bundle framing"),
    (re.compile(r"\bsource access\b", re.IGNORECASE), "source-access framing instead of reviewed product path"),
    (re.compile(r"source[- ]first", re.IGNORECASE), "source-first framing"),
    (re.compile(r"pre-1\.0", re.IGNORECASE), "pre-1.0 framing"),
    (re.compile(r"not a demo", re.IGNORECASE), "demo-framed packet copy"),
    (re.compile(r"demo workspace", re.IGNORECASE), "demo-workspace framing"),
    (re.compile(r"mock workspace", re.IGNORECASE), "mock-workspace framing"),
    (re.compile(r"sample workspace", re.IGNORECASE), "sample-workspace framing"),
]


class VerificationError(Exception):
    """A founder packet verification failure."""


class Checks:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def pass_(self, check_id: str, detail: str) -> None:
        self.items.append({"id": check_id, "status": "pass", "detail": detail})

    def fail(self, check_id: str, detail: str) -> None:
        self.items.append({"id": check_id, "status": "fail", "detail": detail})

    @property
    def failed(self) -> bool:
        return any(item["status"] == "fail" for item in self.items)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError("invalid JSON in %s: %s" % (path, exc)) from exc
    if not isinstance(payload, dict):
        raise VerificationError("JSON document must be an object: %s" % path)
    return payload


def is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def safe_extract_zip(zip_path: Path, temp_root: Path) -> Path:
    with zipfile.ZipFile(zip_path) as archive:
        for member in archive.infolist():
            name = member.filename
            if name.startswith("/") or Path(name).is_absolute() or ".." in Path(name).parts:
                raise VerificationError("zip contains unsafe path: %s" % name)
            target = (temp_root / name).resolve()
            if not is_relative_to(target, temp_root):
                raise VerificationError("zip member escapes extraction root: %s" % name)
        archive.extractall(temp_root)
    return temp_root


def find_packet_root(search_root: Path) -> Path:
    manifests = sorted(path for path in search_root.rglob("EXPORT_MANIFEST.json") if path.is_file())
    if not manifests:
        raise VerificationError("missing EXPORT_MANIFEST.json")
    if len(manifests) > 1:
        raise VerificationError("multiple EXPORT_MANIFEST.json files found")
    return manifests[0].parent


def load_packet_root(input_path: Path, temp_root: Path) -> tuple[Path, bool]:
    source = input_path.resolve()
    if source.is_file() and source.suffix.lower() == ".zip":
        return find_packet_root(safe_extract_zip(source, temp_root)), True
    if source.is_dir():
        return find_packet_root(source), False
    raise VerificationError("packet input must be a directory or .zip file: %s" % input_path)


def file_names(root: Path) -> set[str]:
    return {path.name for path in root.iterdir() if path.is_file()}


def scan_packet(root: Path) -> tuple[int, list[dict[str, str]]]:
    problems: list[dict[str, str]] = []
    scanned_files = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        parts = set(Path(relative).parts)
        if path.suffix in FORBIDDEN_SUFFIXES:
            problems.append({"path": relative, "reason": "forbidden local artifact suffix %s" % path.suffix})
        if parts & FORBIDDEN_PATH_PARTS:
            problems.append({"path": relative, "reason": "raw local payload/key directory is not sendable"})
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            problems.append({"path": relative, "reason": "non-text artifact requires explicit export review"})
            continue
        scanned_files += 1
        for pattern, reason in FORBIDDEN_CONTENT_PATTERNS:
            if pattern.search(text):
                problems.append({"path": relative, "reason": reason})
    return scanned_files, problems


def check_export_manifest(root: Path, checks: Checks) -> dict[str, Any]:
    payload = load_json(root / "EXPORT_MANIFEST.json")
    if payload.get("export_type") == EXPORT_TYPE and payload.get("export_version") == 1:
        checks.pass_("export_manifest_type", "EXPORT_MANIFEST.json has the founder review packet export profile")
    else:
        checks.fail("export_manifest_type", "EXPORT_MANIFEST.json has the wrong type or version")
    if payload.get("send_status") == "ready_to_send":
        checks.pass_("send_status", "packet send_status is ready_to_send")
    else:
        checks.fail("send_status", "packet send_status is %s" % payload.get("send_status"))
    if payload.get("readiness_receipt_status") == "passed":
        checks.pass_("readiness_receipt", "operator readiness receipt status was passed")
    else:
        checks.fail("readiness_receipt", "operator readiness receipt status is %s" % payload.get("readiness_receipt_status"))
    safety = payload.get("safety") if isinstance(payload.get("safety"), dict) else {}
    if safety.get("signed_urls_and_tokens_scanned") is True and safety.get("raw_payload_sidecars_included") is False:
        checks.pass_("export_safety", "export manifest records token scan and no raw payload sidecars")
    else:
        checks.fail("export_safety", "export manifest safety section is incomplete")
    included_files = payload.get("included_files")
    if isinstance(included_files, list) and "LIMITATIONS.md" in included_files and "CUSTOMER_PILOT_HANDOFF.md" in included_files:
        checks.pass_("export_limitations_manifest", "export manifest records packet-local LIMITATIONS.md and CUSTOMER_PILOT_HANDOFF.md")
    else:
        checks.fail("export_limitations_manifest", "export manifest must include packet-local LIMITATIONS.md and CUSTOMER_PILOT_HANDOFF.md")
    return payload


def check_text(root: Path, filename: str, checks: Checks, required: list[str]) -> str:
    path = root / filename
    if not path.exists():
        checks.fail("required_text_%s" % filename, "missing %s" % filename)
        return ""
    text = path.read_text(encoding="utf-8")
    missing = [snippet for snippet in required if snippet not in text]
    if missing:
        checks.fail("required_text_%s" % filename, "%s is missing: %s" % (filename, ", ".join(missing)))
    else:
        checks.pass_("required_text_%s" % filename, "%s contains required review guidance" % filename)
    return text


def check_single_manifest(root: Path, checks: Checks) -> dict[str, Any]:
    path = root / "manifest.json"
    payload = load_json(path)
    if payload.get("manifest_type") == SINGLE_MANIFEST_TYPE and payload.get("manifest_version") == 1:
        checks.pass_("single_manifest_type", "manifest.json has the founder handoff profile")
    else:
        checks.fail("single_manifest_type", "manifest.json has the wrong type or version")
    if payload.get("send_status") == "ready_to_send":
        checks.pass_("single_manifest_send_status", "manifest send_status is ready_to_send")
    else:
        checks.fail("single_manifest_send_status", "manifest send_status is %s" % payload.get("send_status"))
    if payload.get("readiness_receipt") == REDACTED_READINESS_RECEIPT and payload.get("readiness_receipt_status") == "passed":
        checks.pass_("readiness_receipt_redacted", "readiness receipt is redacted and status is passed")
    else:
        checks.fail("readiness_receipt_redacted", "readiness receipt must be redacted with passed status")
    if payload.get("evaluator_must_generate_own_artifacts") is True and payload.get("verified_artifacts_scope") == "operator_pre_send_readiness_only_not_evaluator_return_artifacts":
        checks.pass_("operator_baseline_scope", "operator baseline artifacts are not treated as evaluator return artifacts")
    else:
        checks.fail("operator_baseline_scope", "packet must require evaluator-generated artifacts")
    if isinstance(payload.get("verified_artifacts"), dict) and payload.get("verified_review_session_id"):
        checks.pass_("verified_baseline_artifacts", "manifest records operator baseline real-agent artifacts")
    else:
        checks.fail("verified_baseline_artifacts", "manifest is missing operator baseline artifacts")
    return payload


def check_reviewer_manifest(root: Path, checks: Checks) -> dict[str, Any]:
    payload = load_json(root / "reviewer-manifest.json")
    if payload.get("manifest_type") == REVIEWER_MANIFEST_TYPE and payload.get("manifest_version") == 1:
        checks.pass_("reviewer_manifest_type", "reviewer-manifest.json has the reviewer packet profile")
    else:
        checks.fail("reviewer_manifest_type", "reviewer-manifest.json has the wrong type or version")
    privacy = payload.get("privacy") if isinstance(payload.get("privacy"), dict) else {}
    if privacy.get("full_batch_manifest_included") is False and privacy.get("other_reviewer_entries_included") is False:
        checks.pass_("reviewer_privacy", "reviewer packet excludes full batch and other reviewer entries")
    else:
        checks.fail("reviewer_privacy", "reviewer privacy flags must exclude full batch and other reviewer entries")
    if payload.get("slot") and payload.get("company"):
        checks.pass_("reviewer_identity", "reviewer packet includes slot and company")
    else:
        checks.fail("reviewer_identity", "reviewer packet must include slot and company")
    return payload


def check_product_reference_binding(
    root: Path,
    export_manifest: dict[str, Any],
    packet_manifest: dict[str, Any],
    checks: Checks,
) -> None:
    export_reference = str(export_manifest.get("reviewed_product_reference") or "").strip()
    packet_reference = str(packet_manifest.get("reviewed_product_reference") or "").strip()
    bound_files = [
        "START_HERE.md",
        "handoff.md",
        "ENTERPRISE_REVIEW_CHECKLIST.md",
    ]
    file_bindings = {}
    for filename in bound_files:
        path = root / filename
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        file_bindings[filename] = bool(export_reference and export_reference in text)
    if export_reference and packet_reference and export_reference == packet_reference and all(file_bindings.values()):
        checks.pass_(
            "reviewed_product_reference_binding",
            "export manifest, packet manifest, START_HERE.md, handoff.md, and ENTERPRISE_REVIEW_CHECKLIST.md bind the same reviewed product reference",
        )
    else:
        checks.fail(
            "reviewed_product_reference_binding",
            "reviewed product reference mismatch or missing: export=%s packet=%s file_bindings=%s"
            % (
                export_reference or "missing",
                packet_reference or "missing",
                json.dumps(file_bindings, sort_keys=True),
            ),
        )


def verify_packet(packet_root: Path) -> dict[str, Any]:
    root = packet_root.resolve()
    checks = Checks()
    names = file_names(root)
    missing_common = sorted(REQUIRED_COMMON_FILES - names)
    if missing_common:
        checks.fail("required_files", "missing required files: %s" % ", ".join(missing_common))
    else:
        checks.pass_("required_files", "all required common founder packet files are present")
    if "batch-manifest.json" in names:
        checks.fail("batch_manifest_excluded", "reviewer packet must not include batch-manifest.json")
    else:
        checks.pass_("batch_manifest_excluded", "full batch manifest is not included")

    export_manifest = check_export_manifest(root, checks) if "EXPORT_MANIFEST.json" in names else {}
    scanned_files, scan_problems = scan_packet(root)
    if scan_problems:
        checks.fail("recipient_safety_rescan", "unsafe files found: %s" % json.dumps(scan_problems, sort_keys=True))
    else:
        checks.pass_("recipient_safety_rescan", "recipient-side safety rescan passed for %s text files" % scanned_files)

    packet_kind = "unknown"
    packet_manifest: dict[str, Any] = {}
    if "manifest.json" in names:
        packet_kind = "single_founder_packet"
        packet_manifest = check_single_manifest(root, checks)
    elif "reviewer-manifest.json" in names:
        packet_kind = "reviewer_scoped_packet"
        packet_manifest = check_reviewer_manifest(root, checks)
    else:
        checks.fail("packet_manifest", "missing manifest.json or reviewer-manifest.json")

    if export_manifest and packet_manifest:
        check_product_reference_binding(root, export_manifest, packet_manifest, checks)

    check_text(
        root,
        "START_HERE.md",
        checks,
        [
            "No Agent Capsule account or hosted login is expected",
            "local review console",
            "real-run packet",
            "Complete evidence package",
            "review access JWTs",
            "packet-local `LIMITATIONS.md`",
            "TRACE claim JWT and gateway claim JWT files are verifier artifacts",
            "Founder validation is not claimed" if packet_kind == "single_founder_packet" else "real local-agent evaluation",
        ],
    )
    check_text(
        root,
        "LIMITATIONS.md",
        checks,
        [
            "Explicit Non-Claims",
            "Third-party AgentTrust acceptance",
            "External TRACE conformance certification",
            "External cMCP gateway certification",
            "Hardware-backed TEE or confidential-computing attestation",
            "Founder-Readiness Claim",
            "25 distinct verified review-session IDs",
            "The bundled source-checkout example is developer validation only.",
        ],
    )
    check_text(
        root,
        "CUSTOMER_PILOT_HANDOFF.md",
        checks,
        [
            "not a hosted login flow and not a canned workspace",
            "What They Run",
            "Complete evidence package",
            "customer return zip",
            "Evidence-only review",
            "package-customer-review-return.py",
            "verify-enterprise-buyer-packet.py",
            "25 distinct verified review-session IDs",
        ],
    )
    check_text(
        root,
        "handoff.md",
        checks,
        [
            "real agent",
            'customer-pilot-doctor.sh" --',
            'start-local-review.sh" --',
            "Complete evidence package",
            "review access JWTs",
            "TRACE claim JWT and gateway claim JWT are verifier artifacts",
            "--customer-return-zip",
            "scoreable review return zip",
        ],
    )
    check_text(
        root,
        "ENTERPRISE_REVIEW_CHECKLIST.md",
        checks,
        ["real", "feedback"],
    )

    status = "failed" if checks.failed else "verified"
    return {
        "receipt_type": RECEIPT_TYPE,
        "receipt_version": 1,
        "generated_at": now_iso(),
        "ok": not checks.failed,
        "status": status,
        "packet_dir": root.as_posix(),
        "packet_kind": packet_kind,
        "checks": checks.items,
        "artifacts": {
            "export_manifest": (root / "EXPORT_MANIFEST.json").as_posix() if (root / "EXPORT_MANIFEST.json").exists() else None,
            "packet_manifest": (root / ("manifest.json" if packet_kind == "single_founder_packet" else "reviewer-manifest.json")).as_posix()
            if packet_kind != "unknown"
            else None,
            "start_here": (root / "START_HERE.md").as_posix() if (root / "START_HERE.md").exists() else None,
            "limitations": (root / "LIMITATIONS.md").as_posix() if (root / "LIMITATIONS.md").exists() else None,
            "customer_pilot_handoff": (root / "CUSTOMER_PILOT_HANDOFF.md").as_posix() if (root / "CUSTOMER_PILOT_HANDOFF.md").exists() else None,
            "handoff": (root / "handoff.md").as_posix() if (root / "handoff.md").exists() else None,
            "checklist": (root / "ENTERPRISE_REVIEW_CHECKLIST.md").as_posix() if (root / "ENTERPRISE_REVIEW_CHECKLIST.md").exists() else None,
            "feedback_form": (root / "feedback-form.md").as_posix() if (root / "feedback-form.md").exists() else None,
        },
        "export": {
            "verified_review_session_id": export_manifest.get("verified_review_session_id"),
            "readiness_receipt_status": export_manifest.get("readiness_receipt_status"),
            "readiness_receipt_git_commit": export_manifest.get("readiness_receipt_git_commit"),
            "reviewed_product_reference": export_manifest.get("reviewed_product_reference"),
        },
        "packet_manifest": {
            "company": packet_manifest.get("company"),
            "slot": packet_manifest.get("slot"),
            "required_checkout_commit": packet_manifest.get("required_checkout_commit") or packet_manifest.get("readiness_receipt_git_commit"),
            "reviewed_product_reference": packet_manifest.get("reviewed_product_reference"),
        },
        "safety": {
            "recipient_rescan_files": scanned_files,
            "recipient_rescan_problems": scan_problems,
        },
        "not_a_substitute_for": [
            "25-30 distinct external founder/developer/customer-engineer evaluations",
            "strict founder-feedback-summary.py claim receipt with verified same-session artifacts",
            "third-party TRACE/cMCP/hardware certification claims",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a received founder/customer review packet directory or zip.")
    parser.add_argument("packet", help="Founder review packet directory or .zip file.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable verification output.")
    args = parser.parse_args(argv)

    temp_dir = tempfile.mkdtemp(prefix="agent-capsule-founder-verify-")
    try:
        try:
            packet_root, extracted = load_packet_root(Path(args.packet), Path(temp_dir))
            result = verify_packet(packet_root)
            result["input"] = str(Path(args.packet))
            result["extracted_from_zip"] = extracted
        except VerificationError as exc:
            result = {
                "receipt_type": RECEIPT_TYPE,
                "receipt_version": 1,
                "generated_at": now_iso(),
                "ok": False,
                "status": "failed",
                "input": str(Path(args.packet)),
                "error": str(exc),
                "checks": [{"id": "packet_load", "status": "fail", "detail": str(exc)}],
            }
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        elif result.get("ok"):
            print("Founder review packet verified.")
            print("Status: %s" % result["status"])
            print("Packet: %s" % result.get("packet_dir"))
        else:
            print("Founder review packet verification failed.")
            for check in result.get("checks", []):
                if check.get("status") == "fail":
                    print("- %s: %s" % (check.get("id"), check.get("detail")))
        return 0 if result.get("ok") else 1
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
