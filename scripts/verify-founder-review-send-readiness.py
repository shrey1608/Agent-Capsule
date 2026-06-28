#!/usr/bin/env python3
"""Verify a founder review batch is safe to send to external reviewers."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VERIFIER = ROOT / "scripts" / "verify-founder-review-packet.py"
RECEIPT_TYPE = "agent_capsule.founder_review_send_readiness"
EXPECTED_BATCH_RECEIPT = "agent_capsule.founder_review_batch_send_receipt"
EXPECTED_SINGLE_RECEIPT = "agent_capsule.founder_review_send_receipt"
FORBIDDEN_TEXT_PATTERNS = [
    (re.compile(r"jwt=", re.IGNORECASE), "private review link or JWT query parameter"),
    (re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "Authorization bearer token"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9_.-]{24,}", re.IGNORECASE), "bearer token"),
    (re.compile(r"evaluation_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "evaluation token"),
    (re.compile(r"session_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "session token"),
    (re.compile(r"review_jwt[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "review JWT"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
]
SINGLE_BRIEFING_REQUIRED_TEXT = [
    "Status: ready_to_send_zip_export_created",
    "Send the zip only",
    "Do Not Send",
    "Return Contract",
    "Founder validation is not claimed",
]
BATCH_BRIEFING_REQUIRED_TEXT = [
    "Status: ready_to_send_reviewer_zip_exports_created",
    "Send one reviewer-scoped zip to each evaluator",
    "Do Not Send",
    "Return Contract",
    "Founder validation is not claimed",
]
FORBIDDEN_PRODUCT_REFERENCE_PATTERNS = [
    (re.compile(r"\b(current working tree|working tree|local checkout|local path)\b", re.IGNORECASE), "vague local working-tree reference"),
    (re.compile(r"\b(path/to|placeholder|todo|tbd|demo|mock|sample|source-checkout)\b", re.IGNORECASE), "placeholder or non-customer reference"),
    (re.compile(r"<[^>]+>"), "angle-bracket placeholder"),
    (re.compile(r"(^|[\s`'\"=])(?:/Users/|/home/|~|\$HOME|\.\./|\./)"), "local filesystem path"),
    (re.compile(r"\b(?:localhost|127\.0\.0\.1)\b", re.IGNORECASE), "localhost reference"),
]
CONCRETE_PRODUCT_REFERENCE_PATTERNS = [
    (re.compile(r"\bcommit\s+[0-9a-f]{6,40}\b", re.IGNORECASE), "commit"),
    (re.compile(r"\b[0-9a-f]{40}\b", re.IGNORECASE), "full commit hash"),
    (re.compile(r"\bgit\s+tag\s+v?\d+(?:\.\d+){1,3}\b", re.IGNORECASE), "git tag"),
    (re.compile(r"/(?:releases/tag|tree)/[^/\s]+", re.IGNORECASE), "tag or tree URL"),
    (re.compile(r"\b(?:pip|pip3|uv)\s+(?:install|add)\s+\S+(?:==|@)[^\s]+", re.IGNORECASE), "pinned Python install"),
    (re.compile(r"\b(?:npm|pnpm|yarn)\s+(?:install|add)\s+\S+@[^\s]+", re.IGNORECASE), "pinned JavaScript install"),
    (re.compile(r"\bgo\s+get\s+\S+@[^\s]+", re.IGNORECASE), "pinned Go install"),
    (re.compile(r"\bcargo\s+add\s+\S+\s+--vers\s+\S+", re.IGNORECASE), "pinned Rust install"),
]


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("%s is not valid JSON: %s" % (path, exc)) from exc
    if not isinstance(payload, dict):
        raise SystemExit("%s must contain a JSON object" % path)
    return payload


def add_check(checks: list[dict[str, str]], check_id: str, ok: bool, detail: str) -> None:
    checks.append({"id": check_id, "status": "pass" if ok else "fail", "detail": detail})


def failed(checks: list[dict[str, str]]) -> bool:
    return any(check["status"] == "fail" for check in checks)


def slug_sort_key(value: str) -> tuple[str, str]:
    return (re.sub(r"\d+", lambda match: match.group(0).zfill(8), value), value)


def resolve_path(value: str | None, anchors: list[Path]) -> Path | None:
    if not value:
        return None
    path = Path(value)
    if path.is_absolute():
        return path
    for anchor in [Path.cwd(), *anchors]:
        candidate = (anchor / path).resolve()
        if candidate.exists():
            return candidate
    return (Path.cwd() / path).resolve()


def scan_text(label: str, text: str) -> list[str]:
    problems: list[str] = []
    for pattern, reason in FORBIDDEN_TEXT_PATTERNS:
        if pattern.search(text):
            problems.append("%s contains %s" % (label, reason))
    return problems


def product_reference_policy(product_reference: str) -> dict[str, Any]:
    value = product_reference.strip()
    if not value:
        return {
            "status": "failed",
            "matched_policy": None,
            "issues": ["missing reviewed product reference"],
        }
    issues = [reason for pattern, reason in FORBIDDEN_PRODUCT_REFERENCE_PATTERNS if pattern.search(value)]
    matches = [label for pattern, label in CONCRETE_PRODUCT_REFERENCE_PATTERNS if pattern.search(value)]
    if not matches:
        issues.append("reference must be a tag/release URL, exact commit checkout reference, or pinned install command")
    return {
        "status": "passed" if not issues else "failed",
        "matched_policy": matches[0] if matches else None,
        "issues": issues,
    }


def reviewer_slots(manifest: dict[str, Any]) -> list[str]:
    reviewers = manifest.get("reviewers")
    if not isinstance(reviewers, list):
        return []
    slots = []
    for reviewer in reviewers:
        if isinstance(reviewer, dict) and str(reviewer.get("slot") or "").strip():
            slots.append(str(reviewer.get("slot")).strip())
    return slots


def reviewers_by_slot(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    reviewers = manifest.get("reviewers")
    if not isinstance(reviewers, list):
        return {}
    by_slot: dict[str, dict[str, Any]] = {}
    for reviewer in reviewers:
        if not isinstance(reviewer, dict):
            continue
        slot = str(reviewer.get("slot") or "").strip()
        if slot:
            by_slot[slot] = reviewer
    return by_slot


def list_by_slot(items: Any, *, path_key: str = "zip_path") -> tuple[dict[str, dict[str, Any]], list[str]]:
    by_slot: dict[str, dict[str, Any]] = {}
    issues: list[str] = []
    if not isinstance(items, list):
        return by_slot, ["value is not a list"]
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            issues.append("entry %s is not an object" % index)
            continue
        slot = str(item.get("slot") or "").strip()
        if not slot:
            issues.append("entry %s is missing slot" % index)
            continue
        if slot in by_slot:
            issues.append("duplicate slot %s" % slot)
        if not str(item.get(path_key) or "").strip():
            issues.append("entry %s is missing %s" % (slot, path_key))
        by_slot[slot] = item
    return by_slot, issues


def validate_single_manifest(manifest_path: Path, manifest: dict[str, Any], checks: list[dict[str, str]]) -> dict[str, Any]:
    product_reference = str(manifest.get("reviewed_product_reference") or "").strip()
    product_policy = product_reference_policy(product_reference)
    add_check(
        checks,
        "single_manifest_type",
        manifest.get("manifest_type") == "agent_capsule.founder_handoff_packet",
        "single manifest type is %s" % (manifest.get("manifest_type") or "missing"),
    )
    add_check(
        checks,
        "single_manifest_send_status",
        manifest.get("send_status") == "ready_to_send",
        "single manifest send_status is %s" % (manifest.get("send_status") or "missing"),
    )
    add_check(
        checks,
        "single_manifest_readiness_receipt",
        manifest.get("readiness_receipt_status") == "passed",
        "single manifest readiness_receipt_status is %s" % (manifest.get("readiness_receipt_status") or "missing"),
    )
    add_check(
        checks,
        "single_manifest_company",
        bool(str(manifest.get("company") or "").strip()),
        "single manifest company is %s" % (manifest.get("company") or "missing"),
    )
    add_check(
        checks,
        "single_manifest_product_reference",
        product_policy["status"] == "passed",
        "reviewed product reference policy=%s value=%s issues=%s"
        % (
            product_policy.get("matched_policy") or "missing",
            product_reference or "missing",
            "; ".join(product_policy["issues"]) or "none",
        ),
    )
    add_check(
        checks,
        "single_manifest_verified_artifacts",
        bool(manifest.get("verified_review_session_id")) and isinstance(manifest.get("verified_artifacts"), dict),
        "single manifest verified_review_session_id is %s" % (manifest.get("verified_review_session_id") or "missing"),
    )
    add_check(
        checks,
        "single_manifest_exists",
        manifest_path.exists(),
        "single manifest inspected at %s" % manifest_path.as_posix(),
    )
    return manifest


def validate_batch_manifest(manifest_path: Path, manifest: dict[str, Any], checks: list[dict[str, str]]) -> dict[str, dict[str, Any]]:
    reviewers = manifest.get("reviewers")
    by_slot = reviewers_by_slot(manifest)
    reviewer_count = int(manifest.get("reviewer_count") or 0)
    add_check(
        checks,
        "batch_manifest_send_status",
        manifest.get("send_status") == "ready_to_send",
        "batch manifest send_status is %s" % (manifest.get("send_status") or "missing"),
    )
    add_check(
        checks,
        "batch_manifest_readiness_receipt",
        manifest.get("readiness_receipt_status") == "passed",
        "batch manifest readiness_receipt_status is %s" % (manifest.get("readiness_receipt_status") or "missing"),
    )
    add_check(
        checks,
        "batch_manifest_reviewer_count",
        isinstance(reviewers, list) and 25 <= len(reviewers) <= 30 and reviewer_count == len(reviewers),
        "batch manifest reviewer_count=%s reviewers=%s" % (reviewer_count, len(reviewers) if isinstance(reviewers, list) else "missing"),
    )
    slots = reviewer_slots(manifest)
    add_check(
        checks,
        "batch_manifest_unique_slots",
        len(slots) == len(set(slots)) == reviewer_count,
        "batch manifest has %s unique reviewer slots" % len(set(slots)),
    )
    cohort_quality = manifest.get("cohort_quality")
    add_check(
        checks,
        "batch_manifest_cohort_quality",
        isinstance(cohort_quality, dict) and cohort_quality.get("status") == "passed",
        "batch manifest cohort_quality status is %s" % (cohort_quality.get("status") if isinstance(cohort_quality, dict) else "missing"),
    )
    product_reference = str(manifest.get("reviewed_product_reference") or "").strip()
    product_policy = product_reference_policy(product_reference)
    add_check(
        checks,
        "batch_manifest_product_reference",
        product_policy["status"] == "passed",
        "reviewed product reference policy=%s value=%s issues=%s"
        % (
            product_policy.get("matched_policy") or "missing",
            product_reference or "missing",
            "; ".join(product_policy["issues"]) or "none",
        ),
    )
    add_check(
        checks,
        "batch_manifest_exists",
        manifest_path.exists(),
        "batch manifest inspected at %s" % manifest_path.as_posix(),
    )
    return by_slot


def validate_single_send_receipt(
    receipt_path: Path,
    receipt: dict[str, Any],
    manifest: dict[str, Any],
    checks: list[dict[str, str]],
) -> tuple[dict[str, Any], str]:
    add_check(
        checks,
        "single_send_receipt_type",
        receipt.get("receipt_type") == EXPECTED_SINGLE_RECEIPT,
        "send receipt type is %s" % (receipt.get("receipt_type") or "missing"),
    )
    add_check(
        checks,
        "single_send_receipt_status",
        receipt.get("status") == "ready_to_send" and receipt.get("send_status") == "ready_to_send_zip_export_created",
        "send receipt status=%s send_status=%s" % (receipt.get("status") or "missing", receipt.get("send_status") or "missing"),
    )
    add_check(
        checks,
        "single_send_receipt_not_claim",
        receipt.get("founder_validation_status") == "not_claimed_until_25_qualified_real_agent_reviews",
        "founder_validation_status is %s" % (receipt.get("founder_validation_status") or "missing"),
    )
    receipt_product = str(receipt.get("reviewed_product_reference") or "").strip()
    manifest_product = str(manifest.get("reviewed_product_reference") or "").strip()
    add_check(
        checks,
        "single_send_receipt_product_reference",
        bool(receipt_product) and receipt_product == manifest_product,
        "single send receipt product reference matches manifest"
        if receipt_product == manifest_product
        else "single send receipt product reference does not match manifest",
    )
    receipt_company = str(receipt.get("company") or "").strip()
    manifest_company = str(manifest.get("company") or "").strip()
    add_check(
        checks,
        "single_send_receipt_company",
        bool(receipt_company) and receipt_company == manifest_company,
        "single send receipt company=%s manifest company=%s"
        % (receipt_company or "missing", manifest_company or "missing"),
    )
    zip_path = str(receipt.get("sendable_zip") or "").strip()
    message = str(receipt.get("founder_send_message") or "")
    expected_return = receipt.get("expected_reviewer_return")
    add_check(
        checks,
        "single_send_receipt_zip",
        bool(zip_path),
        "single send receipt sendable_zip is %s" % (zip_path or "missing"),
    )
    add_check(
        checks,
        "single_send_message",
        bool(message) and zip_path in message and receipt_product in message and "START_HERE.md first" in message,
        "founder_send_message includes zip, product reference, and START_HERE.md guidance",
    )
    add_check(
        checks,
        "single_expected_return",
        isinstance(expected_return, list) and bool(expected_return),
        "expected_reviewer_return entries=%s" % (len(expected_return) if isinstance(expected_return, list) else "missing"),
    )
    return {
        "slot": "single-reviewer",
        "company": manifest_company,
        "evaluator_name": "",
        "reviewer_type": "single founder/customer reviewer",
        "zip_path": zip_path,
        "send_message": message,
        "expected_return": expected_return if isinstance(expected_return, list) else [],
    }, zip_path


def validate_batch_send_receipt(
    receipt_path: Path,
    receipt: dict[str, Any],
    manifest: dict[str, Any],
    manifest_slots: set[str],
    checks: list[dict[str, str]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    add_check(
        checks,
        "send_receipt_type",
        receipt.get("receipt_type") == EXPECTED_BATCH_RECEIPT,
        "send receipt type is %s" % (receipt.get("receipt_type") or "missing"),
    )
    add_check(
        checks,
        "send_receipt_status",
        receipt.get("status") == "ready_to_send" and receipt.get("send_status") == "ready_to_send_reviewer_zip_exports_created",
        "send receipt status=%s send_status=%s" % (receipt.get("status") or "missing", receipt.get("send_status") or "missing"),
    )
    add_check(
        checks,
        "send_receipt_batch",
        str(receipt.get("batch") or "") == str(manifest.get("batch") or ""),
        "send receipt batch=%s manifest batch=%s" % (receipt.get("batch") or "missing", manifest.get("batch") or "missing"),
    )
    add_check(
        checks,
        "send_receipt_not_claim",
        receipt.get("founder_validation_status") == "not_claimed_until_25_qualified_real_agent_reviews",
        "founder_validation_status is %s" % (receipt.get("founder_validation_status") or "missing"),
    )
    receipt_product = str(receipt.get("reviewed_product_reference") or "").strip()
    manifest_product = str(manifest.get("reviewed_product_reference") or "").strip()
    add_check(
        checks,
        "send_receipt_product_reference",
        bool(receipt_product) and receipt_product == manifest_product,
        "send receipt product reference matches manifest" if receipt_product == manifest_product else "send receipt product reference does not match manifest",
    )
    add_check(
        checks,
        "send_receipt_reviewer_count",
        int(receipt.get("reviewer_count") or 0) == len(manifest_slots),
        "send receipt reviewer_count=%s manifest reviewers=%s" % (receipt.get("reviewer_count") or "missing", len(manifest_slots)),
    )
    send_plan_by_slot, send_plan_issues = list_by_slot(receipt.get("reviewer_send_plan"))
    zips_by_slot, zip_issues = list_by_slot(receipt.get("reviewer_zips"))
    add_check(
        checks,
        "send_receipt_reviewer_send_plan",
        not send_plan_issues and set(send_plan_by_slot) == manifest_slots,
        "reviewer_send_plan has %s entries; issues=%s" % (len(send_plan_by_slot), "; ".join(send_plan_issues) or "none"),
    )
    add_check(
        checks,
        "send_receipt_reviewer_zips",
        not zip_issues and set(zips_by_slot) == manifest_slots,
        "reviewer_zips has %s entries; issues=%s" % (len(zips_by_slot), "; ".join(zip_issues) or "none"),
    )
    return send_plan_by_slot, zips_by_slot


def validate_zip_paths(
    send_plan_by_slot: dict[str, dict[str, Any]],
    zips_by_slot: dict[str, dict[str, Any]],
    anchors: list[Path],
    checks: list[dict[str, str]],
) -> dict[str, Path]:
    zip_paths: dict[str, Path] = {}
    missing: list[str] = []
    mismatches: list[str] = []
    for slot, plan in send_plan_by_slot.items():
        planned_zip = str(plan.get("zip_path") or "").strip()
        zip_entry = zips_by_slot.get(slot, {})
        listed_zip = str(zip_entry.get("zip_path") or "").strip()
        if listed_zip and planned_zip and listed_zip != planned_zip:
            mismatches.append("%s plan=%s reviewer_zips=%s" % (slot, planned_zip, listed_zip))
        path = resolve_path(planned_zip or listed_zip, anchors)
        if path is None or not path.exists() or not path.is_file():
            missing.append("%s=%s" % (slot, planned_zip or listed_zip or "missing"))
            continue
        zip_paths[slot] = path
    add_check(
        checks,
        "reviewer_zip_paths_exist",
        not missing and not mismatches and len(zip_paths) == len(send_plan_by_slot),
        "resolved %s reviewer zip paths; missing=%s mismatches=%s"
        % (len(zip_paths), "; ".join(missing) or "none", "; ".join(mismatches) or "none"),
    )
    return zip_paths


def validate_send_messages(
    send_plan_by_slot: dict[str, dict[str, Any]],
    product_reference: str,
    checks: list[dict[str, str]],
) -> None:
    missing_product: list[str] = []
    missing_returns: list[str] = []
    for slot, plan in send_plan_by_slot.items():
        message = str(plan.get("send_message") or "")
        if product_reference and product_reference not in message:
            missing_product.append(slot)
        expected_return = plan.get("expected_return")
        if not isinstance(expected_return, list) or not expected_return:
            missing_returns.append(slot)
    add_check(
        checks,
        "send_messages_include_product_reference",
        not missing_product,
        "send messages missing product reference for: %s" % (", ".join(missing_product) or "none"),
    )
    add_check(
        checks,
        "send_plan_expected_returns",
        not missing_returns,
        "send plan expected return files missing for: %s" % (", ".join(missing_returns) or "none"),
    )


def validate_operator_briefing(receipt: dict[str, Any], anchors: list[Path], checks: list[dict[str, str]], *, batch: bool) -> str | None:
    path = resolve_path(str(receipt.get("operator_send_briefing") or ""), anchors)
    if path is None or not path.exists() or not path.is_file():
        add_check(checks, "operator_send_briefing", False, "operator_send_briefing is missing or not a file")
        return None
    text = path.read_text(encoding="utf-8")
    required = BATCH_BRIEFING_REQUIRED_TEXT if batch else SINGLE_BRIEFING_REQUIRED_TEXT
    missing = [snippet for snippet in required if snippet not in text]
    unsafe = scan_text(path.as_posix(), text)
    add_check(
        checks,
        "operator_send_briefing",
        not missing and not unsafe,
        "operator briefing inspected at %s; missing=%s unsafe=%s"
        % (path.as_posix(), ", ".join(missing) or "none", "; ".join(unsafe) or "none"),
    )
    return path.as_posix()


def run_packet_verifications(
    *,
    verifier_script: Path,
    zip_paths: dict[str, Path],
    reviewers: dict[str, dict[str, Any]],
    reviewed_product_reference: str,
    checks: list[dict[str, str]],
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    failed_items: list[str] = []
    for slot in sorted(zip_paths, key=slug_sort_key):
        zip_path = zip_paths[slot]
        result = subprocess.run(
            [sys.executable, verifier_script.as_posix(), zip_path.as_posix(), "--json"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        try:
            verification = json.loads(result.stdout)
        except json.JSONDecodeError:
            verification = {
                "receipt_type": "agent_capsule.founder_review_packet_verification",
                "ok": False,
                "status": "failed",
                "error": result.stderr.strip() or result.stdout.strip(),
            }
        packet_slot = str((verification.get("packet_manifest") or {}).get("slot") or "")
        packet_company = str((verification.get("packet_manifest") or {}).get("company") or "")
        packet_product_reference = str((verification.get("export") or {}).get("reviewed_product_reference") or "")
        expected_company = str(reviewers.get(slot, {}).get("company") or "")
        ok = (
            result.returncode == 0
            and verification.get("ok") is True
            and verification.get("packet_kind") == "reviewer_scoped_packet"
            and packet_slot == slot
            and (not expected_company or packet_company == expected_company)
            and packet_product_reference == reviewed_product_reference
            and (verification.get("export") or {}).get("readiness_receipt_status") == "passed"
        )
        if not ok:
            failed_items.append(slot)
        items.append({
            "slot": slot,
            "company": expected_company,
            "zip_path": zip_path.as_posix(),
            "returncode": result.returncode,
            "ok": ok,
            "packet_kind": verification.get("packet_kind"),
            "packet_slot": packet_slot,
            "packet_company": packet_company,
            "packet_reviewed_product_reference": packet_product_reference,
            "verification_status": verification.get("status"),
            "verification": verification,
        })
    add_check(
        checks,
        "reviewer_packet_verification",
        not failed_items and len(items) == len(zip_paths),
        "verified %s reviewer packets; failed=%s" % (len(items), ", ".join(failed_items) or "none"),
    )
    return {
        "receipt_type": "agent_capsule.founder_review_batch_packet_verification",
        "receipt_version": 1,
        "status": "passed" if not failed_items else "failed",
        "reviewer_count": len(items),
        "failed_count": len(failed_items),
        "items": items,
    }


def run_single_packet_verification(
    *,
    verifier_script: Path,
    zip_path: Path | None,
    company: str,
    reviewed_product_reference: str,
    checks: list[dict[str, str]],
) -> dict[str, Any]:
    if zip_path is None or not zip_path.exists() or not zip_path.is_file():
        add_check(checks, "single_packet_verification", False, "sendable zip does not exist")
        return {
            "receipt_type": "agent_capsule.founder_review_packet_verification",
            "status": "failed",
            "ok": False,
            "zip_path": zip_path.as_posix() if zip_path is not None else None,
        }
    result = subprocess.run(
        [sys.executable, verifier_script.as_posix(), zip_path.as_posix(), "--json"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    try:
        verification = json.loads(result.stdout)
    except json.JSONDecodeError:
        verification = {
            "receipt_type": "agent_capsule.founder_review_packet_verification",
            "ok": False,
            "status": "failed",
            "error": result.stderr.strip() or result.stdout.strip(),
        }
    packet_company = str((verification.get("packet_manifest") or {}).get("company") or "")
    packet_product_reference = str((verification.get("export") or {}).get("reviewed_product_reference") or "")
    ok = (
        result.returncode == 0
        and verification.get("ok") is True
        and verification.get("packet_kind") == "single_founder_packet"
        and (not company or packet_company == company)
        and packet_product_reference == reviewed_product_reference
        and (verification.get("export") or {}).get("readiness_receipt_status") == "passed"
    )
    add_check(
        checks,
        "single_packet_verification",
        ok,
        "verified single founder packet zip=%s company=%s product_reference_match=%s"
        % (zip_path.as_posix(), packet_company or "missing", packet_product_reference == reviewed_product_reference),
    )
    verification["send_readiness_ok"] = ok
    verification["packet_reviewed_product_reference"] = packet_product_reference
    verification["expected_reviewed_product_reference"] = reviewed_product_reference
    return verification


def build_single_readiness(
    *,
    manifest_path: Path,
    send_receipt_path: Path,
    verifier_script: Path,
) -> dict[str, Any]:
    manifest = load_json(manifest_path)
    receipt = load_json(send_receipt_path)
    checks: list[dict[str, str]] = []
    anchors = [manifest_path.parent.resolve(), send_receipt_path.parent.resolve()]
    validate_single_manifest(manifest_path, manifest, checks)
    send_plan_entry, zip_value = validate_single_send_receipt(send_receipt_path, receipt, manifest, checks)
    zip_path = resolve_path(zip_value, anchors)
    add_check(
        checks,
        "single_zip_path_exists",
        zip_path is not None and zip_path.exists() and zip_path.is_file(),
        "resolved sendable zip path: %s" % (zip_path.as_posix() if zip_path is not None else "missing"),
    )
    operator_briefing = validate_operator_briefing(receipt, anchors, checks, batch=False)
    receipt_scan_problems = scan_text(send_receipt_path.as_posix(), json.dumps(receipt, sort_keys=True))
    add_check(
        checks,
        "send_receipt_private_access_scan",
        not receipt_scan_problems,
        "send receipt private-access scan: %s" % ("; ".join(receipt_scan_problems) or "passed"),
    )
    if not failed(checks):
        packet_verification = run_single_packet_verification(
            verifier_script=verifier_script,
            zip_path=zip_path,
            company=str(manifest.get("company") or ""),
            reviewed_product_reference=str(manifest.get("reviewed_product_reference") or ""),
            checks=checks,
        )
    else:
        packet_verification = {
            "receipt_type": "agent_capsule.founder_review_packet_verification",
            "status": "skipped_due_to_presend_failures",
            "ok": False,
        }
    if zip_path is not None:
        send_plan_entry["zip_path"] = zip_path.as_posix()
    status = "ready_to_send" if not failed(checks) else "failed"
    return {
        "receipt_type": RECEIPT_TYPE,
        "receipt_version": 1,
        "send_kind": "single_founder_review",
        "generated_at": now_iso(),
        "status": status,
        "company": manifest.get("company"),
        "manifest": manifest_path.as_posix(),
        "send_receipt": send_receipt_path.as_posix(),
        "reviewed_product_reference": manifest.get("reviewed_product_reference"),
        "product_reference_policy": product_reference_policy(str(manifest.get("reviewed_product_reference") or "")),
        "reviewer_count": 1,
        "operator_send_briefing": operator_briefing,
        "checks": checks,
        "reviewer_zip_verification": {
            "receipt_type": "agent_capsule.founder_review_packet_verification",
            "status": packet_verification.get("status"),
            "ok": packet_verification.get("send_readiness_ok", packet_verification.get("ok")),
            "packet_ok": packet_verification.get("ok"),
            "product_reference_bound": packet_verification.get("packet_reviewed_product_reference") == packet_verification.get("expected_reviewed_product_reference"),
            "verification": packet_verification,
        },
        "reviewer_send_plan": [send_plan_entry],
        "send_only": [
            "one verified founder/customer review zip",
            "the reviewed Agent Capsule checkout/tag/install reference beside that zip",
        ],
        "do_not_send": [
            "private review links",
            "review access JWTs or bearer tokens",
            "raw .agent-capsule review-session directories",
            "encrypted payload sidecars",
            "local service logs",
            "private keys or signing secrets",
            "internal draft packets",
        ],
        "operator_next_steps": [
            "send only the verified zip listed in reviewer_send_plan",
            "tell the reviewer to open packet-local START_HERE.md first",
            "collect only the return files listed in the return contract",
            "intake scored returns with scripts/intake-founder-review-return.py",
            "track progress with scripts/founder-review-status.py",
            "claim founder readiness only from agent_capsule.founder_readiness_claim_receipt after strict scoring passes",
        ],
        "not_a_claim": [
            "This receipt verifies outbound campaign send readiness only.",
            "It does not prove any external reviewer completed an evaluation.",
            "It is not a founder-readiness, enterprise-readiness, AgentTrust, TRACE, cMCP, or hardware-attestation certification.",
        ],
    }


def build_batch_readiness(
    *,
    manifest_path: Path,
    send_receipt_path: Path,
    verifier_script: Path,
) -> dict[str, Any]:
    manifest = load_json(manifest_path)
    receipt = load_json(send_receipt_path)
    checks: list[dict[str, str]] = []
    anchors = [manifest_path.parent.resolve(), send_receipt_path.parent.resolve()]
    reviewers = validate_batch_manifest(manifest_path, manifest, checks)
    manifest_slots = set(reviewers)
    send_plan_by_slot, zips_by_slot = validate_batch_send_receipt(send_receipt_path, receipt, manifest, manifest_slots, checks)
    zip_paths = validate_zip_paths(send_plan_by_slot, zips_by_slot, anchors, checks)
    validate_send_messages(send_plan_by_slot, str(manifest.get("reviewed_product_reference") or ""), checks)
    operator_briefing = validate_operator_briefing(receipt, anchors, checks, batch=True)
    receipt_scan_problems = scan_text(send_receipt_path.as_posix(), json.dumps(receipt, sort_keys=True))
    add_check(
        checks,
        "send_receipt_private_access_scan",
        not receipt_scan_problems,
        "send receipt private-access scan: %s" % ("; ".join(receipt_scan_problems) or "passed"),
    )
    if not failed(checks):
        packet_verification = run_packet_verifications(
            verifier_script=verifier_script,
            zip_paths=zip_paths,
            reviewers=reviewers,
            reviewed_product_reference=str(manifest.get("reviewed_product_reference") or ""),
            checks=checks,
        )
    else:
        packet_verification = {
            "receipt_type": "agent_capsule.founder_review_batch_packet_verification",
            "receipt_version": 1,
            "status": "skipped_due_to_presend_failures",
            "reviewer_count": 0,
            "failed_count": 0,
            "items": [],
        }
    status = "ready_to_send" if not failed(checks) else "failed"
    return {
        "receipt_type": RECEIPT_TYPE,
        "receipt_version": 1,
        "send_kind": "batch_founder_review",
        "generated_at": now_iso(),
        "status": status,
        "batch": manifest.get("batch"),
        "manifest": manifest_path.as_posix(),
        "send_receipt": send_receipt_path.as_posix(),
        "reviewed_product_reference": manifest.get("reviewed_product_reference"),
        "product_reference_policy": product_reference_policy(str(manifest.get("reviewed_product_reference") or "")),
        "reviewer_count": len(reviewers),
        "operator_send_briefing": operator_briefing,
        "checks": checks,
        "reviewer_zip_verification": packet_verification,
        "reviewer_send_plan": [
            {
                "slot": slot,
                "company": reviewers.get(slot, {}).get("company"),
                "evaluator_name": reviewers.get(slot, {}).get("evaluator_name"),
                "reviewer_type": send_plan_by_slot.get(slot, {}).get("reviewer_type")
                or reviewers.get(slot, {}).get("evaluator_type")
                or reviewers.get(slot, {}).get("role"),
                "zip_path": zip_paths.get(slot).as_posix() if slot in zip_paths else str(send_plan_by_slot.get(slot, {}).get("zip_path") or ""),
                "send_message": send_plan_by_slot.get(slot, {}).get("send_message"),
                "expected_return": send_plan_by_slot.get(slot, {}).get("expected_return") or [],
            }
            for slot in sorted(manifest_slots, key=slug_sort_key)
        ],
        "send_only": [
            "one verified reviewer-scoped zip per evaluator",
            "the reviewed Agent Capsule checkout/tag/install reference beside that evaluator's zip",
        ],
        "do_not_send": [
            "the full batch manifest to individual reviewers",
            "EXPORTS.json as the reviewer handoff",
            "another evaluator's zip",
            "private review links",
            "review access JWTs or bearer tokens",
            "raw .agent-capsule review-session directories",
            "encrypted payload sidecars",
            "local service logs",
            "private keys or signing secrets",
            "internal draft packets",
        ],
        "operator_next_steps": [
            "send exactly one reviewer_send_plan zip to each matching evaluator",
            "tell every evaluator to open packet-local START_HERE.md first",
            "collect only the return files listed in the return contract",
            "intake scored returns with scripts/intake-founder-review-return.py",
            "track progress with scripts/founder-review-status.py",
            "claim founder readiness only from agent_capsule.founder_readiness_claim_receipt after strict scoring passes",
        ],
        "not_a_claim": [
            "This receipt verifies outbound campaign send readiness only.",
            "It does not prove any external reviewer completed an evaluation.",
            "It is not a founder-readiness, enterprise-readiness, AgentTrust, TRACE, cMCP, or hardware-attestation certification.",
        ],
    }


def markdown_cell(value: Any) -> str:
    text = str(value or "").replace("\n", " ").strip()
    return text.replace("|", "\\|")


def render_markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# Founder Review Send Readiness",
        "",
        "Send kind: `%s`" % (payload.get("send_kind") or ""),
        "Batch: `%s`" % (payload.get("batch") or ""),
        "Company: `%s`" % (payload.get("company") or ""),
        "Status: `%s`" % payload.get("status"),
        "Reviewers: `%s`" % payload.get("reviewer_count"),
        "Reviewed product: `%s`" % (payload.get("reviewed_product_reference") or ""),
        "Send receipt: `%s`" % payload.get("send_receipt"),
        "Operator briefing: `%s`" % (payload.get("operator_send_briefing") or ""),
        "",
        "## Send Only",
        "",
    ]
    for item in payload.get("send_only", []):
        lines.append("- %s" % item)
    lines.extend([
        "",
        "## Checks",
        "",
    ])
    for check in payload.get("checks", []):
        lines.append("- `%s`: %s - %s" % (check.get("id"), check.get("status"), check.get("detail")))
    lines.extend([
        "",
        "## Reviewer Send Plan",
        "",
        "| Slot | Company | Evaluator | Type | Zip | Expected return |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for item in payload.get("reviewer_send_plan", []):
        expected_return = "<br>".join(markdown_cell(value) for value in item.get("expected_return", []) if value)
        lines.append("| `%s` | %s | %s | %s | `%s` | %s |" % (
            item.get("slot") or "",
            markdown_cell(item.get("company")),
            markdown_cell(item.get("evaluator_name")),
            markdown_cell(item.get("reviewer_type")),
            item.get("zip_path") or "",
            expected_return,
        ))
    lines.extend(["", "## Copyable Send Messages", ""])
    for item in payload.get("reviewer_send_plan", []):
        lines.extend([
            "### %s - %s" % (item.get("slot") or "", item.get("company") or ""),
            "",
            "```text",
            str(item.get("send_message") or ""),
            "```",
            "",
        ])
    lines.extend(["", "## Do Not Send", ""])
    for item in payload.get("do_not_send", []):
        lines.append("- %s" % item)
    lines.extend(["", "## Non-Claim", ""])
    for item in payload.get("not_a_claim", []):
        lines.append("- %s" % item)
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify founder/customer review packet sends before external forwarding.")
    manifest_group = parser.add_mutually_exclusive_group(required=True)
    manifest_group.add_argument("--manifest", help="Path to a single founder/customer handoff manifest.json.")
    manifest_group.add_argument("--batch-manifest", help="Path to .agent-capsule/founder-review-batches/<batch>/manifest.json.")
    parser.add_argument("--send-receipt", required=True, help="Founder review send receipt JSON for the same manifest.")
    parser.add_argument("--packet-verifier", default=str(DEFAULT_VERIFIER), help="Path to verify-founder-review-packet.py.")
    parser.add_argument("--receipt-output", help="Write machine-readable send-readiness receipt JSON.")
    parser.add_argument("--output", help="Write Markdown send-readiness report.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable receipt JSON.")
    args = parser.parse_args(argv)

    if args.manifest:
        payload = build_single_readiness(
            manifest_path=Path(args.manifest),
            send_receipt_path=Path(args.send_receipt),
            verifier_script=Path(args.packet_verifier),
        )
    else:
        payload = build_batch_readiness(
            manifest_path=Path(args.batch_manifest),
            send_receipt_path=Path(args.send_receipt),
            verifier_script=Path(args.packet_verifier),
        )
    if args.receipt_output:
        output_path = Path(args.receipt_output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.output:
        markdown_path = Path(args.output)
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(render_markdown(payload), encoding="utf-8")
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("Founder review send readiness")
        print("Batch: %s" % payload.get("batch"))
        print("Status: %s" % payload.get("status"))
        print("Reviewers: %s" % payload.get("reviewer_count"))
        if payload.get("status") != "ready_to_send":
            for check in payload.get("checks", []):
                if check.get("status") == "fail":
                    print("- %s: %s" % (check.get("id"), check.get("detail")))
    return 0 if payload.get("status") == "ready_to_send" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
