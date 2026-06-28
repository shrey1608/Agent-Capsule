#!/usr/bin/env python3
"""Verify a received enterprise buyer packet directory or zip."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
CONFORMANCE_SCRIPT = Path(os.environ.get("AGENT_CAPSULE_TRUST_RECORD_CONFORMANCE", ROOT / "scripts" / "trust-record-conformance.py"))
PACKET_SCRIPT = Path(os.environ.get("AGENT_CAPSULE_CREATE_AGENTTRUST_PACKET", ROOT / "scripts" / "create-agentrust-integration-packet.py"))
RECEIPT_NAME = "ENTERPRISE_BUYER_PACKET_RECEIPT.json"
SAFETY_NAME = "ENTERPRISE_BUYER_PACKET_SAFETY.json"
ALLOWED_PACKET_STATUSES = {"ready_to_send", "ready_to_send_with_enterprise_gaps"}
PUBLIC_SIGNATURE_MODES = {"ed25519_public_key", "embedded_public_key"}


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
    (re.compile(r"AGENT_CAPSULE_TRUST_RECORD_SECRET[\"':=\s]+[A-Za-z0-9_.-]{8,}"), "trust-record signing secret value"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
]
FORBIDDEN_SUFFIXES = {".enc", ".log"}
FORBIDDEN_PATH_PARTS = {"payloads", "keys"}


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


def write_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


class VerificationError(Exception):
    """A packet verification failure."""


class Checks:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def pass_(self, check_id: str, detail: str) -> None:
        self.items.append({"id": check_id, "status": "pass", "detail": detail})

    def warn(self, check_id: str, detail: str) -> None:
        self.items.append({"id": check_id, "status": "warn", "detail": detail})

    def fail(self, check_id: str, detail: str) -> None:
        self.items.append({"id": check_id, "status": "fail", "detail": detail})

    @property
    def failed(self) -> bool:
        return any(item["status"] == "fail" for item in self.items)

    @property
    def warning_count(self) -> int:
        return len([item for item in self.items if item["status"] == "warn"])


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


def find_unique(root: Path, pattern: str, description: str) -> Path:
    matches = sorted(path for path in root.rglob(pattern) if path.is_file())
    if not matches:
        raise VerificationError("missing %s" % description)
    if len(matches) > 1:
        raise VerificationError("multiple %s files found: %s" % (description, ", ".join(path.as_posix() for path in matches)))
    return matches[0]


def find_packet_root(input_path: Path, temp_root: Path | None) -> tuple[Path, bool]:
    source = input_path.resolve()
    extracted = False
    if source.is_file() and source.suffix.lower() == ".zip":
        if temp_root is None:
            raise VerificationError("internal error: zip extraction root was not allocated")
        search_root = safe_extract_zip(source, temp_root)
        extracted = True
    elif source.is_dir():
        search_root = source
    else:
        raise VerificationError("packet input must be a directory or .zip file: %s" % input_path)

    receipt = find_unique(search_root, RECEIPT_NAME, "enterprise buyer packet receipt")
    return receipt.parent, extracted


def resolve_inside_root(root: Path, raw: Any, *, filename: str | None = None, directory: bool = False) -> Path | None:
    candidates: list[Path] = []
    if isinstance(raw, str) and raw.strip():
        raw_path = Path(raw)
        if raw_path.is_absolute():
            if raw_path.exists() and is_relative_to(raw_path, root):
                candidates.append(raw_path)
        else:
            candidates.append(root / raw_path)
        candidates.append(root / raw_path.name)
        filename = filename or raw_path.name

    if filename:
        iterator = root.rglob(filename)
        candidates.extend(path for path in iterator if path.is_dir() == directory)

    seen: set[Path] = set()
    existing: list[Path] = []
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen or not is_relative_to(resolved, root):
            continue
        seen.add(resolved)
        if directory and resolved.is_dir():
            existing.append(resolved)
        elif not directory and resolved.is_file():
            existing.append(resolved)
    if not existing:
        return None
    return sorted(existing, key=lambda path: len(path.parts))[0]


def find_integration_packet_dir(root: Path, receipt: dict[str, Any]) -> Path | None:
    raw = ((receipt.get("integration_packet") or {}) if isinstance(receipt.get("integration_packet"), dict) else {}).get("packet_dir")
    resolved = resolve_inside_root(root, raw, directory=True)
    if resolved and (resolved / "ARTIFACTS.json").exists():
        return resolved
    candidates = sorted(
        path.parent
        for path in root.rglob("ARTIFACTS.json")
        if (path.parent / "integration.yaml").exists() and (path.parent / "README.md").exists()
    )
    if not candidates:
        return None
    return candidates[0]


def find_trust_record(integration_dir: Path) -> Path | None:
    artifacts_path = integration_dir / "ARTIFACTS.json"
    if not artifacts_path.exists():
        return None
    manifest = load_json(artifacts_path)
    trust_record = manifest.get("trust_record")
    if not isinstance(trust_record, dict):
        return None
    packet_path = trust_record.get("packet_path")
    if not isinstance(packet_path, str):
        return None
    candidate = (integration_dir / packet_path).resolve()
    if candidate.exists() and candidate.is_file() and is_relative_to(candidate, integration_dir):
        return candidate
    return None


def run_json_command(command: list[str], cwd: Path) -> dict[str, Any]:
    result = subprocess.run(
        command,
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "command exited with status %s" % result.returncode
        raise VerificationError(detail)
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise VerificationError("command did not return JSON: %s" % " ".join(command)) from exc
    if not isinstance(payload, dict):
        raise VerificationError("command JSON output was not an object: %s" % " ".join(command))
    return payload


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


def check_required_receipt_fields(receipt: dict[str, Any], checks: Checks) -> None:
    if receipt.get("receipt_type") != "agent_capsule.enterprise_buyer_packet_receipt":
        checks.fail("receipt_type", "receipt_type is not agent_capsule.enterprise_buyer_packet_receipt")
    else:
        checks.pass_("receipt_type", "buyer packet receipt type is correct")

    status = receipt.get("status")
    if status in ALLOWED_PACKET_STATUSES:
        checks.pass_("packet_status", "packet status is %s" % status)
    else:
        checks.fail("packet_status", "packet status is not sendable: %s" % status)

    if receipt.get("strict_status") == "failed_enterprise_required_gates":
        checks.fail("strict_status", "packet was generated while enterprise-required gates were failing")
    else:
        checks.pass_("strict_status", "strict status is not failed_enterprise_required_gates")

    send_only = receipt.get("send_only") if isinstance(receipt.get("send_only"), list) else []
    do_not_send = receipt.get("do_not_send") if isinstance(receipt.get("do_not_send"), list) else []
    not_a_substitute_for = receipt.get("not_a_substitute_for") if isinstance(receipt.get("not_a_substitute_for"), list) else []
    required_do_not_send = [
        "private review links",
        "review access JWTs or bearer tokens",
        "Ed25519 private keys",
        "raw .agent-capsule review session directories",
        "local service logs",
    ]
    missing_do_not_send = [item for item in required_do_not_send if item not in do_not_send]
    if missing_do_not_send:
        checks.fail("handoff_guardrails", "receipt is missing do_not_send guardrails: %s" % ", ".join(missing_do_not_send))
    elif not send_only or not not_a_substitute_for:
        checks.fail("handoff_guardrails", "receipt must include send_only and not_a_substitute_for guardrails")
    else:
        checks.pass_("handoff_guardrails", "send_only, do_not_send, and non-claim guardrails are present")


def signature_verification_info(receipt: dict[str, Any]) -> dict[str, Any]:
    conformance = receipt.get("conformance")
    if not isinstance(conformance, dict):
        return {}
    signature = conformance.get("signature_verification")
    if not isinstance(signature, dict):
        return {}
    return signature


def require_passed_public_baseline(
    receipt: dict[str, Any],
    matrix: dict[str, Any],
    checks: Checks,
    *,
    require_agentrust_public_baseline: bool,
) -> dict[str, Any] | None:
    receipt_matrix = receipt.get("agentrust_capability_matrix")
    if not isinstance(receipt_matrix, dict):
        receipt_matrix = {}
    receipt_requires = receipt_matrix.get("public_baseline_verification_required") is True
    required = require_agentrust_public_baseline or receipt_requires
    matrix_verification = matrix.get("agentrust_public_baseline_verification")
    receipt_verification = receipt_matrix.get("public_baseline_verification")

    if not required and not isinstance(matrix_verification, dict):
        return None
    if not isinstance(matrix_verification, dict):
        checks.fail(
            "agentrust_public_baseline_verification",
            "live AgentTrust public-baseline verification is required but missing from the capability matrix",
        )
        return None
    if matrix_verification.get("verification_type") != "agent_capsule.agentrust_public_baseline_verification":
        checks.fail(
            "agentrust_public_baseline_verification",
            "AgentTrust public-baseline verification has the wrong profile",
        )
        return matrix_verification
    if matrix_verification.get("status") != "passed":
        checks.fail(
            "agentrust_public_baseline_verification",
            "AgentTrust public-baseline verification status is %s" % matrix_verification.get("status"),
        )
        return matrix_verification
    if matrix_verification.get("new_live_repos") or matrix_verification.get("missing_from_live"):
        checks.fail(
            "agentrust_public_baseline_verification",
            "AgentTrust public-baseline verification has repo drift: new=%s missing=%s"
            % (matrix_verification.get("new_live_repos"), matrix_verification.get("missing_from_live")),
        )
        return matrix_verification
    if isinstance(receipt_verification, dict):
        receipt_summary = {
            key: receipt_verification.get(key)
            for key in (
                "status",
                "source",
                "expected_repo_count",
                "observed_repo_count",
                "matched_repo_count",
                "new_live_repos",
                "missing_from_live",
            )
        }
        matrix_summary = {
            key: matrix_verification.get(key)
            for key in (
                "status",
                "source",
                "expected_repo_count",
                "observed_repo_count",
                "matched_repo_count",
                "new_live_repos",
                "missing_from_live",
            )
        }
        if receipt_summary != matrix_summary:
            checks.fail(
                "agentrust_public_baseline_verification",
                "receipt public-baseline verification does not match the packet-local capability matrix",
            )
            return matrix_verification
    elif receipt_requires:
        checks.fail(
            "agentrust_public_baseline_verification",
            "receipt requires AgentTrust public-baseline verification but does not include its summary",
        )
        return matrix_verification
    checks.pass_(
        "agentrust_public_baseline_verification",
        "AgentTrust public baseline was verified against %s observed public repos"
        % matrix_verification.get("observed_repo_count"),
    )
    return matrix_verification


def verify_packet(
    packet_root: Path,
    *,
    require_public_signature: bool,
    require_agentrust_public_baseline: bool,
) -> dict[str, Any]:
    packet_root = packet_root.resolve()
    checks = Checks()
    receipt_path = packet_root / RECEIPT_NAME
    safety_path = packet_root / SAFETY_NAME
    receipt = load_json(receipt_path)
    check_required_receipt_fields(receipt, checks)

    if not safety_path.exists():
        checks.fail("safety_receipt", "missing %s" % SAFETY_NAME)
        safety = {}
    else:
        safety = load_json(safety_path)
        if safety.get("receipt_type") != "agent_capsule.enterprise_buyer_packet_safety_scan" or safety.get("status") != "passed":
            checks.fail("safety_receipt", "packet safety scan did not pass")
        else:
            checks.pass_("safety_receipt", "included packet safety receipt passed")

    scanned_files, scan_problems = scan_packet(packet_root)
    if scan_problems:
        checks.fail("recipient_safety_rescan", "unsafe files found: %s" % json.dumps(scan_problems, sort_keys=True))
    else:
        checks.pass_("recipient_safety_rescan", "recipient-side safety rescan passed for %s text files" % scanned_files)

    conformance_snapshot_path = resolve_inside_root(
        packet_root,
        ((receipt.get("conformance") or {}) if isinstance(receipt.get("conformance"), dict) else {}).get("path"),
        filename="trust-record-conformance.json",
    )
    conformance_snapshot: dict[str, Any] = {}
    if not conformance_snapshot_path:
        checks.fail("conformance_snapshot", "missing trust-record-conformance.json")
    else:
        conformance_snapshot = load_json(conformance_snapshot_path)
        if conformance_snapshot.get("ok") is True:
            checks.pass_("conformance_snapshot", "included conformance result is ok")
        else:
            checks.fail("conformance_snapshot", "included conformance result is not ok")

    integration_dir = find_integration_packet_dir(packet_root, receipt)
    integration_verify: dict[str, Any] = {}
    trust_record_path: Path | None = None
    if not integration_dir:
        checks.fail("integration_packet", "missing AgentTrust-style integration packet directory")
    else:
        try:
            integration_verify = run_json_command(
                [sys.executable, str(PACKET_SCRIPT), "--verify", str(integration_dir), "--json"],
                cwd=ROOT,
            )
            if integration_verify.get("ok") is True:
                checks.pass_("integration_packet", "AgentTrust-style integration packet reverified")
            else:
                checks.fail("integration_packet", "integration packet verifier did not return ok")
        except VerificationError as exc:
            checks.fail("integration_packet", str(exc))
        try:
            trust_record_path = find_trust_record(integration_dir)
        except VerificationError as exc:
            checks.fail("trust_record_artifact", str(exc))
        if trust_record_path:
            checks.pass_("trust_record_artifact", "packet-local trust record found")
        else:
            checks.fail("trust_record_artifact", "packet-local trust record was not found in ARTIFACTS.json")

    public_key_artifact = resolve_inside_root(
        packet_root,
        receipt.get("public_key_artifact")
        or signature_verification_info(receipt).get("public_key_artifact"),
        filename="trust-record-ed25519-public-key.json",
    )
    signature_info = signature_verification_info(receipt)
    signature_mode = str(signature_info.get("mode") or "unknown")
    public_signature_mode = signature_mode in PUBLIC_SIGNATURE_MODES

    conformance_rerun: dict[str, Any] = {}
    independently_verified = False
    if trust_record_path:
        command = [sys.executable, str(CONFORMANCE_SCRIPT), str(trust_record_path), "--json"]
        if signature_mode == "ed25519_public_key":
            if public_key_artifact:
                command.extend(["--ed25519-public-key", str(public_key_artifact)])
            else:
                checks.fail("public_key_artifact", "receipt requires Ed25519 public-key verification but public key artifact is missing")
        try:
            conformance_rerun = run_json_command(command, cwd=ROOT)
            if conformance_rerun.get("ok") is True:
                checks.pass_("conformance_rerun", "trust-record conformance re-ran against packet-local trust record")
            else:
                checks.fail("conformance_rerun", "trust-record conformance rerun returned ok=false")
        except VerificationError as exc:
            checks.fail("conformance_rerun", str(exc))

    if conformance_rerun:
        if receipt.get("trust_record_sha256") and conformance_rerun.get("record_sha256") != receipt.get("trust_record_sha256"):
            checks.fail("trust_record_hash", "rerun trust-record hash does not match receipt")
        else:
            checks.pass_("trust_record_hash", "trust-record hash matches receipt")
        rerun_checks = {
            str(item.get("id")): str(item.get("status"))
            for item in conformance_rerun.get("checks", [])
            if isinstance(item, dict)
        }
        if signature_mode == "ed25519_public_key":
            needed = ["signature_verified", "signature_public_key_sha256", "signed_payload_hash"]
            missing = [check_id for check_id in needed if rerun_checks.get(check_id) != "pass"]
            if missing:
                checks.fail("public_signature", "Ed25519 public signature checks did not pass: %s" % ", ".join(missing))
            else:
                independently_verified = True
                checks.pass_("public_signature", "Ed25519 signature verified with packet-local public key")
        elif public_signature_mode:
            if rerun_checks.get("signature_verified") == "pass":
                independently_verified = True
                checks.pass_("public_signature", "embedded public signature verified")
            else:
                checks.fail("public_signature", "public signature mode did not produce signature_verified=pass")
        else:
            checks.warn(
                "public_signature",
                "packet is %s; recipient can verify profile and hashes, but public signature verification needs an Ed25519 public key"
                % signature_mode,
            )

    if require_public_signature and not independently_verified:
        checks.fail("require_public_signature", "public signature verification was required but did not pass")
    elif require_public_signature:
        checks.pass_("require_public_signature", "public signature verification requirement passed")

    readiness_path = resolve_inside_root(
        packet_root,
        ((receipt.get("readiness_report") or {}) if isinstance(receipt.get("readiness_report"), dict) else {}).get("json"),
        filename="enterprise-pilot-readiness.json",
    )
    readiness: dict[str, Any] = {}
    if not readiness_path:
        checks.fail("readiness_report", "missing enterprise-pilot-readiness.json")
    else:
        readiness = load_json(readiness_path)
        expected_status = ((receipt.get("readiness_report") or {}) if isinstance(receipt.get("readiness_report"), dict) else {}).get("overall_status")
        if expected_status and readiness.get("overall_status") != expected_status:
            checks.fail("readiness_report", "readiness report status does not match receipt")
        elif not readiness.get("overall_status"):
            checks.fail("readiness_report", "readiness report is missing overall_status")
        else:
            checks.pass_("readiness_report", "readiness report status is %s" % readiness.get("overall_status"))

    parity_path = resolve_inside_root(
        packet_root,
        ((receipt.get("agentrust_parity") or {}) if isinstance(receipt.get("agentrust_parity"), dict) else {}).get("json"),
        filename="agentrust-parity-audit.json",
    )
    parity: dict[str, Any] = {}
    if not parity_path:
        checks.fail("agentrust_parity", "missing agentrust-parity-audit.json")
    else:
        parity = load_json(parity_path)
        if parity.get("status") == "passed":
            checks.pass_("agentrust_parity", "AgentTrust-style parity audit passed")
        else:
            checks.fail("agentrust_parity", "AgentTrust-style parity audit status is %s" % parity.get("status"))

    matrix_path = resolve_inside_root(
        packet_root,
        ((receipt.get("agentrust_capability_matrix") or {}) if isinstance(receipt.get("agentrust_capability_matrix"), dict) else {}).get("json"),
        filename="agentrust-capability-matrix.json",
    )
    matrix: dict[str, Any] = {}
    public_baseline_verification: dict[str, Any] | None = None
    if not matrix_path:
        checks.fail("agentrust_capability_matrix", "missing agentrust-capability-matrix.json")
    else:
        matrix = load_json(matrix_path)
        if matrix.get("report_type") == "agent_capsule.agentrust_capability_matrix" and matrix.get("status") == "passed":
            checks.pass_("agentrust_capability_matrix", "AgentTrust capability matrix passed")
            public_baseline_verification = require_passed_public_baseline(
                receipt,
                matrix,
                checks,
                require_agentrust_public_baseline=require_agentrust_public_baseline,
            )
        else:
            checks.fail("agentrust_capability_matrix", "AgentTrust capability matrix status is %s" % matrix.get("status"))

    status = "failed" if checks.failed else ("verified_with_warnings" if checks.warning_count else "verified")
    return {
        "receipt_type": "agent_capsule.enterprise_buyer_packet_verification",
        "receipt_version": 1,
        "generated_at": now_iso(),
        "ok": not checks.failed,
        "status": status,
        "packet_dir": packet_root.as_posix(),
        "checks": checks.items,
        "warning_count": checks.warning_count,
        "artifacts": {
            "receipt": receipt_path.as_posix(),
            "safety": safety_path.as_posix() if safety_path.exists() else None,
            "trust_record": trust_record_path.as_posix() if trust_record_path else None,
            "public_key_artifact": public_key_artifact.as_posix() if public_key_artifact else None,
            "integration_packet_dir": integration_dir.as_posix() if integration_dir else None,
            "conformance_snapshot": conformance_snapshot_path.as_posix() if conformance_snapshot_path else None,
            "readiness_report": readiness_path.as_posix() if readiness_path else None,
            "agentrust_parity": parity_path.as_posix() if parity_path else None,
            "agentrust_capability_matrix": matrix_path.as_posix() if matrix_path else None,
        },
        "safety": {
            "included_status": safety.get("status") if safety else None,
            "recipient_rescan_files": scanned_files,
            "recipient_rescan_problems": scan_problems,
        },
        "signature_verification": {
            "mode": signature_mode,
            "independently_verified": independently_verified,
            "public_key_artifact": public_key_artifact.as_posix() if public_key_artifact else None,
        },
        "integration_packet": integration_verify,
        "conformance": {
            "snapshot_ok": conformance_snapshot.get("ok") if conformance_snapshot else None,
            "rerun_ok": conformance_rerun.get("ok") if conformance_rerun else None,
            "record_sha256": conformance_rerun.get("record_sha256") or conformance_snapshot.get("record_sha256"),
        },
        "readiness_report": {
            "overall_status": readiness.get("overall_status") if readiness else None,
            "required_action_count": len(readiness.get("required_actions") or []) if readiness else None,
        },
        "agentrust_parity": {
            "status": parity.get("status") if parity else None,
            "check_count": len(parity.get("checks") or []) if parity else None,
        },
        "agentrust_capability_matrix": {
            "status": matrix.get("status") if matrix else None,
            "summary": matrix.get("summary") if matrix else None,
            "row_count": len(matrix.get("rows") or []) if matrix else None,
            "public_baseline_verification": public_baseline_verification,
        },
        "not_a_substitute_for": receipt.get("not_a_substitute_for") if isinstance(receipt.get("not_a_substitute_for"), list) else [],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a received Agent Capsule enterprise buyer packet directory or zip.")
    parser.add_argument("packet", help="Enterprise buyer packet directory or .zip file.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable verification output.")
    parser.add_argument(
        "--require-public-signature",
        action="store_true",
        help="Fail unless the packet independently verifies a public signature, normally Ed25519 with public-verification/.",
    )
    parser.add_argument(
        "--require-agentrust-public-baseline",
        action="store_true",
        help="Fail unless the packet includes a passed live AgentTrust public GitHub baseline verification in the capability matrix.",
    )
    args = parser.parse_args(argv)

    temp_dir = tempfile.mkdtemp(prefix="agent-capsule-buyer-verify-")
    try:
        try:
            packet_root, extracted = find_packet_root(Path(args.packet), Path(temp_dir))
            result = verify_packet(
                packet_root,
                require_public_signature=args.require_public_signature,
                require_agentrust_public_baseline=args.require_agentrust_public_baseline,
            )
            result["input"] = str(Path(args.packet))
            result["extracted_from_zip"] = extracted
        except VerificationError as exc:
            result = {
                "receipt_type": "agent_capsule.enterprise_buyer_packet_verification",
                "receipt_version": 1,
                "generated_at": now_iso(),
                "ok": False,
                "status": "failed",
                "input": str(Path(args.packet)),
                "error": str(exc),
                "checks": [{"id": "packet_load", "status": "fail", "detail": str(exc)}],
            }
        if args.json:
            write_json(result)
        elif result.get("ok"):
            print("Enterprise buyer packet verified.")
            print("Status: %s" % result["status"])
            print("Packet: %s" % result.get("packet_dir"))
            if result.get("warning_count"):
                print("Warnings: %s" % result["warning_count"])
        else:
            print("Enterprise buyer packet verification failed.", file=sys.stderr)
            for check in result.get("checks", []):
                if check.get("status") == "fail":
                    print("- %s: %s" % (check.get("id"), check.get("detail")), file=sys.stderr)
        return 0 if result.get("ok") else 1
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
