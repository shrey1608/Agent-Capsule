#!/usr/bin/env python3
"""Tests for founder review campaign send-readiness verification."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EXPORT_SCRIPT = ROOT / "scripts" / "export-founder-review-packet.py"
SEND_READINESS_SCRIPT = ROOT / "scripts" / "verify-founder-review-send-readiness.py"


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


exporter = load_module(EXPORT_SCRIPT, "founder_review_export_for_send_readiness_tests")
send_readiness = load_module(SEND_READINESS_SCRIPT, "founder_review_send_readiness_for_tests")


class FounderReviewSendReadinessTests(unittest.TestCase):
    def test_verifies_single_founder_send_receipt_and_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = write_single_packet(Path(tmp), send_status="ready_to_send")
                export_payload = run_export(["--manifest", str(manifest_path), "--output-dir", "exports"])
                send_receipt = write_single_send_receipt(Path("single-send-receipt.json"), manifest_path, export_payload)

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = send_readiness.main([
                        "--manifest",
                        str(manifest_path),
                        "--send-receipt",
                        str(send_receipt),
                        "--receipt-output",
                        "single-send-readiness.json",
                        "--output",
                        "single-send-readiness.md",
                        "--json",
                    ])

                self.assertEqual(code, 0)
                payload = json.loads(output.getvalue())
                self.assertEqual(payload["receipt_type"], "agent_capsule.founder_review_send_readiness")
                self.assertEqual(payload["send_kind"], "single_founder_review")
                self.assertEqual(payload["status"], "ready_to_send")
                self.assertEqual(payload["reviewer_count"], 1)
                self.assertEqual(payload["reviewer_zip_verification"]["status"], "verified")
                self.assertTrue(payload["reviewer_zip_verification"]["ok"])
                self.assertIn("one verified founder/customer review zip", payload["send_only"])
                markdown = Path("single-send-readiness.md").read_text(encoding="utf-8")
                self.assertIn("Send kind: `single_founder_review`", markdown)
                self.assertIn("FounderCo", markdown)
                self.assertIn("single founder/customer reviewer", markdown)
                self.assertIn("Copyable Send Messages", markdown)
                self.assertIn("Ask them to unzip it, open START_HERE.md first", markdown)

    def test_verifies_ready_batch_send_receipt_and_all_reviewer_zips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = write_batch(Path(tmp), count=25, send_status="ready_to_send")
                export_payload = run_export(["--batch-manifest", str(manifest_path), "--output-dir", "exports"])
                send_receipt = write_send_receipt(Path("batch-send-receipt.json"), manifest_path, export_payload)

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = send_readiness.main([
                        "--batch-manifest",
                        str(manifest_path),
                        "--send-receipt",
                        str(send_receipt),
                        "--receipt-output",
                        "send-readiness.json",
                        "--output",
                        "send-readiness.md",
                        "--json",
                    ])

                self.assertEqual(code, 0)
                payload = json.loads(output.getvalue())
                self.assertEqual(payload["receipt_type"], "agent_capsule.founder_review_send_readiness")
                self.assertEqual(payload["status"], "ready_to_send")
                self.assertEqual(payload["reviewer_count"], 25)
                self.assertEqual(payload["reviewer_zip_verification"]["status"], "passed")
                self.assertEqual(payload["reviewer_zip_verification"]["failed_count"], 0)
                self.assertIn("one verified reviewer-scoped zip per evaluator", payload["send_only"])
                self.assertIn("This receipt verifies outbound campaign send readiness only.", payload["not_a_claim"])
                self.assertTrue(Path("send-readiness.json").exists())
                markdown = Path("send-readiness.md").read_text(encoding="utf-8")
                self.assertIn("Founder Review Send Readiness", markdown)
                self.assertIn("Status: `ready_to_send`", markdown)
                self.assertIn("founder-001", markdown)
                self.assertIn("Founder 001", markdown)
                self.assertIn("founder", markdown)
                self.assertIn("evidence-only: generated .customer-return.zip", markdown)
                self.assertIn("Copyable Send Messages", markdown)
                self.assertIn("Ask them to unzip it and open START_HERE.md first.", markdown)

    def test_rejects_send_receipt_missing_a_reviewer_plan_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = write_batch(Path(tmp), count=25, send_status="ready_to_send")
                export_payload = run_export(["--batch-manifest", str(manifest_path), "--output-dir", "exports"])
                send_receipt = write_send_receipt(Path("batch-send-receipt.json"), manifest_path, export_payload)
                payload = json.loads(send_receipt.read_text(encoding="utf-8"))
                payload["reviewer_send_plan"] = payload["reviewer_send_plan"][:-1]
                send_receipt.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = send_readiness.main([
                        "--batch-manifest",
                        str(manifest_path),
                        "--send-receipt",
                        str(send_receipt),
                        "--json",
                    ])

                self.assertEqual(code, 1)
                result = json.loads(output.getvalue())
                self.assertEqual(result["status"], "failed")
                failed_checks = [check["id"] for check in result["checks"] if check["status"] == "fail"]
                self.assertIn("send_receipt_reviewer_send_plan", failed_checks)
                self.assertEqual(result["reviewer_zip_verification"]["status"], "skipped_due_to_presend_failures")

    def test_rejects_vague_or_local_product_reference(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = write_batch(Path(tmp), count=25, send_status="ready_to_send")
                export_payload = run_export(["--batch-manifest", str(manifest_path), "--output-dir", "exports"])
                send_receipt = write_send_receipt(Path("batch-send-receipt.json"), manifest_path, export_payload)
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                receipt = json.loads(send_receipt.read_text(encoding="utf-8"))
                manifest["reviewed_product_reference"] = "Agent Capsule checkout from the current working tree"
                receipt["reviewed_product_reference"] = manifest["reviewed_product_reference"]
                for item in receipt["reviewer_send_plan"]:
                    item["send_message"] = item["send_message"].replace(
                        "Git tag v0.1.0 at commit abc123",
                        manifest["reviewed_product_reference"],
                    )
                manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                send_receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = send_readiness.main([
                        "--batch-manifest",
                        str(manifest_path),
                        "--send-receipt",
                        str(send_receipt),
                        "--json",
                    ])

                self.assertEqual(code, 1)
                result = json.loads(output.getvalue())
                failed_checks = [check["id"] for check in result["checks"] if check["status"] == "fail"]
                self.assertIn("batch_manifest_product_reference", failed_checks)
                self.assertIn("vague local working-tree reference", result["product_reference_policy"]["issues"])

    def test_rejects_single_send_with_vague_product_reference(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = write_single_packet(Path(tmp), send_status="ready_to_send")
                export_payload = run_export(["--manifest", str(manifest_path), "--output-dir", "exports"])
                send_receipt = write_single_send_receipt(Path("single-send-receipt.json"), manifest_path, export_payload)
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                receipt = json.loads(send_receipt.read_text(encoding="utf-8"))
                manifest["reviewed_product_reference"] = "Agent Capsule checkout from the current working tree"
                receipt["reviewed_product_reference"] = manifest["reviewed_product_reference"]
                receipt["founder_send_message"] = receipt["founder_send_message"].replace(
                    "Git tag v0.1.0 at commit abc123",
                    manifest["reviewed_product_reference"],
                )
                manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                send_receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = send_readiness.main([
                        "--manifest",
                        str(manifest_path),
                        "--send-receipt",
                        str(send_receipt),
                        "--json",
                    ])

                self.assertEqual(code, 1)
                result = json.loads(output.getvalue())
                failed_checks = [check["id"] for check in result["checks"] if check["status"] == "fail"]
                self.assertIn("single_manifest_product_reference", failed_checks)
                self.assertIn("vague local working-tree reference", result["product_reference_policy"]["issues"])

    def test_rejects_single_send_when_zip_product_reference_does_not_match_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = write_single_packet(Path(tmp), send_status="ready_to_send")
                export_payload = run_export(["--manifest", str(manifest_path), "--output-dir", "exports"])
                send_receipt = write_single_send_receipt(Path("single-send-receipt.json"), manifest_path, export_payload)
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                receipt = json.loads(send_receipt.read_text(encoding="utf-8"))
                new_reference = "Git tag v0.2.0 at commit def456"
                manifest["reviewed_product_reference"] = new_reference
                receipt["reviewed_product_reference"] = new_reference
                receipt["founder_send_message"] = receipt["founder_send_message"].replace(
                    "Git tag v0.1.0 at commit abc123",
                    new_reference,
                )
                manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                send_receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = send_readiness.main([
                        "--manifest",
                        str(manifest_path),
                        "--send-receipt",
                        str(send_receipt),
                        "--json",
                    ])

                self.assertEqual(code, 1)
                result = json.loads(output.getvalue())
                failed_checks = [check["id"] for check in result["checks"] if check["status"] == "fail"]
                self.assertIn("single_packet_verification", failed_checks)
                self.assertFalse(result["reviewer_zip_verification"]["ok"])
                self.assertFalse(
                    any(
                        item["detail"].endswith("product_reference_match=True")
                        for item in result["checks"]
                        if item["id"] == "single_packet_verification"
                    )
                )


class change_dir:
    def __init__(self, path: str) -> None:
        self.path = path
        self.previous = ""

    def __enter__(self) -> None:
        self.previous = os.getcwd()
        os.chdir(self.path)

    def __exit__(self, *_exc: object) -> None:
        os.chdir(self.previous)


def run_export(argv: list[str]) -> dict[str, object]:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        result = exporter.main([*argv, "--json"])
    if result != 0:
        raise AssertionError("export failed")
    return json.loads(output.getvalue())


def write_single_packet(root: Path, *, send_status: str) -> Path:
    readiness_receipt = root / "readiness-receipt.json"
    packet = root / "handoff.md"
    checklist = root / "ENTERPRISE_REVIEW_CHECKLIST.md"
    feedback = root / "feedback.md"
    packet.write_text(
        """Run your real agent. Complete evidence package. Readiness receipt: {receipt}
Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123
bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- python3 billing_agent.py
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py
Do not send review access JWTs, bearer tokens, private review links, raw payloads, or encrypted sidecars.
TRACE claim JWT and gateway claim JWT are verifier artifacts and are share-safe only with their `.sha256` sidecars.
Package the completed feedback with --customer-return-zip "$CUSTOMER_RETURN_ZIP" and send back the scoreable review return zip.
""".format(receipt=readiness_receipt),
        encoding="utf-8",
    )
    checklist.write_text("Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123\nConfirm real agent, feedback, and Complete evidence package.\n", encoding="utf-8")
    feedback.write_text("safe founder packet file\n", encoding="utf-8")
    manifest = {
        "manifest_type": "agent_capsule.founder_handoff_packet",
        "manifest_version": 1,
        "company": "FounderCo",
        "reviewed_product_reference": "Git tag v0.1.0 at commit abc123",
        "send_status": send_status,
        "readiness_receipt": str(readiness_receipt) if send_status == "ready_to_send" else None,
        "readiness_receipt_status": "passed" if send_status == "ready_to_send" else None,
        "readiness_receipt_git_commit": "abc123",
        "verified_review_session_id": "session-test-001" if send_status == "ready_to_send" else None,
        "verified_artifacts": {"evidence_package": {"relative_path": ".agent-capsule/review-sessions/session-test-001/evidence/pkg.json", "sha256": "sha256:" + "a" * 64}} if send_status == "ready_to_send" else None,
        "packet": str(packet),
        "enterprise_checklist": str(checklist),
        "feedback_form": str(feedback),
    }
    path = root / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def write_single_send_receipt(path: Path, manifest_path: Path, export_payload: dict[str, object]) -> Path:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    zip_path = str(export_payload["zip_path"])
    payload = {
        "receipt_type": "agent_capsule.founder_review_send_receipt",
        "receipt_version": 1,
        "status": "ready_to_send",
        "send_status": "ready_to_send_zip_export_created",
        "founder_validation_status": "not_claimed_until_25_qualified_real_agent_reviews",
        "company": manifest["company"],
        "reviewed_product_reference": manifest["reviewed_product_reference"],
        "sendable_zip": zip_path,
        "operator_send_briefing": export_payload["operator_send_briefing_path"],
        "founder_send_message": (
            "Send only %s to %s with reviewed Agent Capsule product reference: %s. "
            "Ask them to unzip it, open START_HERE.md first, run the populated real-agent commands, "
            "and complete the console evidence flow."
        ) % (zip_path, manifest["company"], manifest["reviewed_product_reference"]),
        "expected_reviewer_return": [
            "evidence-only: generated .customer-return.zip",
            "evidence-only: generated .customer-return.zip .sha256 sidecar",
            "scored feedback: generated review return zip",
            "scored feedback: generated review return zip .sha256 sidecar",
        ],
        "return_contract": [
            {
                "review_type": "evidence_only",
                "expected_files": ["generated .customer-return.zip", "generated .customer-return.zip .sha256 sidecar"],
                "operator_action": "run verify-customer-return-package.py",
            },
            {
                "review_type": "scored_founder_customer_feedback",
                "expected_files": ["generated review return zip", "generated review return zip .sha256 sidecar"],
                "operator_action": "run intake-founder-review-return.py",
            },
        ],
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def write_batch(root: Path, *, count: int, send_status: str) -> Path:
    reviewers = []
    readiness_receipt = root / "readiness-receipt.json"
    for index in range(1, count + 1):
        slot = "founder-%03d" % index
        handoff_dir = Path(".agent-capsule/handoffs/batch-1") / slot
        feedback_dir = Path(".agent-capsule/founder-feedback/batch-1")
        handoff_dir.mkdir(parents=True, exist_ok=True)
        feedback_dir.mkdir(parents=True, exist_ok=True)
        handoff = handoff_dir / "handoff.md"
        checklist = handoff_dir / "ENTERPRISE_REVIEW_CHECKLIST.md"
        feedback = feedback_dir / ("%s.md" % slot)
        handoff.write_text(
            """Run real agent. Complete evidence package.
Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123
bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- python3 billing_agent.py
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py
Do not send review access JWTs, bearer tokens, private review links, raw payloads, or encrypted sidecars.
TRACE claim JWT and gateway claim JWT are verifier artifacts and are share-safe only with their `.sha256` sidecars.
Package the completed feedback with --customer-return-zip "$CUSTOMER_RETURN_ZIP" and send back the scoreable review return zip.
""",
            encoding="utf-8",
        )
        checklist.write_text("Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123\nConfirm real agent, feedback, and Complete evidence package.\n", encoding="utf-8")
        feedback.write_text("safe feedback\n", encoding="utf-8")
        reviewers.append({
            "slot": slot,
            "company": "Company %03d" % index,
            "evaluator_name": evaluator_name(index),
            "role": reviewer_role(index),
            "evaluator_type": reviewer_type(index),
            "handoff": handoff.as_posix(),
            "enterprise_checklist": checklist.as_posix(),
            "feedback": feedback.as_posix(),
        })
    manifest = {
        "batch": "batch-1",
        "command": "python3 billing_agent.py",
        "reviewed_product_reference": "Git tag v0.1.0 at commit abc123",
        "readiness_receipt": readiness_receipt.as_posix(),
        "readiness_receipt_status": "passed" if send_status == "ready_to_send" else None,
        "readiness_receipt_git_commit": "abc123",
        "readiness_receipt_verified_review_session_id": "session-test-001",
        "send_status": send_status,
        "reviewer_count": count,
        "cohort_quality": {
            "status": "passed",
            "metrics": {
                "reviewer_count": count,
                "unique_slots": count,
                "named_reviewers": count,
                "unique_evaluators": count,
                "unique_companies": count,
                "founder_operator_reviewers": 10,
                "technical_builder_reviewers": 10,
                "buyer_security_reviewers": 5,
            },
            "thresholds": {
                "unique_slots": count,
                "named_reviewers": 25,
                "unique_evaluators": 25,
                "unique_companies": 20,
                "founder_operator_reviewers": 8,
                "technical_builder_reviewers": 8,
                "buyer_security_reviewers": 3,
            },
            "gates": {},
            "issues": [],
        },
        "reviewers": reviewers,
    }
    path = root / "manifest.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def write_send_receipt(path: Path, manifest_path: Path, export_payload: dict[str, object]) -> Path:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    reviewer_zips = [
        {
            "slot": item["slot"],
            "company": item["company"],
            "zip_path": item["zip_path"],
            "export_type": item["export_type"],
        }
        for item in export_payload["exports"]
    ]
    reviewer_by_slot = {item["slot"]: item for item in manifest["reviewers"]}
    reviewer_send_plan = []
    for item in reviewer_zips:
        reviewer = reviewer_by_slot[item["slot"]]
        reviewer_send_plan.append({
            "slot": item["slot"],
            "company": item["company"],
            "evaluator_name": reviewer["evaluator_name"],
            "reviewer_type": reviewer["evaluator_type"],
            "zip_path": item["zip_path"],
            "send_message": (
                "Send only %s to %s with reviewed Agent Capsule product reference: %s. "
                "Ask them to unzip it and open START_HERE.md first."
            ) % (item["zip_path"], item["company"], manifest["reviewed_product_reference"]),
            "expected_return": [
                "evidence-only: generated .customer-return.zip",
                "evidence-only: generated .customer-return.zip .sha256 sidecar",
                "scored feedback: generated review return zip",
                "scored feedback: generated review return zip .sha256 sidecar",
            ],
        })
    payload = {
        "receipt_type": "agent_capsule.founder_review_batch_send_receipt",
        "receipt_version": 1,
        "status": "ready_to_send",
        "send_status": "ready_to_send_reviewer_zip_exports_created",
        "founder_validation_status": "not_claimed_until_25_qualified_real_agent_reviews",
        "batch": manifest["batch"],
        "reviewed_product_reference": manifest["reviewed_product_reference"],
        "reviewer_count": len(reviewer_zips),
        "cohort_quality": manifest["cohort_quality"],
        "operator_send_briefing": export_payload["operator_send_briefing_path"],
        "reviewer_zips": reviewer_zips,
        "reviewer_send_plan": reviewer_send_plan,
        "return_contract": [
            {
                "review_type": "evidence_only",
                "expected_files": ["generated .customer-return.zip", "generated .customer-return.zip .sha256 sidecar"],
                "operator_action": "run verify-customer-return-package.py",
            },
            {
                "review_type": "scored_founder_customer_feedback",
                "expected_files": ["generated review return zip", "generated review return zip .sha256 sidecar"],
                "operator_action": "run intake-founder-review-return.py",
            },
        ],
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def evaluator_name(index: int) -> str:
    if index <= 10:
        return "Founder %03d" % index
    if index <= 20:
        return "Developer %03d" % index
    return "Buyer %03d" % index


def reviewer_role(index: int) -> str:
    if index <= 10:
        return "Founder CEO"
    if index <= 20:
        return "Platform engineer"
    return "Customer security buyer"


def reviewer_type(index: int) -> str:
    if index <= 10:
        return "founder"
    if index <= 20:
        return "developer"
    return "security reviewer"


if __name__ == "__main__":
    unittest.main()
