#!/usr/bin/env python3
"""Tests for recipient-side founder review packet verification."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EXPORT_SCRIPT = ROOT / "scripts" / "export-founder-review-packet.py"
VERIFIER_SCRIPT = ROOT / "scripts" / "verify-founder-review-packet.py"


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


exporter = load_module(EXPORT_SCRIPT, "founder_review_export_for_verifier_tests")
verifier = load_module(VERIFIER_SCRIPT, "founder_review_packet_verifier_for_tests")


class FounderReviewPacketVerifierTests(unittest.TestCase):
    def test_verifies_single_exported_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = write_single_packet(Path(tmp), send_status="ready_to_send")
                export_payload = run_export(["--manifest", str(manifest), "--output-dir", "exports"])

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = verifier.main([export_payload["zip_path"], "--json"])

                self.assertEqual(result, 0)
                payload = json.loads(output.getvalue())
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["receipt_type"], "agent_capsule.founder_review_packet_verification")
                self.assertEqual(payload["packet_kind"], "single_founder_packet")
                self.assertEqual(payload["status"], "verified")
                self.assertEqual(payload["export"]["readiness_receipt_status"], "passed")
                self.assertEqual(payload["export"]["reviewed_product_reference"], "Git tag v0.1.0 at commit abc123")
                self.assertEqual(payload["packet_manifest"]["reviewed_product_reference"], "Git tag v0.1.0 at commit abc123")
                self.assertTrue(str(payload["artifacts"]["limitations"]).endswith("LIMITATIONS.md"))

    def test_verifies_reviewer_scoped_batch_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = write_batch(Path(tmp), count=25, send_status="ready_to_send")
                export_payload = run_export(["--batch-manifest", str(manifest), "--output-dir", "exports"])
                first_zip = export_payload["exports"][0]["zip_path"]

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = verifier.main([first_zip, "--json"])

                self.assertEqual(result, 0)
                payload = json.loads(output.getvalue())
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["packet_kind"], "reviewer_scoped_packet")
                self.assertEqual(payload["packet_manifest"]["slot"], "founder-001")
                self.assertEqual(payload["packet_manifest"]["reviewed_product_reference"], "Git tag v0.1.0 at commit abc123")
                self.assertTrue(str(payload["artifacts"]["limitations"]).endswith("LIMITATIONS.md"))

    def test_rejects_packet_product_reference_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = write_single_packet(Path(tmp), send_status="ready_to_send")
                export_payload = run_export(["--manifest", str(manifest), "--output-dir", "exports"])
                packet_root = Path("extracted")
                with zipfile.ZipFile(export_payload["zip_path"]) as archive:
                    archive.extractall(packet_root)
                manifest_path = next(packet_root.rglob("manifest.json"))
                packet_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                packet_manifest["reviewed_product_reference"] = "Git tag v0.2.0 at commit def456"
                manifest_path.write_text(json.dumps(packet_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = verifier.main([str(packet_root), "--json"])

                self.assertEqual(result, 1)
                payload = json.loads(output.getvalue())
                self.assertFalse(payload["ok"])
                failed = [check["id"] for check in payload["checks"] if check["status"] == "fail"]
                self.assertIn("reviewed_product_reference_binding", failed)

    def test_rejects_packet_handoff_product_reference_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = write_single_packet(Path(tmp), send_status="ready_to_send")
                export_payload = run_export(["--manifest", str(manifest), "--output-dir", "exports"])
                packet_root = Path("extracted")
                with zipfile.ZipFile(export_payload["zip_path"]) as archive:
                    archive.extractall(packet_root)
                handoff = next(packet_root.rglob("handoff.md"))
                handoff.write_text(
                    handoff.read_text(encoding="utf-8").replace(
                        "Git tag v0.1.0 at commit abc123",
                        "Git tag v0.2.0 at commit def456",
                    ),
                    encoding="utf-8",
                )

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = verifier.main([str(packet_root), "--json"])

                self.assertEqual(result, 1)
                payload = json.loads(output.getvalue())
                self.assertFalse(payload["ok"])
                failed = [check["id"] for check in payload["checks"] if check["status"] == "fail"]
                self.assertIn("reviewed_product_reference_binding", failed)

    def test_rejects_exported_zip_with_signed_url_added(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                packet_root = Path("bad-packet")
                packet_root.mkdir()
                write_minimal_exported_packet(packet_root)
                (packet_root / "unsafe.txt").write_text("http://127.0.0.1:3022/?bridge=x&jwt=secret-token\n", encoding="utf-8")

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = verifier.main([str(packet_root), "--json"])

                self.assertEqual(result, 1)
                payload = json.loads(output.getvalue())
                self.assertFalse(payload["ok"])
                failed = [check["id"] for check in payload["checks"] if check["status"] == "fail"]
                self.assertIn("recipient_safety_rescan", failed)

    def test_rejects_packet_with_weak_product_framing(self) -> None:
        forbidden_examples = [
            "not a standalone application bundle",
            "source access",
            "source-first",
            "pre-1.0",
            "not a demo",
            "demo workspace",
            "mock workspace",
            "sample workspace",
        ]
        for phrase in forbidden_examples:
            with self.subTest(phrase=phrase):
                with tempfile.TemporaryDirectory() as tmp:
                    with change_dir(tmp):
                        packet_root = Path("bad-packet")
                        packet_root.mkdir()
                        write_minimal_exported_packet(packet_root)
                        start_here = packet_root / "START_HERE.md"
                        start_here.write_text(start_here.read_text(encoding="utf-8") + "\n" + phrase + "\n", encoding="utf-8")

                        output = io.StringIO()
                        with contextlib.redirect_stdout(output):
                            result = verifier.main([str(packet_root), "--json"])

                        self.assertEqual(result, 1)
                        payload = json.loads(output.getvalue())
                        self.assertFalse(payload["ok"])
                        failed = [check["id"] for check in payload["checks"] if check["status"] == "fail"]
                        self.assertIn("recipient_safety_rescan", failed)

    def test_rejects_reviewer_packet_with_batch_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                packet_root = Path("reviewer-packet")
                packet_root.mkdir()
                write_minimal_exported_packet(packet_root, reviewer=True)
                (packet_root / "batch-manifest.json").write_text("{}", encoding="utf-8")

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = verifier.main([str(packet_root), "--json"])

                self.assertEqual(result, 1)
                payload = json.loads(output.getvalue())
                failed = [check["id"] for check in payload["checks"] if check["status"] == "fail"]
                self.assertIn("batch_manifest_excluded", failed)

    def test_rejects_packet_missing_packet_local_limitations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                packet_root = Path("bad-packet")
                packet_root.mkdir()
                write_minimal_exported_packet(packet_root)
                (packet_root / "LIMITATIONS.md").unlink()
                export_manifest = json.loads((packet_root / "EXPORT_MANIFEST.json").read_text(encoding="utf-8"))
                export_manifest["included_files"] = [
                    value for value in export_manifest["included_files"] if value != "LIMITATIONS.md"
                ]
                (packet_root / "EXPORT_MANIFEST.json").write_text(json.dumps(export_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = verifier.main([str(packet_root), "--json"])

                self.assertEqual(result, 1)
                payload = json.loads(output.getvalue())
                failed = [check["id"] for check in payload["checks"] if check["status"] == "fail"]
                self.assertIn("required_files", failed)
                self.assertIn("export_limitations_manifest", failed)
                self.assertIn("required_text_LIMITATIONS.md", failed)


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
    checklist.write_text(
        "Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123\nConfirm real agent, feedback, and Complete evidence package.\n",
        encoding="utf-8",
    )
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
        checklist.write_text("Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123\nConfirm real agent and feedback.\n", encoding="utf-8")
        feedback.write_text("safe feedback\n", encoding="utf-8")
        reviewers.append({
            "slot": slot,
            "company": "Company %03d" % index,
            "handoff": handoff.as_posix(),
            "enterprise_checklist": checklist.as_posix(),
            "feedback": feedback.as_posix(),
        })
    manifest = {
        "batch": "batch-1",
        "send_status": send_status,
        "reviewed_product_reference": "Git tag v0.1.0 at commit abc123",
        "readiness_receipt": str(readiness_receipt),
        "readiness_receipt_status": "passed",
        "readiness_receipt_git_commit": "abc123",
        "readiness_receipt_verified_review_session_id": "session-test-001",
        "reviewer_count": count,
        "reviewers": reviewers,
    }
    path = root / "batch-manifest.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def write_minimal_exported_packet(root: Path, *, reviewer: bool = False) -> None:
    (root / "START_HERE.md").write_text(
        "No Agent Capsule account or hosted login is expected. Open the local review console. "
        "This is a real-run packet. Complete evidence package. Do not share review access JWTs. "
        "Read packet-local `LIMITATIONS.md`. TRACE claim JWT and gateway claim JWT files are verifier artifacts. "
        "Founder validation is not claimed. real local-agent evaluation.\n",
        encoding="utf-8",
    )
    (root / "LIMITATIONS.md").write_text(
        "## Explicit Non-Claims\n"
        "- Third-party AgentTrust acceptance.\n"
        "- External TRACE conformance certification.\n"
        "- External cMCP gateway certification.\n"
        "- Hardware-backed TEE or confidential-computing attestation.\n"
        "## Founder-Readiness Claim\n"
        "- At least 25 distinct verified review-session IDs.\n"
        "The bundled source-checkout example is developer validation only.\n",
        encoding="utf-8",
    )
    (root / "handoff.md").write_text(
        "Run the real agent. Complete evidence package.\n"
        "Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123\n"
        'bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- python3 billing_agent.py\n'
        'bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py\n'
        "Do not share review access JWTs.\n"
        "TRACE claim JWT and gateway claim JWT are verifier artifacts.\n"
        'Package feedback with --customer-return-zip "$CUSTOMER_RETURN_ZIP" and send the scoreable review return zip.\n',
        encoding="utf-8",
    )
    (root / "CUSTOMER_PILOT_HANDOFF.md").write_text(
        "This is not a hosted login flow and not a canned workspace.\n"
        "## What They Run\n"
        "Run your real local agent and produce a Complete evidence package.\n"
        "Return the customer return zip for Evidence-only review.\n"
        "Use package-customer-review-return.py and verify-enterprise-buyer-packet.py.\n"
        "Founder readiness requires 25 distinct verified review-session IDs.\n",
        encoding="utf-8",
    )
    (root / "ENTERPRISE_REVIEW_CHECKLIST.md").write_text("Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123\nConfirm real feedback.\n", encoding="utf-8")
    (root / "feedback-form.md").write_text("feedback\n", encoding="utf-8")
    export = {
        "export_type": "agent_capsule.founder_review_packet_export",
        "export_version": 1,
        "send_status": "ready_to_send",
        "readiness_receipt_status": "passed",
        "reviewed_product_reference": "Git tag v0.1.0 at commit abc123",
        "included_files": [
            "START_HERE.md",
            "LIMITATIONS.md",
            "CUSTOMER_PILOT_HANDOFF.md",
            "handoff.md",
            "ENTERPRISE_REVIEW_CHECKLIST.md",
            "feedback-form.md",
            "EXPORT_MANIFEST.json",
        ],
        "safety": {"signed_urls_and_tokens_scanned": True, "raw_payload_sidecars_included": False},
    }
    (root / "EXPORT_MANIFEST.json").write_text(json.dumps(export, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if reviewer:
        manifest = {
            "manifest_type": "agent_capsule.founder_review_reviewer_packet",
            "manifest_version": 1,
            "slot": "founder-001",
            "company": "FounderCo",
            "reviewed_product_reference": "Git tag v0.1.0 at commit abc123",
            "privacy": {"full_batch_manifest_included": False, "other_reviewer_entries_included": False},
        }
        (root / "reviewer-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        manifest = {
            "manifest_type": "agent_capsule.founder_handoff_packet",
            "manifest_version": 1,
            "send_status": "ready_to_send",
            "reviewed_product_reference": "Git tag v0.1.0 at commit abc123",
            "readiness_receipt": "operator-verified-readiness-receipt-not-included",
            "readiness_receipt_status": "passed",
            "verified_review_session_id": "session-test-001",
            "verified_artifacts": {"evidence_package": {"sha256": "sha256:" + "a" * 64}},
            "verified_artifacts_scope": "operator_pre_send_readiness_only_not_evaluator_return_artifacts",
            "evaluator_must_generate_own_artifacts": True,
        }
        (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
