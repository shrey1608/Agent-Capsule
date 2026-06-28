#!/usr/bin/env python3
"""Tests for sendable founder review packet exports."""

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
SCRIPT = ROOT / "scripts" / "export-founder-review-packet.py"

spec = importlib.util.spec_from_file_location("founder_review_export", SCRIPT)
assert spec and spec.loader
founder_review_export = importlib.util.module_from_spec(spec)
sys.modules["founder_review_export"] = founder_review_export
spec.loader.exec_module(founder_review_export)


class FounderReviewExportTests(unittest.TestCase):
    def test_exports_single_ready_packet_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = write_single_packet(Path(tmp), send_status="ready_to_send")
                code = run_export(["--manifest", str(manifest), "--output-dir", "exports"])

                self.assertEqual(code, 0)
                zips = list(Path("exports").glob("*.zip"))
                self.assertEqual(len(zips), 1)
                briefings = list(Path("exports").glob("*OPERATOR_SEND_BRIEFING.md"))
                self.assertEqual(len(briefings), 1)
                briefing = briefings[0].read_text(encoding="utf-8")
                self.assertIn("Send the zip only", briefing)
                self.assertIn("Do Not Send", briefing)
                self.assertIn("Return Contract", briefing)
                self.assertIn("Reviewed product reference: Git tag v0.1.0 at commit abc123", briefing)
                self.assertIn("Evidence-only review", briefing)
                self.assertIn("Generated `.customer-return.zip` plus its `.sha256` sidecar", briefing)
                self.assertIn("Scored founder/customer feedback", briefing)
                self.assertIn("Private review links", briefing)
                self.assertIn("Founder validation is not claimed", briefing)
                self.assertNotIn("Signed localhost URLs", briefing)
                with zipfile.ZipFile(zips[0]) as archive:
                    names = set(archive.namelist())
                    self.assertTrue(any(name.endswith("/START_HERE.md") for name in names))
                    self.assertTrue(any(name.endswith("/LIMITATIONS.md") for name in names))
                    self.assertTrue(any(name.endswith("/handoff.md") for name in names))
                    self.assertTrue(any(name.endswith("/ENTERPRISE_REVIEW_CHECKLIST.md") for name in names))
                    self.assertTrue(any(name.endswith("/manifest.json") for name in names))
                    self.assertTrue(any(name.endswith("/feedback-form.md") for name in names))
                    self.assertTrue(any(name.endswith("/EXPORT_MANIFEST.json") for name in names))
                    self.assertFalse(any(name.endswith(".enc") for name in names))
                    assert_zip_does_not_contain(archive, str(Path(tmp)))
                    assert_zip_does_not_contain(archive, "/tmp/")
                    manifest_name = next(name for name in names if name.endswith("/manifest.json"))
                    exported_manifest = json.loads(archive.read(manifest_name).decode("utf-8"))
                    export_manifest_name = next(name for name in names if name.endswith("/EXPORT_MANIFEST.json"))
                    export_manifest = json.loads(archive.read(export_manifest_name).decode("utf-8"))
                    start_here_name = next(name for name in names if name.endswith("/START_HERE.md"))
                    limitations_name = next(name for name in names if name.endswith("/LIMITATIONS.md"))
                    start_here = archive.read(start_here_name).decode("utf-8")
                    limitations = archive.read(limitations_name).decode("utf-8")
                    self.assertIn("No Agent Capsule account or hosted login is expected", start_here)
                    self.assertIn("Git tag v0.1.0 at commit abc123", start_here)
                    self.assertIn("Three-Step Review", start_here)
                    self.assertIn("Open the private review link printed by the launcher", start_here)
                    self.assertIn("For evidence-only review, send back only the generated `.customer-return.zip` plus its `.sha256` sidecar", start_here)
                    self.assertNotIn("click **Create customer return zip**", start_here)
                    self.assertIn("private local review link backed by short-lived local access", start_here)
                    self.assertIn("package the generated customer return zip plus feedback into a scoreable review return zip", start_here)
                    self.assertIn("Complete evidence package", start_here)
                    self.assertIn("feedback-form.md", start_here)
                    self.assertIn("Founder validation is not claimed", start_here)
                    self.assertIn("LIMITATIONS.md", start_here)
                    self.assertIn("packet-local `LIMITATIONS.md`", start_here)
                    self.assertIn("before making founder-readiness, enterprise-readiness, AgentTrust, TRACE, cMCP, hardware-attestation, or hosted-production claims", start_here)
                    self.assertIn("Explicit Non-Claims", limitations)
                    self.assertIn("Founder-Readiness Claim", limitations)
                    self.assertIn("Third-party AgentTrust acceptance", limitations)
                    self.assertNotIn("jwt=", start_here)
                    self.assertEqual(exported_manifest["packet"], "handoff.md")
                    self.assertEqual(exported_manifest["reviewed_product_reference"], "Git tag v0.1.0 at commit abc123")
                    self.assertEqual(exported_manifest["enterprise_checklist"], "ENTERPRISE_REVIEW_CHECKLIST.md")
                    self.assertEqual(exported_manifest["feedback_form"], "feedback-form.md")
                    self.assertEqual(exported_manifest["readiness_receipt"], "operator-verified-readiness-receipt-not-included")
                    self.assertIn("START_HERE.md", export_manifest["included_files"])
                    self.assertIn("LIMITATIONS.md", export_manifest["included_files"])
                    self.assertEqual(export_manifest["reviewed_product_reference"], "Git tag v0.1.0 at commit abc123")

    def test_rejects_draft_packet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = write_single_packet(Path(tmp), send_status="draft_missing_readiness_receipt")

                with self.assertRaises(SystemExit):
                    run_export(["--manifest", str(manifest), "--output-dir", "exports"])

    def test_rejects_packet_with_signed_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = write_single_packet(Path(tmp), send_status="ready_to_send")
                Path("handoff.md").write_text(
                    "Do not include this: http://127.0.0.1:3022?bridge=x&jwt=secret-token\n",
                    encoding="utf-8",
                )

                with self.assertRaises(SystemExit):
                    run_export(["--manifest", str(manifest), "--output-dir", "exports"])

    def test_exports_ready_batch_to_one_zip_per_reviewer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = write_batch(Path(tmp), count=25, send_status="ready_to_send")
                code = run_export(["--batch-manifest", str(manifest), "--output-dir", "exports"])

                self.assertEqual(code, 0)
                zips = sorted(Path("exports").glob("*/*.zip"))
                self.assertEqual(len(zips), 25)
                summary = json.loads(next(Path("exports").glob("*/EXPORTS.json")).read_text(encoding="utf-8"))
                self.assertEqual(summary["export_type"], "agent_capsule.founder_review_batch_export")
                self.assertEqual(summary["reviewer_count"], 25)
                briefing_path = Path(summary["operator_send_briefing_path"])
                self.assertTrue(briefing_path.exists())
                briefing = briefing_path.read_text(encoding="utf-8")
                self.assertIn("Send one reviewer-scoped zip to each evaluator", briefing)
                self.assertIn("Full batch manifest", briefing)
                self.assertIn("Return Contract", briefing)
                self.assertIn("Reviewed product reference: Git tag v0.1.0 at commit abc123", briefing)
                self.assertIn("Evidence-only review", briefing)
                self.assertIn("Generated `.customer-return.zip` plus its `.sha256` sidecar", briefing)
                self.assertIn("Scored founder/customer feedback", briefing)
                self.assertIn("Private review links", briefing)
                self.assertIn("agent_capsule.founder_feedback_resolved_backlog", briefing)
                self.assertIn("Founder validation is not claimed", briefing)
                self.assertNotIn("Signed localhost URLs", briefing)
                with zipfile.ZipFile(zips[0]) as archive:
                    names = set(archive.namelist())
                    self.assertTrue(any(name.endswith("/START_HERE.md") for name in names))
                    self.assertTrue(any(name.endswith("/LIMITATIONS.md") for name in names))
                    self.assertFalse(any(name.endswith("/batch-manifest.json") for name in names))
                    self.assertTrue(any(name.endswith("/reviewer-manifest.json") for name in names))
                    self.assertTrue(any(name.endswith("/feedback-form.md") for name in names))
                    assert_zip_does_not_contain(archive, str(Path(tmp)))
                    assert_zip_does_not_contain(archive, "/tmp/")
                    start_here_name = next(name for name in names if name.endswith("/START_HERE.md"))
                    limitations_name = next(name for name in names if name.endswith("/LIMITATIONS.md"))
                    start_here = archive.read(start_here_name).decode("utf-8")
                    limitations = archive.read(limitations_name).decode("utf-8")
                    self.assertIn("reviewer-scoped Agent Capsule packet", start_here)
                    self.assertIn("Git tag v0.1.0 at commit abc123", start_here)
                    self.assertIn("No Agent Capsule account or hosted login is expected", start_here)
                    self.assertIn("Three-Step Review", start_here)
                    self.assertIn("Open the private review link printed by the launcher", start_here)
                    self.assertIn("For evidence-only review, send back only the generated `.customer-return.zip` plus its `.sha256` sidecar", start_here)
                    self.assertNotIn("click **Create customer return zip**", start_here)
                    self.assertIn("private local review link backed by short-lived local access", start_here)
                    self.assertIn("package the generated customer return zip plus feedback into a scoreable review return zip", start_here)
                    self.assertIn("feedback-form.md", start_here)
                    self.assertIn("LIMITATIONS.md", start_here)
                    self.assertIn("packet-local `LIMITATIONS.md`", start_here)
                    self.assertIn("before making founder-readiness, enterprise-readiness, AgentTrust, TRACE, cMCP, hardware-attestation, or hosted-production claims", start_here)
                    self.assertIn("Explicit Non-Claims", limitations)
                    self.assertIn("Founder-Readiness Claim", limitations)
                    reviewer_manifest_name = next(name for name in names if name.endswith("/reviewer-manifest.json"))
                    reviewer_manifest = archive.read(reviewer_manifest_name).decode("utf-8")
                    self.assertIn('"slot": "founder-001"', reviewer_manifest)
                    self.assertIn('"reviewed_product_reference": "Git tag v0.1.0 at commit abc123"', reviewer_manifest)
                    self.assertIn("START_HERE.md", reviewer_manifest)
                    self.assertIn('"full_batch_manifest_included": false', reviewer_manifest)
                    self.assertNotIn("Company 002", reviewer_manifest)


class change_dir:
    def __init__(self, path: str) -> None:
        self.path = path
        self.previous = ""

    def __enter__(self) -> None:
        self.previous = os.getcwd()
        os.chdir(self.path)

    def __exit__(self, *_exc: object) -> None:
        os.chdir(self.previous)


def run_export(argv: list[str]) -> int:
    with contextlib.redirect_stdout(io.StringIO()):
        return founder_review_export.main(argv)


def assert_zip_does_not_contain(archive: zipfile.ZipFile, value: str) -> None:
    for name in archive.namelist():
        if name.endswith("/"):
            continue
        text = archive.read(name).decode("utf-8")
        if value in text:
            raise AssertionError("%s unexpectedly contained %r" % (name, value))


def write_single_packet(root: Path, *, send_status: str) -> Path:
    readiness_receipt = root / "readiness-receipt.json"
    packet = root / "handoff.md"
    checklist = root / "ENTERPRISE_REVIEW_CHECKLIST.md"
    feedback = root / "feedback.md"
    packet.write_text(
        "Readiness receipt: %s\nEnterprise checklist: %s\n" % (readiness_receipt, checklist),
        encoding="utf-8",
    )
    checklist.write_text(
        "Readiness receipt: %s\nCompleted feedback form: %s\n" % (readiness_receipt, feedback),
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
        handoff.write_text("Readiness receipt: %s\nChecklist: %s\n" % (readiness_receipt, checklist), encoding="utf-8")
        checklist.write_text("Readiness receipt: %s\nFeedback: %s\n" % (readiness_receipt, feedback), encoding="utf-8")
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
        "reviewed_product_reference": "Git tag v0.1.0 at commit abc123",
        "send_status": send_status,
        "readiness_receipt": str(readiness_receipt),
        "readiness_receipt_status": "passed",
        "readiness_receipt_verified_review_session_id": "session-test-001",
        "reviewer_count": count,
        "reviewers": reviewers,
    }
    path = root / "batch-manifest.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


if __name__ == "__main__":
    unittest.main()
