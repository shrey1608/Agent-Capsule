#!/usr/bin/env python3
"""Tests for founder review batch generation."""

from __future__ import annotations

import importlib.util
import contextlib
import csv
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "create-founder-review-batch.py"

spec = importlib.util.spec_from_file_location("founder_review_batch", SCRIPT)
assert spec and spec.loader
founder_review_batch = importlib.util.module_from_spec(spec)
sys.modules["founder_review_batch"] = founder_review_batch
spec.loader.exec_module(founder_review_batch)


class FounderReviewBatchTests(unittest.TestCase):
    def test_creates_batch_tracker_handoffs_and_feedback_forms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                reviewers = Path("reviewers.csv")
                receipt = Path("readiness-receipt.json")
                write_receipt(receipt, ["python3", "billing_agent.py"])
                reviewers.write_text(
                    "slot,company,evaluator_name,role,evaluator_type\n"
                    + "\n".join(
                        reviewer_csv_row(index)
                        for index in range(1, 26)
                    )
                    + "\n",
                    encoding="utf-8",
                )

                code = run_batch([
                    "--batch",
                    "yc-batch",
                    "--reviewers-file",
                    str(reviewers),
                    "--product-reference",
                    "Git tag v0.1.0 at commit abc123",
                    "--readiness-receipt",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ])

                self.assertEqual(code, 0)
                tracker = Path(".agent-capsule/founder-review-batches/yc-batch/TRACKER.md")
                manifest = json.loads(Path(".agent-capsule/founder-review-batches/yc-batch/manifest.json").read_text(encoding="utf-8"))
                feedback = Path(".agent-capsule/founder-feedback/yc-batch/founder-001.md")
                handoff = Path(".agent-capsule/handoffs/yc-batch/founder-001/handoff.md")
                checklist = Path(".agent-capsule/handoffs/yc-batch/founder-001/ENTERPRISE_REVIEW_CHECKLIST.md")

                self.assertTrue(tracker.exists())
                self.assertTrue(feedback.exists())
                self.assertTrue(handoff.exists())
                self.assertTrue(checklist.exists())
                self.assertEqual(manifest["reviewer_count"], 25)
                self.assertEqual(manifest["cohort_quality"]["status"], "passed")
                self.assertEqual(manifest["cohort_quality"]["metrics"]["unique_slots"], 25)
                self.assertEqual(manifest["cohort_quality"]["metrics"]["unique_evaluators"], 25)
                self.assertEqual(manifest["cohort_quality"]["metrics"]["founder_operator_reviewers"], 10)
                self.assertEqual(manifest["cohort_quality"]["metrics"]["technical_builder_reviewers"], 10)
                self.assertEqual(manifest["cohort_quality"]["metrics"]["buyer_security_reviewers"], 5)
                self.assertEqual(manifest["send_status"], "ready_to_send")
                self.assertEqual(manifest["reviewed_product_reference"], "Git tag v0.1.0 at commit abc123")
                self.assertEqual(manifest["readiness_receipt"], "readiness-receipt.json")
                self.assertEqual(manifest["readiness_receipt_status"], "passed")
                self.assertEqual(manifest["readiness_receipt_git_commit"], "abc123")
                self.assertEqual(manifest["readiness_receipt_verified_review_session_id"], "session-test-001")
                self.assertEqual(
                    manifest["reviewers"][0]["enterprise_checklist"],
                    ".agent-capsule/handoffs/yc-batch/founder-001/ENTERPRISE_REVIEW_CHECKLIST.md",
                )
                self.assertEqual(manifest["reviewers"][0]["evaluator_type"], "founder")
                self.assertIn("founder_operator_reviewers", manifest["reviewers"][0]["cohort_categories"])
                tracker_text = tracker.read_text(encoding="utf-8")
                self.assertIn("python3 billing_agent.py", tracker_text)
                self.assertIn("Reviewed Agent Capsule product: `Git tag v0.1.0 at commit abc123`", tracker_text)
                self.assertIn("## Cohort Quality", tracker_text)
                self.assertIn("Status: `passed`", tracker_text)
                self.assertIn("bash scripts/score-founder-review-batch.sh --batch yc-batch", tracker_text)
                self.assertIn("Readiness receipt: `readiness-receipt.json`", tracker_text)
                self.assertIn("Receipt status: `passed`", tracker_text)
                self.assertIn("Receipt git commit: `abc123`", tracker_text)
                self.assertIn("ENTERPRISE_REVIEW_CHECKLIST.md", tracker_text)
                feedback_text = feedback.read_text(encoding="utf-8")
                self.assertIn("Company: Company 001", feedback_text)
                self.assertIn("Evaluator name: Founder 001", feedback_text)
                self.assertIn("Evaluator type: founder", feedback_text)
                self.assertIn("Command used after --: python3 billing_agent.py", feedback_text)
                self.assertIn("Real-agent verification summary path: .agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json", feedback_text)
                handoff_text = handoff.read_text(encoding="utf-8")
                self.assertIn("Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123", handoff_text)
                self.assertIn("Readiness receipt: readiness-receipt.json", handoff_text)
                self.assertIn("Enterprise review checklist:", handoff_text)
                self.assertIn("AGENT_CAPSULE_EVALUATION_COMPANY='Company 001'", handoff_text)
                self.assertIn("customer return zip for eligible real-agent reviews", handoff_text)
                self.assertNotIn("click **Create customer return zip**", handoff_text)
                self.assertIn("Preferred scored return: use the console-generated `.customer-return.zip` as the evidence input", handoff_text)
                self.assertIn('export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"', handoff_text)
                self.assertIn('--customer-return-zip "$CUSTOMER_RETURN_ZIP"', handoff_text)
                self.assertIn("python3 scripts/package-customer-review-return.py", handoff_text)
                self.assertIn(".agent-capsule/review-sessions/session-test-001/", handoff_text)
                self.assertIn(".agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json", handoff_text)
                self.assertIn("Operator Pre-Send Readiness", handoff_text)
                self.assertIn("<enterprise-trust-record-json-from-your-review>", handoff_text)
                self.assertNotIn("python3 scripts/trust-record-conformance.py \\\n  .agent-capsule/review-sessions/session-test-001/trust-records/evidence_run_invoice_agent_001.enterprise-trust-record.json", handoff_text)
                self.assertNotIn("Strict scoring requires 25 distinct qualified evaluators", handoff_text)
                self.assertNotIn("--claim-receipt-output", handoff_text)
                self.assertNotIn("<agent-name>", handoff_text)
                self.assertNotIn("<agent-version>", handoff_text)
                self.assertNotIn("<summary>", handoff_text)
                checklist_text = checklist.read_text(encoding="utf-8")
                self.assertIn("Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123", checklist_text)
                self.assertIn("Receipt status: passed", checklist_text)
                self.assertIn("Review session: `session-test-001`", checklist_text)
                self.assertIn("Verification summary: `.agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json`", checklist_text)
                self.assertIn('bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py', checklist_text)
                self.assertIn("Run the launch command from the instrumented agent app checkout", checklist_text)
                self.assertNotIn("the equivalent launch command", checklist_text)
                self.assertIn("created the customer return zip for eligible real-agent reviews", checklist_text)
                self.assertIn("The final scored review return zip contains the completed feedback form plus same-session evidence", checklist_text)
                self.assertNotIn("The returned `.customer-return.zip` file", checklist_text)
                self.assertIn("package the generated customer return zip plus feedback into a scoreable review return zip", checklist_text)
                self.assertIn('export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"', checklist_text)
                self.assertIn('--customer-return-zip "$CUSTOMER_RETURN_ZIP"', checklist_text)
                self.assertIn("software-local Agent Capsule evidence", checklist_text)
                self.assertIn("agent_capsule.external_assurance_evidence.v1", checklist_text)
                self.assertNotIn("--signing-secret", checklist_text)

    def test_rejects_demo_or_placeholder_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                with self.assertRaises(SystemExit):
                    run_batch([
                        "--company",
                        "Acme",
                        "--",
                        "python3",
                        "examples/claims-triage-python/claims_triage.py",
                    ])
                with self.assertRaises(SystemExit):
                    run_batch(["--company", "Acme", "--", "python3", "demo_agent.py"])
                with self.assertRaises(SystemExit):
                    run_batch(["--company", "Acme", "--", "python3", "examples/other-agent.py"])

    def test_creates_blank_30_slot_batch_when_no_reviewers_are_supplied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code = run_batch([
                    "--batch",
                    "batch-blank",
                    "--internal-draft",
                    "--",
                    "python3",
                    "billing_agent.py",
                ])

                self.assertEqual(code, 0)
                manifest = json.loads(Path(".agent-capsule/founder-review-batches/batch-blank/manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["reviewer_count"], 30)
                self.assertEqual(manifest["cohort_quality"]["status"], "failed")
                self.assertEqual(manifest["send_status"], "draft_missing_readiness_receipt")
                self.assertIsNone(manifest["readiness_receipt"])
                self.assertIsNone(manifest["readiness_receipt_status"])
                self.assertIsNone(manifest["readiness_receipt_git_commit"])
                tracker = Path(".agent-capsule/founder-review-batches/batch-blank/TRACKER.md").read_text(encoding="utf-8")
                self.assertIn("not attached - explicit --internal-draft planning batch", tracker)
                self.assertIn("Receipt status: `draft_missing_readiness_receipt`", tracker)
                handoff = Path(".agent-capsule/handoffs/batch-blank/founder-001/handoff.md").read_text(encoding="utf-8")
                self.assertIn("not attached - draft packet", handoff)
                checklist = Path(".agent-capsule/handoffs/batch-blank/founder-001/ENTERPRISE_REVIEW_CHECKLIST.md").read_text(encoding="utf-8")
                self.assertIn("Receipt status: draft_missing_readiness_receipt", checklist)
                self.assertTrue(Path(".agent-capsule/founder-feedback/batch-blank/founder-030.md").exists())

    def test_rejects_ready_to_send_batch_without_balanced_named_cohort(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                reviewers = Path("reviewers.csv")
                receipt = Path("readiness-receipt.json")
                write_receipt(receipt, ["python3", "billing_agent.py"])
                reviewers.write_text(
                    "slot,company,evaluator_name,role,evaluator_type\n"
                    + "\n".join(
                        "founder-%03d,Company %03d,Founder %03d,Founder,founder"
                        % (index, index, index)
                        for index in range(1, 26)
                    )
                    + "\n",
                    encoding="utf-8",
                )

                with self.assertRaises(SystemExit):
                    run_batch([
                        "--batch",
                        "weak-batch",
                        "--reviewers-file",
                        str(reviewers),
                        "--readiness-receipt",
                        str(receipt),
                        "--",
                        "python3",
                        "billing_agent.py",
                    ])

    def test_rejects_duplicate_slots_and_reviewer_identities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                duplicate_slot = Path("duplicate-slot.csv")
                duplicate_slot.write_text(
                    "slot,company,evaluator_name,role,evaluator_type\n"
                    + "\n".join(
                        ("founder-001,Company %03d,%s,Founder,founder" % (index, "Founder %03d" % index))
                        if index == 2
                        else reviewer_csv_row(index)
                        for index in range(1, 26)
                    )
                    + "\n",
                    encoding="utf-8",
                )

                with self.assertRaises(SystemExit) as slot_error:
                    founder_review_batch.main([
                        "--reviewers-file",
                        str(duplicate_slot),
                        "--validate-cohort-only",
                    ])
                self.assertIn("unique_slots=24 below required 25", str(slot_error.exception))

                duplicate_identity = Path("duplicate-identity.csv")
                duplicate_identity.write_text(
                    "slot,company,evaluator_name,role,evaluator_type\n"
                    + "\n".join(
                        "founder-%03d,Company 001,Founder 001,Platform engineer,developer" % index
                        if index == 11
                        else reviewer_csv_row(index)
                        for index in range(1, 26)
                    )
                    + "\n",
                    encoding="utf-8",
                )

                with self.assertRaises(SystemExit) as identity_error:
                    founder_review_batch.main([
                        "--reviewers-file",
                        str(duplicate_identity),
                        "--validate-cohort-only",
                    ])
                self.assertIn("unique_evaluators=24 below required 25", str(identity_error.exception))

    def test_validate_cohort_only_does_not_require_command_or_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                reviewers = Path("reviewers.csv")
                reviewers.write_text(
                    "slot,company,evaluator_name,role,evaluator_type\n"
                    + "\n".join(
                        reviewer_csv_row(index)
                        for index in range(1, 26)
                    )
                    + "\n",
                    encoding="utf-8",
                )

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = founder_review_batch.main([
                        "--batch",
                        "yc-batch",
                        "--reviewers-file",
                        str(reviewers),
                        "--validate-cohort-only",
                    ])

                self.assertEqual(code, 0)
                payload = json.loads(output.getvalue())
                self.assertEqual(payload["validation_type"], "agent_capsule.founder_review_cohort_validation")
                self.assertEqual(payload["status"], "passed")
                self.assertEqual(payload["reviewer_count"], 25)
                self.assertEqual(payload["cohort_quality"]["status"], "passed")

    def test_writes_non_sendable_reviewers_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                template = Path("reviewers.csv")
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = founder_review_batch.main([
                        "--write-reviewers-template",
                        str(template),
                    ])

                self.assertEqual(code, 0)
                payload = json.loads(output.getvalue())
                self.assertEqual(payload["template_type"], "agent_capsule.founder_reviewers_csv_template")
                self.assertFalse(payload["sendable"])
                rows = list(csv.DictReader(template.read_text(encoding="utf-8").splitlines()))
                self.assertEqual(len(rows), 25)
                self.assertEqual(rows[0]["role"], "Founder CEO")
                self.assertEqual(rows[10]["role"], "Platform engineer")
                self.assertEqual(rows[20]["role"], "Customer security buyer")
                self.assertTrue(all(row["company"] == "" for row in rows))
                self.assertTrue(all(row["evaluator_name"] == "" for row in rows))

                with self.assertRaises(SystemExit):
                    founder_review_batch.main([
                        "--validate-cohort-only",
                        "--reviewers-file",
                        str(template),
                    ])

    def test_rejects_batch_without_receipt_unless_internal_draft(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                with self.assertRaises(SystemExit):
                    run_batch([
                        "--batch",
                        "batch-no-receipt",
                        "--",
                        "python3",
                        "billing_agent.py",
                    ])

    def test_rejects_missing_readiness_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                with self.assertRaises(SystemExit):
                    run_batch([
                        "--company",
                        "Acme",
                        "--readiness-receipt",
                        "missing-receipt.json",
                        "--",
                        "python3",
                        "billing_agent.py",
                    ])

    def test_rejects_failed_readiness_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                receipt = Path("readiness-receipt.json")
                write_receipt(receipt, ["python3", "billing_agent.py"], status="failed")

                with self.assertRaises(SystemExit):
                    run_batch([
                        "--company",
                        "Acme",
                        "--readiness-receipt",
                        str(receipt),
                        "--",
                        "python3",
                        "billing_agent.py",
                    ])

    def test_rejects_command_mismatched_readiness_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                receipt = Path("readiness-receipt.json")
                write_receipt(receipt, ["python3", "different_agent.py"])

                with self.assertRaises(SystemExit):
                    run_batch([
                        "--company",
                        "Acme",
                        "--readiness-receipt",
                        str(receipt),
                        "--",
                        "python3",
                        "billing_agent.py",
                    ])


class change_dir:
    def __init__(self, path: str) -> None:
        self.path = path
        self.previous = ""

    def __enter__(self) -> None:
        self.previous = os.getcwd()
        os.chdir(self.path)

    def __exit__(self, *_exc: object) -> None:
        os.chdir(self.previous)


def run_batch(argv: list[str]) -> int:
    with contextlib.redirect_stdout(io.StringIO()):
        return founder_review_batch.main(argv)


def reviewer_csv_row(index: int) -> str:
    if index <= 10:
        role = "Founder CEO"
        evaluator_type = "founder"
        name = "Founder %03d" % index
    elif index <= 20:
        role = "Platform engineer"
        evaluator_type = "developer"
        name = "Developer %03d" % index
    else:
        role = "Customer security buyer"
        evaluator_type = "security reviewer"
        name = "Buyer %03d" % index
    return "founder-%03d,Company %03d,%s,%s,%s" % (index, index, name, role, evaluator_type)


def write_receipt(
    path: Path,
    command_parts: list[str],
    *,
    status: str = "passed",
    git_commit: str = "abc123",
) -> None:
    review_session = ".agent-capsule/review-sessions/session-test-001"
    path.write_text(
        json.dumps(
            {
                "agent_command": " ".join(command_parts),
                "agent_command_argv": command_parts,
                "company": "Acme",
                "gate": "scripts/client-readiness-check.sh",
                "generated_at": "2026-06-26T00:00:00Z",
                "git_commit": git_commit,
                "real_agent_verification": real_agent_verification(review_session),
                "real_agent_verification_summary": ".agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json",
                "receipt_type": "agent_capsule.client_readiness_receipt",
                "receipt_version": 1,
                "status": status,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def real_agent_verification(review_session: str) -> dict[str, object]:
    return {
        "summary_type": "agent_capsule.real_agent_readiness_verification",
        "summary_version": 1,
        "status": "passed",
        "review_session_id": "session-test-001",
        "review_session_dir": review_session,
        "trace_dir": f"{review_session}/traces",
        "run_id": "run_invoice_agent_001",
        "package_id": "evidence_run_invoice_agent_001",
        "agent_command": "python3 billing_agent.py",
        "ci_command": f"python3 -m agent_capsule_cli ci check --policy agent-capsule.policy.yaml --trace-dir {review_session}/traces",
        "artifacts": {
            "evidence_package": {
                "relative_path": f"{review_session}/evidence/evidence_run_invoice_agent_001.json",
                "sha256": "sha256:" + "a" * 64,
            },
            "policy_patch": {
                "relative_path": f"{review_session}/policy-patches/evidence_run_invoice_agent_001.policy-patch.yaml",
                "sha256": "sha256:" + "b" * 64,
            },
            "customer_report": {
                "relative_path": f"{review_session}/customer-reports/evidence_run_invoice_agent_001.customer-report.json",
                "sha256": "sha256:" + "c" * 64,
            },
            "enterprise_trust_record": {
                "relative_path": f"{review_session}/trust-records/evidence_run_invoice_agent_001.enterprise-trust-record.json",
                "sha256": "sha256:" + "d" * 64,
            },
            "trace_claim": {
                "relative_path": f"{review_session}/trust-records/evidence_run_invoice_agent_001.trace-claim.jwt",
                "sha256": "sha256:" + "e" * 64,
            },
            "gateway_claim": {
                "relative_path": f"{review_session}/trust-records/evidence_run_invoice_agent_001.gateway-claim.jwt",
                "sha256": "sha256:" + "f" * 64,
            },
        },
    }


if __name__ == "__main__":
    unittest.main()
