#!/usr/bin/env python3
"""Tests for founder review batch status reporting."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "founder-review-status.py"


class FounderReviewStatusTests(unittest.TestCase):
    def test_reports_awaiting_first_returns_for_blank_batch(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_batch(root, returned_countable=0, returned_not_countable=0)

            result = run_status(root, ["--batch", "yc-batch", "--json"])

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["receipt_type"], "agent_capsule.founder_review_status")
        self.assertEqual(payload["status"], "awaiting_first_returns")
        self.assertEqual(payload["batch_sendability"]["status"], "sendable")
        self.assertEqual(payload["reviewer_count"], 25)
        self.assertEqual(payload["returned_feedback_count"], 0)
        self.assertEqual(payload["return_intake"]["verified_return_count"], 0)
        self.assertEqual(payload["status_counts"]["awaiting_return"], 25)
        self.assertEqual(payload["cohort_progress"]["status"], "incomplete")
        self.assertEqual(payload["cohort_progress"]["remaining"]["unique_evaluators"], 25)
        self.assertEqual(payload["cohort_progress"]["remaining"]["technical_builder_reviewers"], 8)
        self.assertIn("Target remaining qualified returns to satisfy cohort mix", " ".join(payload["next_actions"]))
        self.assertIn("operational tracker", payload["not_a_claim"][0])

    def test_reports_missing_and_non_countable_reviewers(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_batch(root, returned_countable=1, returned_not_countable=1)
            markdown = root / "status.md"
            receipt = root / "status-receipt.json"

            result = run_status(
                root,
                [
                    "--batch",
                    "yc-batch",
                    "--output",
                    str(markdown),
                    "--receipt-output",
                    str(receipt),
                    "--json",
                ],
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["status"], "more_reviews_required")
            self.assertEqual(payload["verification_mode"], "forms_only_unverified_artifacts")
            self.assertEqual(payload["returned_feedback_count"], 2)
            self.assertEqual(payload["return_intake"]["verified_return_count"], 0)
            self.assertIn("Run scripts/intake-founder-review-return.py", " ".join(payload["next_actions"]))
            self.assertEqual(payload["metrics"]["completed_real_evaluations"], 1)
            self.assertEqual(payload["returned_real_agent_forms_unverified"], 1)
            self.assertEqual(payload["verified_countable_real_evaluations"], 0)
            self.assertEqual(payload["cohort_progress"]["status"], "incomplete")
            self.assertEqual(payload["cohort_progress"]["verification_mode"], "forms_only_unverified_artifacts")
            self.assertEqual(payload["cohort_progress"]["metrics"]["founder_operator_reviewers"], 1)
            self.assertEqual(payload["cohort_progress"]["remaining"]["technical_builder_reviewers"], 8)
            self.assertEqual(payload["cohort_progress"]["remaining"]["buyer_security_reviewers"], 3)
            self.assertEqual(payload["status_counts"]["returned_real_agent_form_unverified"], 1)
            self.assertEqual(payload["status_counts"]["returned_not_countable"], 1)
            self.assertEqual(payload["status_counts"]["awaiting_return"], 23)
            self.assertTrue(markdown.exists())
            self.assertTrue(receipt.exists())
            self.assertIn("## Cohort Progress", markdown.read_text(encoding="utf-8"))
            self.assertIn("Returned real-agent forms, artifacts unverified", markdown.read_text(encoding="utf-8"))
            self.assertIn("Verified intake receipts: `0`", markdown.read_text(encoding="utf-8"))
            self.assertIn("technical_builder_reviewers", markdown.read_text(encoding="utf-8"))
            self.assertIn("Strict scoring command: bash scripts/score-founder-review-batch.sh --batch yc-batch", markdown.read_text(encoding="utf-8"))
            saved = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(saved["status"], "more_reviews_required")

    def test_binds_batch_send_receipt_to_reviewer_status(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_batch(root, returned_countable=0, returned_not_countable=0)
            send_receipt = write_send_receipt(root)
            markdown = root / "status.md"

            result = run_status(
                root,
                [
                    "--batch",
                    "yc-batch",
                    "--send-receipt",
                    str(send_receipt),
                    "--output",
                    str(markdown),
                    "--json",
                ],
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["send_receipt"]["status"], "loaded")
            self.assertEqual(payload["send_receipt"]["reviewer_send_plan_count"], 25)
            self.assertEqual(payload["send_receipt"]["return_contract"][0]["review_type"], "evidence_only")
            self.assertEqual(payload["send_receipt"]["return_contract"][1]["review_type"], "scored_founder_customer_feedback")
            self.assertEqual(payload["reviewer_status"][0]["send_plan_status"], "planned")
            self.assertEqual(payload["reviewer_status"][0]["send_zip"], ".agent-capsule/founder-review-exports/founder-001.zip")
            self.assertIn("evidence-only: generated .customer-return.zip", payload["reviewer_status"][0]["expected_return"])
            text = markdown.read_text(encoding="utf-8")
            self.assertIn("## Send Receipt", text)
            self.assertIn("evidence_only", text)
            self.assertIn(".agent-capsule/founder-review-exports/founder-001.zip", text)

    def test_attaches_verified_intake_receipt_to_matching_reviewer(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_batch(root, returned_countable=1, returned_not_countable=0)
            write_intake_receipt(root, "founder-001")
            markdown = root / "status.md"

            result = run_status(root, ["--batch", "yc-batch", "--output", str(markdown), "--json"])

            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["return_intake"]["receipt_count"], 1)
            self.assertEqual(payload["return_intake"]["verified_return_count"], 1)
            self.assertEqual(payload["reviewer_status"][0]["intake_status"], "intaked_verified_return")
            self.assertTrue(payload["reviewer_status"][0]["intake_receipt"].endswith("INTAKE_RECEIPT.json"))
            self.assertNotIn("Run scripts/intake-founder-review-return.py", " ".join(payload["next_actions"]))
            text = markdown.read_text(encoding="utf-8")
            self.assertIn("Verified intake receipts: `1`", text)
            self.assertIn("intaked_verified_return", text)

    def test_reports_draft_or_failed_cohort_batch_as_not_sendable(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_batch(
                root,
                returned_countable=0,
                returned_not_countable=0,
                send_status="draft_missing_readiness_receipt",
                cohort_status="failed",
            )

            result = run_status(root, ["--batch", "yc-batch", "--json"])

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "batch_not_sendable")
        self.assertEqual(payload["batch_sendability"]["status"], "not_sendable")
        self.assertIn("send_status is draft_missing_readiness_receipt", " ".join(payload["batch_sendability"]["issues"]))
        self.assertIn("cohort_quality status is failed", " ".join(payload["batch_sendability"]["issues"]))
        self.assertEqual(
            payload["next_actions"][0],
            "Regenerate this batch with a passed readiness receipt and passing cohort_quality before sending or scoring external reviews.",
        )


def run_status(cwd: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["python3", str(SCRIPT), *args],
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def write_batch(
    root: Path,
    *,
    returned_countable: int,
    returned_not_countable: int,
    send_status: str = "ready_to_send",
    cohort_status: str = "passed",
) -> None:
    batch_dir = root / ".agent-capsule" / "founder-review-batches" / "yc-batch"
    feedback_dir = root / ".agent-capsule" / "founder-feedback" / "yc-batch"
    batch_dir.mkdir(parents=True)
    feedback_dir.mkdir(parents=True)
    reviewers = []
    for index in range(1, 26):
        slot = "founder-%03d" % index
        feedback_path = ".agent-capsule/founder-feedback/yc-batch/%s.md" % slot
        reviewers.append({
            "slot": slot,
            "company": "Company %03d" % index,
            "handoff": ".agent-capsule/handoffs/yc-batch/%s/handoff.md" % slot,
            "enterprise_checklist": ".agent-capsule/handoffs/yc-batch/%s/ENTERPRISE_REVIEW_CHECKLIST.md" % slot,
            "feedback": feedback_path,
        })
        path = root / feedback_path
        if index <= returned_countable:
            path.write_text(feedback_form(index, real_agent="yes"), encoding="utf-8")
        elif index <= returned_countable + returned_not_countable:
            path.write_text(feedback_form(index, real_agent="no"), encoding="utf-8")
        else:
            path.write_text(blank_feedback_form(index), encoding="utf-8")
    (batch_dir / "manifest.json").write_text(
        json.dumps(
            {
                "batch": "yc-batch",
                "command": "python3 billing_agent.py",
                "send_status": send_status,
                "reviewer_count": 25,
                "cohort_quality": cohort_quality(cohort_status),
                "reviewers": reviewers,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def cohort_quality(status: str) -> dict[str, object]:
    metrics = {
        "named_reviewers": 25,
        "unique_slots": 25,
        "unique_evaluators": 25,
        "unique_companies": 25,
        "founder_operator_reviewers": 25,
        "technical_builder_reviewers": 0 if status == "failed" else 8,
        "buyer_security_reviewers": 0 if status == "failed" else 3,
    }
    thresholds = {
        "named_reviewers": 25,
        "unique_slots": 25,
        "unique_evaluators": 25,
        "unique_companies": 20,
        "founder_operator_reviewers": 8,
        "technical_builder_reviewers": 8,
        "buyer_security_reviewers": 3,
    }
    return {
        "status": status,
        "metrics": metrics,
        "thresholds": thresholds,
        "gates": {key: int(metrics[key]) >= threshold for key, threshold in thresholds.items()},
        "issues": [] if status == "passed" else ["technical_builder_reviewers=0 below required 8"],
    }


def write_intake_receipt(root: Path, slot: str) -> None:
    receipt = root / ".agent-capsule/founder-review-intake/20260627T120000Z-company-001-session/INTAKE_RECEIPT.json"
    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_text(
        json.dumps(
            {
                "receipt_type": "agent_capsule.founder_review_return_intake_receipt",
                "receipt_version": 1,
                "generated_at": "2026-06-27T12:00:00Z",
                "status": "intaked_verified_return",
                "batch": "yc-batch",
                "return_zip": ".agent-capsule/founder-review-returns/company-001.zip",
                "company": "Company 001",
                "evaluator_name": "Founder 001",
                "review_session_id": "session-001",
                "feedback_form": ".agent-capsule/founder-feedback/yc-batch/%s.md" % slot,
                "artifact_files_verified": True,
                "real_agent_verification_summary_bound": True,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def write_send_receipt(root: Path) -> Path:
    receipt = root / ".agent-capsule/founder-review-send-receipts/batch-send-receipt.json"
    receipt.parent.mkdir(parents=True, exist_ok=True)
    reviewer_send_plan = []
    for index in range(1, 26):
        slot = "founder-%03d" % index
        reviewer_send_plan.append({
            "slot": slot,
            "company": "Company %03d" % index,
            "evaluator_name": "Founder %03d" % index,
            "reviewer_type": "founder",
            "zip_path": ".agent-capsule/founder-review-exports/%s.zip" % slot,
            "send_message": "Send only %s.zip and open START_HERE.md first." % slot,
            "expected_return": [
                "evidence-only: generated .customer-return.zip",
                "evidence-only: generated .customer-return.zip .sha256 sidecar",
                "scored feedback: generated review return zip",
                "scored feedback: generated review return zip .sha256 sidecar",
            ],
        })
    receipt.write_text(
        json.dumps(
            {
                "receipt_type": "agent_capsule.founder_review_batch_send_receipt",
                "receipt_version": 1,
                "status": "ready_to_send",
                "send_status": "ready_to_send_reviewer_zip_exports_created",
                "batch": "yc-batch",
                "reviewer_send_plan": reviewer_send_plan,
                "return_contract": [
                    {
                        "review_type": "evidence_only",
                        "expected_files": [
                            "generated .customer-return.zip",
                            "generated .customer-return.zip .sha256 sidecar",
                        ],
                        "operator_action": "run verify-customer-return-package.py, then store customer-safe evidence; do not score it as founder feedback",
                    },
                    {
                        "review_type": "scored_founder_customer_feedback",
                        "expected_files": [
                            "generated review return zip",
                            "generated review return zip .sha256 sidecar",
                        ],
                        "operator_action": "run intake, status, and strict scoring before counting it",
                    },
                ],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return receipt


def blank_feedback_form(index: int) -> str:
    return """# Founder Evaluation Feedback

Evaluation date:
Evaluator name: Founder {index:03d}
Company: Company {index:03d}
Role: CTO
Evaluator type: founder
Agent/runtime tested:
Command used after --: python3 billing_agent.py
Time from checkout to review console:
Did the first screen show your real agent? yes/no
Did the private review link open on your real run without Agent Capsule team help? yes/no
Did anything feel canned or disconnected from your real agent? yes/no
Could you explain where data went after 5 minutes? yes/no
Could you identify a policy change to make? yes/no
Could you generate and verify customer evidence? yes/no
Real-agent verification summary path:
Evidence package path:
Evidence package SHA-256:
Policy patch path:
Policy patch SHA-256:
Customer report path:
Customer report SHA-256:
TRACE claim path:
TRACE claim SHA-256:
Gateway claim path:
Gateway claim SHA-256:
Enterprise trust record path:
Enterprise trust record SHA-256:
What would block using this with a customer?
What would make this sticky enough to use weekly?
What confused you?
What felt production-ready enough for customer review?
Would you pay for this today? no / pilot / yes
Price expectation:
Security/procurement concern:
Missing SDK/runtime support:
Top 3 requested improvements:
""".format(index=index)


def feedback_form(index: int, *, real_agent: str) -> str:
    return """# Founder Evaluation Feedback

Evaluation date: 2026-06-27
Evaluator name: Founder {index:03d}
Company: Company {index:03d}
Role: CTO
Evaluator type: founder
Agent/runtime tested: Python invoice-agent
Command used after --: python3 billing_agent.py
Time from checkout to review console: 12 minutes
Did the first screen show your real agent? {real_agent}
Did the private review link open on your real run without Agent Capsule team help? yes
Did anything feel canned or disconnected from your real agent? no
Could you explain where data went after 5 minutes? yes
Could you identify a policy change to make? yes
Could you generate and verify customer evidence? no
Real-agent verification summary path:
Evidence package path:
Evidence package SHA-256:
Policy patch path:
Policy patch SHA-256:
Customer report path:
Customer report SHA-256:
TRACE claim path:
TRACE claim SHA-256:
Gateway claim path:
Gateway claim SHA-256:
Enterprise trust record path:
Enterprise trust record SHA-256:
What would block using this with a customer? Need procurement wording {index}.
What would make this sticky enough to use weekly? Weekly customer proof reviews {index}.
What confused you? Nothing major {index}.
What felt production-ready enough for customer review? Hash-bound evidence and local payload privacy.
Would you pay for this today? pilot
Price expectation: Team plan.
Security/procurement concern: Need SOC2 mapping {index}.
Missing SDK/runtime support: none
Top 3 requested improvements: Better reviewer status tracker {index}.
""".format(index=index, real_agent=real_agent)


if __name__ == "__main__":
    unittest.main()
