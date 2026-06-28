#!/usr/bin/env python3
"""Tests for safe founder review return intake."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_SCRIPT = ROOT / "scripts" / "package-founder-review-return.py"
INTAKE_SCRIPT = ROOT / "scripts" / "intake-founder-review-return.py"
SCORER_SCRIPT = ROOT / "scripts" / "founder-feedback-summary.py"


def load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


founder_review_return_package = load_script("founder_review_return_package_for_intake_tests", PACKAGE_SCRIPT)
founder_review_return_intake = load_script("founder_review_return_intake", INTAKE_SCRIPT)
founder_feedback_summary = load_script("founder_feedback_summary_for_intake_tests", SCORER_SCRIPT)


class FounderReviewReturnIntakeTests(unittest.TestCase):
    def test_full_intake_lifecycle_scores_claimable_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receiver = root / "receiver"
            receiver.mkdir()
            write_batch_manifest(receiver, count=25)

            for index in range(1, 26):
                company = "Company %03d" % index
                reviewer = cohort_review_kwargs(index)
                slot = "founder-%03d" % index
                sender = root / ("sender-%03d" % index)
                sender.mkdir()
                paths = write_verified_artifacts(sender, session_id="session-%03d" % index)
                feedback = sender / "feedback.md"
                feedback.write_text(feedback_form(company, **reviewer, **paths), encoding="utf-8")
                package = run_package([
                    "--feedback-form",
                    str(feedback),
                    "--artifact-root",
                    str(sender),
                    "--output-dir",
                    str(sender / "returns"),
                    "--json",
                ])
                with change_dir(receiver):
                    receipt = run_intake([
                        "--return-zip",
                        str(package["zip_path"]),
                        "--batch",
                        "batch-1",
                        "--slot",
                        slot,
                        "--artifact-root",
                        ".",
                        "--json",
                    ])
                self.assertEqual(receipt["status"], "intaked_verified_return")

            summary = root / "summary.md"
            backlog = root / "backlog.json"
            claim = root / "claim.json"
            loop = root / "loop.json"
            json_summary = root / "summary.json"
            result = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "score-founder-review-batch.sh"),
                    "--batch",
                    "batch-1",
                    "--input-dir",
                    str(receiver / ".agent-capsule/founder-feedback/batch-1"),
                    "--artifact-root",
                    str(receiver),
                    "--summary-output",
                    str(summary),
                    "--backlog-output",
                    str(backlog),
                    "--claim-receipt-output",
                    str(claim),
                    "--loop-receipt-output",
                    str(loop),
                    "--json-summary-output",
                    str(json_summary),
                ],
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(claim.exists())
            claim_payload = json.loads(claim.read_text(encoding="utf-8"))
            self.assertEqual(claim_payload["receipt_type"], "agent_capsule.founder_readiness_claim_receipt")
            self.assertTrue(claim_payload["ok_to_claim_founder_readiness"])
            self.assertEqual(claim_payload["metrics"]["completed_real_evaluations"], 25)
            self.assertEqual(claim_payload["metrics"]["repeated_unresolved_issue_themes"], 0)
            loop_payload = json.loads(loop.read_text(encoding="utf-8"))
            self.assertEqual(loop_payload["status"], "verified_founder_ready")

    def test_intakes_verified_return_into_batch_feedback_and_artifact_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender = root / "sender"
            receiver = root / "receiver"
            sender.mkdir()
            receiver.mkdir()
            paths = write_verified_artifacts(sender)
            feedback = sender / "feedback.md"
            feedback.write_text(feedback_form("FounderCo", **paths), encoding="utf-8")
            package = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(sender),
                "--output-dir",
                str(sender / "returns"),
                "--json",
            ])
            write_batch_manifest(receiver)

            with change_dir(receiver):
                receipt = run_intake([
                    "--return-zip",
                    str(package["zip_path"]),
                    "--batch",
                    "batch-1",
                    "--artifact-root",
                    ".",
                    "--json",
                ])

            self.assertEqual(receipt["receipt_type"], "agent_capsule.founder_review_return_intake_receipt")
            self.assertEqual(receipt["status"], "intaked_verified_return")
            self.assertEqual(receipt["feedback_match"], "batch_manifest")
            feedback_path = receiver / ".agent-capsule/founder-feedback/batch-1/founder-001.md"
            self.assertTrue(feedback_path.exists())
            self.assertTrue((receiver / paths["package_path"]).exists())
            self.assertTrue((receiver / (paths["package_path"] + ".sha256")).exists())
            self.assertTrue((receiver / ".agent-capsule/founder-review-intake").exists())

            summary = founder_feedback_summary.score_feedback(
                [feedback_path],
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=receiver,
            )
            review = summary["reviews"][0]
            self.assertTrue(review["artifact_hashes_verified"])
            self.assertTrue(review["real_agent_verification_summary_bound"])

    def test_rejects_return_zip_with_signed_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "bad-return.zip"
            manifest = {
                "return_type": "agent_capsule.founder_review_return_packet",
                "return_version": 1,
                "ok_to_score": True,
                "included_files": ["feedback-form.md"],
                "safety": {
                    "raw_payload_sidecars_included": False,
                    "logs_included": False,
                },
            }
            with zipfile.ZipFile(zip_path, "w") as archive:
                archive.writestr("return/feedback-form.md", "opened http://127.0.0.1:3022?bridge=x&jwt=secret\n")
                archive.writestr("return/RETURN_MANIFEST.json", json.dumps(manifest))

            with self.assertRaises(SystemExit):
                run_intake(["--return-zip", str(zip_path), "--json"])

    def test_rejects_return_zip_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "bad-return.zip"
            manifest = {
                "return_type": "agent_capsule.founder_review_return_packet",
                "return_version": 1,
                "ok_to_score": True,
                "included_files": ["feedback-form.md"],
                "safety": {
                    "raw_payload_sidecars_included": False,
                    "logs_included": False,
                },
            }
            with zipfile.ZipFile(zip_path, "w") as archive:
                archive.writestr("return/../feedback-form.md", "safe\n")
                archive.writestr("return/RETURN_MANIFEST.json", json.dumps(manifest))

            with self.assertRaises(SystemExit):
                run_intake(["--return-zip", str(zip_path), "--json"])

    def test_rejects_return_zip_with_tampered_file_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender = root / "sender"
            sender.mkdir()
            paths = write_verified_artifacts(sender)
            feedback = sender / "feedback.md"
            feedback.write_text(feedback_form("FounderCo", **paths), encoding="utf-8")
            package = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(sender),
                "--output-dir",
                str(sender / "returns"),
                "--json",
            ])
            tampered_zip = rewrite_zip_entry(
                Path(str(package["zip_path"])),
                root / "tampered-return.zip",
                "feedback-form.md",
                lambda data: data + b"\nWhat confused you? altered after packaging\n",
            )

            with self.assertRaisesRegex(SystemExit, "file_sha256 mismatch"):
                run_intake(["--return-zip", str(tampered_zip), "--json"])

    def test_rejects_return_zip_manifest_company_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender = root / "sender"
            sender.mkdir()
            paths = write_verified_artifacts(sender)
            feedback = sender / "feedback.md"
            feedback.write_text(feedback_form("FounderCo", **paths), encoding="utf-8")
            package = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(sender),
                "--output-dir",
                str(sender / "returns"),
                "--json",
            ])

            def rewrite_manifest(data: bytes) -> bytes:
                payload = json.loads(data.decode("utf-8"))
                payload["company"] = "OtherCo"
                return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")

            tampered_zip = rewrite_zip_entry(
                Path(str(package["zip_path"])),
                root / "mismatched-return.zip",
                "RETURN_MANIFEST.json",
                rewrite_manifest,
            )

            with self.assertRaisesRegex(SystemExit, "company does not match"):
                run_intake(["--return-zip", str(tampered_zip), "--json"])

    def test_rejects_return_that_is_not_in_batch_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender = root / "sender"
            receiver = root / "receiver"
            sender.mkdir()
            receiver.mkdir()
            paths = write_verified_artifacts(sender)
            feedback = sender / "feedback.md"
            feedback.write_text(feedback_form("OtherCo", evaluator_name="Ava Patel", **paths), encoding="utf-8")
            package = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(sender),
                "--output-dir",
                str(sender / "returns"),
                "--json",
            ])
            write_batch_manifest(receiver)

            with change_dir(receiver):
                with self.assertRaisesRegex(SystemExit, "No reviewer entry matched return manifest"):
                    run_intake([
                        "--return-zip",
                        str(package["zip_path"]),
                        "--batch",
                        "batch-1",
                        "--artifact-root",
                        ".",
                        "--json",
                    ])

    def test_requires_slot_for_ambiguous_batch_manifest_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender = root / "sender"
            receiver = root / "receiver"
            sender.mkdir()
            receiver.mkdir()
            paths = write_verified_artifacts(sender)
            feedback = sender / "feedback.md"
            feedback.write_text(feedback_form("FounderCo", evaluator_name="Ava Patel", **paths), encoding="utf-8")
            package = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(sender),
                "--output-dir",
                str(sender / "returns"),
                "--json",
            ])
            write_batch_manifest(receiver, count=2, duplicate_company=True, include_evaluator_names=False)

            with change_dir(receiver):
                with self.assertRaisesRegex(SystemExit, "Multiple reviewer entries matched return manifest"):
                    run_intake([
                        "--return-zip",
                        str(package["zip_path"]),
                        "--batch",
                        "batch-1",
                        "--artifact-root",
                        ".",
                        "--json",
                    ])
                receipt = run_intake([
                    "--return-zip",
                    str(package["zip_path"]),
                    "--batch",
                    "batch-1",
                    "--slot",
                    "founder-001",
                    "--artifact-root",
                    ".",
                    "--json",
                ])

            self.assertEqual(receipt["feedback_match"], "batch_manifest")
            self.assertTrue((receiver / ".agent-capsule/founder-feedback/batch-1/founder-001.md").exists())


class change_dir:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.previous = ""

    def __enter__(self) -> None:
        self.previous = os.getcwd()
        os.chdir(self.path)

    def __exit__(self, *_exc: object) -> None:
        os.chdir(self.previous)


def run_package(argv: list[str]) -> dict[str, object]:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        founder_review_return_package.main(argv)
    return json.loads(output.getvalue())


def run_intake(argv: list[str]) -> dict[str, object]:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        founder_review_return_intake.main(argv)
    text = output.getvalue().strip()
    return json.loads(text) if text.startswith("{") else {}


def rewrite_zip_entry(source_zip: Path, output_zip: Path, suffix: str, rewrite) -> Path:
    matched = False
    with zipfile.ZipFile(source_zip) as source, zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as output:
        for info in source.infolist():
            data = source.read(info.filename)
            if info.filename.endswith("/" + suffix):
                data = rewrite(data)
                matched = True
            output.writestr(info.filename, data)
    if not matched:
        raise AssertionError("no zip entry ended with %s" % suffix)
    return output_zip


def write_batch_manifest(
    root: Path,
    count: int = 1,
    *,
    duplicate_company: bool = False,
    include_evaluator_names: bool = True,
) -> None:
    manifest = root / ".agent-capsule/founder-review-batches/batch-1/manifest.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    reviewers = []
    for index in range(1, count + 1):
        slot = "founder-%03d" % index
        company = "FounderCo" if count == 1 or duplicate_company else "Company %03d" % index
        handoff = root / ".agent-capsule/handoffs/batch-1" / slot / "handoff.md"
        checklist = root / ".agent-capsule/handoffs/batch-1" / slot / "ENTERPRISE_REVIEW_CHECKLIST.md"
        feedback = root / ".agent-capsule/founder-feedback/batch-1" / ("%s.md" % slot)
        handoff.parent.mkdir(parents=True, exist_ok=True)
        feedback.parent.mkdir(parents=True, exist_ok=True)
        handoff.write_text("safe handoff\n", encoding="utf-8")
        checklist.write_text("safe checklist\n", encoding="utf-8")
        feedback.write_text("# Founder Evaluation Feedback\n\nCompany: %s\n" % company, encoding="utf-8")
        reviewers.append({
            "slot": slot,
            "company": company,
            "evaluator_name": (
                ("Ava Patel" if count == 1 else cohort_review_kwargs(index)["evaluator_name"])
                if include_evaluator_names
                else ""
            ),
            "handoff": handoff.relative_to(root).as_posix(),
            "enterprise_checklist": checklist.relative_to(root).as_posix(),
            "feedback": feedback.relative_to(root).as_posix(),
        })
    cohort_quality = {
        "status": "passed" if count >= 25 and not duplicate_company and include_evaluator_names else "failed",
        "reviewer_count": count,
        "unique_evaluators": count if include_evaluator_names else 0,
        "unique_companies": 1 if duplicate_company else count,
        "founder_operator_reviewers": min(count, 10),
        "technical_builder_reviewers": max(min(count - 10, 10), 0),
        "buyer_security_reviewers": max(count - 20, 0),
    }
    manifest.write_text(
        json.dumps(
            {
                "batch": "batch-1",
                "send_status": "ready_to_send",
                "readiness_receipt_status": "passed",
                "readiness_receipt_git_commit": "abc123",
                "cohort_quality": cohort_quality,
                "reviewer_count": count,
                "reviewers": reviewers,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def feedback_form(
    company: str,
    *,
    evaluator_name: str = "Ava Patel",
    role: str = "CTO",
    evaluator_type: str = "founder",
    **paths: str,
) -> str:
    return f"""# Founder Evaluation Feedback

Evaluation date: 2026-06-27
Evaluator name: {evaluator_name}
Company: {company}
Role: {role}
Evaluator type: {evaluator_type}
Agent/runtime tested: Python billing agent
Command used after --: python3 billing_agent.py
Time from checkout to review console: 8 minutes
Did the first screen show your real agent? yes
Did the private review link open on your real run without Agent Capsule team help? yes
Did anything feel canned or disconnected from your real agent? no
Could you explain where data went after 5 minutes? yes
Could you identify a policy change to make? yes
Could you generate and verify customer evidence? yes
Real-agent verification summary path: {paths["verification_summary_path"]}
Evidence package path: {paths["package_path"]}
Evidence package SHA-256: {paths["package_sha"]}
Policy patch path: {paths["policy_patch_path"]}
Policy patch SHA-256: {paths["policy_patch_sha"]}
Customer report path: {paths["report_path"]}
Customer report SHA-256: {paths["report_sha"]}
TRACE claim path: {paths["trace_claim_path"]}
TRACE claim SHA-256: {paths["trace_claim_sha"]}
Gateway claim path: {paths["gateway_claim_path"]}
Gateway claim SHA-256: {paths["gateway_claim_sha"]}
Enterprise trust record path: {paths["trust_record_path"]}
Enterprise trust record SHA-256: {paths["trust_record_sha"]}
What would block using this with a customer? none
What would make this sticky enough to use weekly? Weekly customer launch reviews.
What confused you? none
What felt production-ready enough for customer review? Local evidence with hash verification.
Would you pay for this today? pilot
Price expectation: Pilot budget
Security/procurement concern: none
Missing SDK/runtime support: none
Top 3 requested improvements: none
"""


def cohort_review_kwargs(index: int) -> dict[str, str]:
    if index <= 10:
        return {
            "evaluator_name": "Founder %03d" % index,
            "role": "Founder CEO",
            "evaluator_type": "founder",
        }
    if index <= 20:
        return {
            "evaluator_name": "Developer %03d" % index,
            "role": "Platform engineer",
            "evaluator_type": "developer",
        }
    return {
        "evaluator_name": "Buyer %03d" % index,
        "role": "Customer security buyer",
        "evaluator_type": "security reviewer",
    }


def write_verified_artifacts(root: Path, session_id: str = "session") -> dict[str, str]:
    session = Path(".agent-capsule/review-sessions") / session_id
    artifacts = {
        "package_path": session / "evidence" / "pkg.json",
        "policy_patch_path": session / "policy-patches" / "pkg.policy-patch.yaml",
        "report_path": session / "customer-reports" / "pkg.customer-report.json",
        "trace_claim_path": session / "trust-records" / "pkg.trace-claim.jwt",
        "gateway_claim_path": session / "trust-records" / "pkg.gateway-claim.jwt",
        "trust_record_path": session / "trust-records" / "pkg.enterprise-trust-record.json",
    }
    payloads = {
        "package_path": b'{"kind":"evidence"}',
        "policy_patch_path": b"version: 1\n",
        "report_path": b'{"kind":"customer-report"}',
        "trace_claim_path": b"trace.jwt",
        "gateway_claim_path": b"gateway.jwt",
        "trust_record_path": b'{"kind":"trust-record"}',
    }
    result: dict[str, str] = {}
    sha_keys = {
        "package_path": "package_sha",
        "policy_patch_path": "policy_patch_sha",
        "report_path": "report_sha",
        "trace_claim_path": "trace_claim_sha",
        "gateway_claim_path": "gateway_claim_sha",
        "trust_record_path": "trust_record_sha",
    }
    for key, relative in artifacts.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = payloads[key]
        path.write_bytes(payload)
        digest = "sha256:%s" % hashlib.sha256(payload).hexdigest()
        path.with_suffix(path.suffix + ".sha256").write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
        result[key] = relative.as_posix()
        result[sha_keys[key]] = digest
    summary_relative = Path(".agent-capsule/readiness-summaries") / ("%s.real-agent-summary.json" % session_id)
    summary_path = root / summary_relative
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(
        json.dumps(
            {
                "summary_type": "agent_capsule.real_agent_readiness_verification",
                "summary_version": 1,
                "status": "passed",
                "review_session_id": session_id,
                "review_session_dir": session.as_posix(),
                "trace_dir": (session / "traces").as_posix(),
                "run_id": "run_%s" % session_id.replace("-", "_"),
                "package_id": "pkg",
                "ci_command": "python3 -m agent_capsule_cli ci check --trace-dir .agent-capsule/review-sessions/session/traces",
                "artifacts": {
                    "evidence_package": {"relative_path": result["package_path"], "sha256": result["package_sha"]},
                    "policy_patch": {"relative_path": result["policy_patch_path"], "sha256": result["policy_patch_sha"]},
                    "customer_report": {"relative_path": result["report_path"], "sha256": result["report_sha"]},
                    "trace_claim": {"relative_path": result["trace_claim_path"], "sha256": result["trace_claim_sha"]},
                    "gateway_claim": {"relative_path": result["gateway_claim_path"], "sha256": result["gateway_claim_sha"]},
                    "enterprise_trust_record": {"relative_path": result["trust_record_path"], "sha256": result["trust_record_sha"]},
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    result["verification_summary_path"] = summary_relative.as_posix()
    return result


if __name__ == "__main__":
    unittest.main()
