#!/usr/bin/env python3
"""Tests for the founder review scoring loop wrapper."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "score-founder-review-batch.sh"
SCORER = ROOT / "scripts" / "founder-feedback-summary.py"
WRITE_RESOLUTION = ROOT / "scripts" / "write-founder-backlog-resolution.py"

spec = importlib.util.spec_from_file_location("founder_feedback_summary", SCORER)
assert spec and spec.loader
founder_feedback_summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(founder_feedback_summary)


class FounderReviewLoopTests(unittest.TestCase):
    def test_loop_receipt_blocks_incomplete_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback" / "batch-1"
            input_dir.mkdir(parents=True)
            (input_dir / "founder-001.md").write_text(feedback_form("Company 001"), encoding="utf-8")
            loop_receipt = root / "loop-receipt.json"
            summary = root / "summary.md"
            backlog = root / "backlog.json"
            claim = root / "claim.json"
            claim.write_text('{"receipt_type":"stale"}\n', encoding="utf-8")
            json_summary = root / "summary.json"
            batch_manifest = write_batch_manifest(root, input_dir, feedback_count=25)

            result = run_loop([
                "--batch",
                "batch-1",
                "--input-dir",
                str(input_dir),
                "--artifact-root",
                str(root),
                "--batch-manifest",
                str(batch_manifest),
                "--summary-output",
                str(summary),
                "--backlog-output",
                str(backlog),
                "--claim-receipt-output",
                str(claim),
                "--loop-receipt-output",
                str(loop_receipt),
                "--json-summary-output",
                str(json_summary),
            ])

            self.assertEqual(result.returncode, 1)
            self.assertTrue(summary.exists())
            self.assertTrue(backlog.exists())
            self.assertFalse(claim.exists())
            payload = json.loads(loop_receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.founder_review_loop_receipt")
            self.assertEqual(payload["status"], "more_reviews_required")
            self.assertFalse(payload["ok_to_claim_founder_readiness"])
            self.assertEqual(payload["metrics"]["forms_found"], 1)
            self.assertIn("do not claim founder readiness", payload["next_action"])

    def test_resolved_backlog_requires_verify_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback" / "batch-1"
            input_dir.mkdir(parents=True)
            resolved_backlog = root / "resolved-backlog.json"
            resolved_backlog.write_text(
                json.dumps(
                    {
                        "backlog_type": "agent_capsule.founder_feedback_resolved_backlog",
                        "backlog_version": 1,
                        "items": [],
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )

            result = run_loop([
                "--batch",
                "batch-1",
                "--input-dir",
                str(input_dir),
                "--artifact-root",
                str(root),
                "--resolved-backlog",
                str(resolved_backlog),
            ])

            self.assertEqual(result.returncode, 2)
            self.assertIn("--verify-backlog-fixes", result.stderr)

    def test_loop_receipt_allows_verified_claimable_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback" / "batch-1"
            input_dir.mkdir(parents=True)
            for index in range(25):
                paths = write_verified_artifacts(root, session_id="session-%03d" % index)
                (input_dir / ("founder-%03d.md" % index)).write_text(
                    feedback_form("Company %03d" % index, **paths, **cohort_review_kwargs(index)),
                    encoding="utf-8",
                )
            loop_receipt = root / "loop-receipt.json"
            summary = root / "summary.md"
            backlog = root / "backlog.json"
            claim = root / "claim.json"
            json_summary = root / "summary.json"
            batch_manifest = write_batch_manifest(root, input_dir, feedback_count=25)

            result = run_loop([
                "--batch",
                "batch-1",
                "--input-dir",
                str(input_dir),
                "--artifact-root",
                str(root),
                "--batch-manifest",
                str(batch_manifest),
                "--summary-output",
                str(summary),
                "--backlog-output",
                str(backlog),
                "--claim-receipt-output",
                str(claim),
                "--loop-receipt-output",
                str(loop_receipt),
                "--json-summary-output",
                str(json_summary),
            ])

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(claim.exists())
            payload = json.loads(loop_receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "verified_founder_ready")
            self.assertTrue(payload["ok_to_claim_founder_readiness"])
            self.assertEqual(payload["metrics"]["completed_real_evaluations"], 25)
            claim_payload = json.loads(claim.read_text(encoding="utf-8"))
            self.assertEqual(claim_payload["receipt_type"], "agent_capsule.founder_readiness_claim_receipt")
            self.assertTrue(claim_payload["ok_to_claim_founder_readiness"])
            self.assertEqual(claim_payload["batch_manifest"], str(batch_manifest))
            self.assertEqual(claim_payload["batch_manifest_status"]["status"], "passed")

    def test_loop_receipt_allows_hash_verified_resolved_backlog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback" / "batch-1"
            input_dir.mkdir(parents=True)
            theme = "Security team needs SOC2 language before a customer pilot."
            for index in range(25):
                paths = write_verified_artifacts(root, session_id="session-%03d" % index)
                (input_dir / ("founder-%03d.md" % index)).write_text(
                    feedback_form(
                        "Company %03d" % index,
                        **cohort_review_kwargs(index),
                        blocker=theme,
                        **paths,
                    ),
                    encoding="utf-8",
                )
            resolved_backlog = write_resolved_backlog(root, theme, input_dir)
            loop_receipt = root / "loop-receipt.json"
            summary = root / "summary.md"
            backlog = root / "backlog.json"
            claim = root / "claim.json"
            json_summary = root / "summary.json"
            batch_manifest = write_batch_manifest(root, input_dir, feedback_count=25)

            result = run_loop([
                "--batch",
                "batch-1",
                "--input-dir",
                str(input_dir),
                "--artifact-root",
                str(root),
                "--batch-manifest",
                str(batch_manifest),
                "--summary-output",
                str(summary),
                "--backlog-output",
                str(backlog),
                "--resolved-backlog",
                str(resolved_backlog),
                "--verify-backlog-fixes",
                "--claim-receipt-output",
                str(claim),
                "--loop-receipt-output",
                str(loop_receipt),
                "--json-summary-output",
                str(json_summary),
            ])

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(claim.exists())
            payload = json.loads(loop_receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "verified_founder_ready")
            self.assertEqual(payload["open_repeated_issue_count"], 0)
            self.assertEqual(payload["resolved_repeated_issue_count"], 1)
            self.assertTrue(payload["verify_backlog_fixes"])
            self.assertEqual(payload["resolved_backlog_verification"]["issues"], [])
            summary_payload = json.loads(json_summary.read_text(encoding="utf-8"))
            self.assertEqual(summary_payload["metrics"]["repeated_issue_themes"], 1)
            self.assertEqual(summary_payload["metrics"]["resolved_repeated_issue_themes"], 1)
            self.assertEqual(summary_payload["metrics"]["repeated_unresolved_issue_themes"], 0)

    def test_write_backlog_resolution_closes_repeated_theme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback" / "batch-1"
            input_dir.mkdir(parents=True)
            theme = "Security team needs SOC2 language before a customer pilot."
            for index in range(2):
                paths = write_verified_artifacts(root, session_id="session-%03d" % index)
                (input_dir / ("founder-%03d.md" % index)).write_text(
                    feedback_form("Company %03d" % index, blocker=theme, **paths, **cohort_review_kwargs(index)),
                    encoding="utf-8",
                )
            backlog = write_fix_backlog_json(root, input_dir)
            artifact_relative = write_resolution_artifact(root, theme)
            output = root / "resolved-backlog.json"

            result = run_write_resolution([
                "--fix-backlog",
                str(backlog),
                "--theme",
                founder_feedback_summary.normalize(theme),
                "--resolution-summary",
                "Added buyer-facing SOC2 and security review language to the enterprise handoff.",
                "--verification-command",
                "python3 scripts/release-readiness-audit.py",
                "--verification-artifact-path",
                artifact_relative.as_posix(),
                "--artifact-root",
                str(root),
                "--output",
                str(output),
                "--json",
            ])

            self.assertEqual(result.returncode, 0, result.stderr)
            receipt = json.loads(result.stdout)
            self.assertEqual(receipt["receipt_type"], "agent_capsule.founder_feedback_resolved_backlog_write")
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["backlog_type"], "agent_capsule.founder_feedback_resolved_backlog")
            self.assertEqual(len(payload["items"]), 1)
            self.assertEqual(payload["items"][0]["status"], "closed")
            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                artifact_root=root,
                resolved_backlog=payload,
                verify_backlog_fixes=True,
            )
            self.assertEqual(summary["fix_backlog"], [])
            self.assertEqual(summary["resolved_backlog_verification"]["issues"], [])

    def test_write_backlog_resolution_rejects_bad_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback" / "batch-1"
            input_dir.mkdir(parents=True)
            theme = "Security team needs SOC2 language before a customer pilot."
            for index in range(2):
                paths = write_verified_artifacts(root, session_id="session-%03d" % index)
                (input_dir / ("founder-%03d.md" % index)).write_text(
                    feedback_form("Company %03d" % index, blocker=theme, **paths, **cohort_review_kwargs(index)),
                    encoding="utf-8",
                )
            backlog = write_fix_backlog_json(root, input_dir)
            artifact_relative = write_resolution_artifact(root, theme)
            bad_sidecar = root / (artifact_relative.as_posix() + ".sha256")
            bad_sidecar.write_text("sha256:%s  %s\n" % ("0" * 64, artifact_relative.name), encoding="utf-8")

            result = run_write_resolution([
                "--fix-backlog",
                str(backlog),
                "--theme",
                founder_feedback_summary.normalize(theme),
                "--resolution-summary",
                "Added buyer-facing SOC2 and security review language to the enterprise handoff.",
                "--verification-command",
                "python3 scripts/release-readiness-audit.py",
                "--verification-artifact-path",
                artifact_relative.as_posix(),
                "--artifact-root",
                str(root),
                "--output",
                str(root / "resolved-backlog.json"),
            ])

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("sidecar hash does not match", result.stderr)


def run_loop(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_write_resolution(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(WRITE_RESOLUTION), *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def feedback_form(
    company: str,
    *,
    evaluator_name: str = "Ava Patel",
    role: str = "CTO",
    evaluator_type: str = "founder",
    blocker: str = "none",
    package_path: str = ".agent-capsule/review-sessions/session/evidence/pkg.json",
    policy_patch_path: str = ".agent-capsule/review-sessions/session/policy-patches/pkg.policy-patch.yaml",
    report_path: str = ".agent-capsule/review-sessions/session/customer-reports/pkg.customer-report.json",
    trace_claim_path: str = ".agent-capsule/review-sessions/session/trust-records/pkg.trace-claim.jwt",
    gateway_claim_path: str = ".agent-capsule/review-sessions/session/trust-records/pkg.gateway-claim.jwt",
    trust_record_path: str = ".agent-capsule/review-sessions/session/trust-records/pkg.enterprise-trust-record.json",
    verification_summary_path: str = ".agent-capsule/readiness-summaries/session.real-agent-summary.json",
    package_sha: str = "sha256:" + "a" * 64,
    policy_patch_sha: str = "sha256:" + "b" * 64,
    report_sha: str = "sha256:" + "c" * 64,
    trace_claim_sha: str = "sha256:" + "d" * 64,
    gateway_claim_sha: str = "sha256:" + "e" * 64,
    trust_record_sha: str = "sha256:" + "f" * 64,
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
Real-agent verification summary path: {verification_summary_path}
Evidence package path: {package_path}
Evidence package SHA-256: {package_sha}
Policy patch path: {policy_patch_path}
Policy patch SHA-256: {policy_patch_sha}
Customer report path: {report_path}
Customer report SHA-256: {report_sha}
TRACE claim path: {trace_claim_path}
TRACE claim SHA-256: {trace_claim_sha}
Gateway claim path: {gateway_claim_path}
Gateway claim SHA-256: {gateway_claim_sha}
Enterprise trust record path: {trust_record_path}
Enterprise trust record SHA-256: {trust_record_sha}
What would block using this with a customer? {blocker}
What would make this sticky enough to use weekly? Weekly launch reviews before customer handoff.
What confused you? none
What felt production-ready enough for customer review? Local evidence with hash verification.
Would you pay for this today? pilot
Price expectation: Pilot budget
Security/procurement concern: {blocker}
Missing SDK/runtime support: none
Top 3 requested improvements: none
"""


def cohort_review_kwargs(index: int) -> dict[str, str]:
    if index < 10:
        return {
            "evaluator_name": "Founder %03d" % index,
            "role": "Founder CEO",
            "evaluator_type": "founder",
        }
    if index < 20:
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


def write_verified_artifacts(root: Path, *, session_id: str = "session") -> dict[str, str]:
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
                "review_session_dir": ".agent-capsule/review-sessions/%s" % session_id,
                "trace_dir": ".agent-capsule/review-sessions/%s/traces" % session_id,
                "run_id": "run_%s" % session_id,
                "package_id": "pkg",
                "ci_command": "python3 -m agent_capsule_cli ci check --trace-dir .agent-capsule/review-sessions/%s/traces" % session_id,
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


def write_resolved_backlog(root: Path, theme: str, input_dir: Path) -> Path:
    summary = founder_feedback_summary.score_feedback(
        founder_feedback_summary.discover_feedback(input_dir),
        artifact_root=root,
    )
    backlog_items = {
        item["theme"]: item
        for item in summary["fix_backlog"]
    }
    backlog_item = backlog_items[founder_feedback_summary.normalize(theme)]
    artifact_relative = Path(".agent-capsule/founder-feedback/resolutions/soc2-language-verification.json")
    artifact_path = root / artifact_relative
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_body = json.dumps(
        {
            "check": "soc2_language_review",
            "result": "passed",
            "theme": theme,
        },
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    artifact_path.write_bytes(artifact_body)
    digest = "sha256:%s" % hashlib.sha256(artifact_body).hexdigest()
    artifact_path.with_suffix(artifact_path.suffix + ".sha256").write_text("%s  %s\n" % (digest, artifact_path.name), encoding="utf-8")
    resolved_path = root / "resolved-backlog.json"
    resolved_path.write_text(
        json.dumps(
            {
                "backlog_type": "agent_capsule.founder_feedback_resolved_backlog",
                "backlog_version": 1,
                "items": [
                    {
                        "backlog_item_id": backlog_item["id"],
                        "theme": theme,
                        "theme_fingerprint": backlog_item["theme_fingerprint"],
                        "source_feedback_digest": backlog_item["source_feedback_digest"],
                        "status": "closed",
                        "resolution_summary": "Added buyer-facing SOC2 and security review language to the enterprise handoff.",
                        "verification_command": "python3 scripts/release-readiness-audit.py",
                        "verification_artifact_path": artifact_relative.as_posix(),
                        "verification_artifact_sha256": digest,
                    }
                ],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return resolved_path


def write_fix_backlog_json(root: Path, input_dir: Path) -> Path:
    summary = founder_feedback_summary.score_feedback(
        founder_feedback_summary.discover_feedback(input_dir),
        artifact_root=root,
    )
    backlog_path = root / "fix-backlog.json"
    backlog_path.write_text(
        json.dumps(
            {
                "backlog_type": "agent_capsule.founder_feedback_fix_backlog",
                "backlog_version": 1,
                "generated_at": "2026-06-27T00:00:00Z",
                "input_dir": input_dir.as_posix(),
                "open_repeated_issue_count": len(summary["fix_backlog"]),
                "items": summary["fix_backlog"],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return backlog_path


def write_resolution_artifact(root: Path, theme: str) -> Path:
    artifact_relative = Path(".agent-capsule/founder-feedback/resolutions/soc2-language-verification.json")
    artifact_path = root / artifact_relative
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_body = json.dumps(
        {
            "check": "soc2_language_review",
            "result": "passed",
            "theme": theme,
        },
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    artifact_path.write_bytes(artifact_body)
    digest = "sha256:%s" % hashlib.sha256(artifact_body).hexdigest()
    artifact_path.with_suffix(artifact_path.suffix + ".sha256").write_text(
        "%s  %s\n" % (digest, artifact_path.name),
        encoding="utf-8",
    )
    return artifact_relative


def write_batch_manifest(root: Path, input_dir: Path, *, feedback_count: int) -> Path:
    manifest = root / "batch-manifest.json"
    reviewers = []
    for index in range(feedback_count):
        feedback_path = input_dir / ("founder-%03d.md" % index)
        reviewers.append({
            "slot": "founder-%03d" % index,
            "company": "Company %03d" % index,
            "evaluator_name": cohort_review_kwargs(index)["evaluator_name"],
            "role": cohort_review_kwargs(index)["role"],
            "evaluator_type": cohort_review_kwargs(index)["evaluator_type"],
            "feedback": feedback_path.as_posix(),
        })
    manifest.write_text(
        json.dumps(
            {
                "batch": "batch-1",
                "send_status": "ready_to_send",
                "reviewer_count": 25,
                "readiness_receipt_status": "passed",
                "readiness_receipt_git_commit": "abc123",
                "cohort_quality": {
                    "status": "passed",
                    "metrics": {
                        "unique_slots": 25,
                        "named_reviewers": 25,
                        "unique_evaluators": 25,
                        "unique_companies": 25,
                        "founder_operator_reviewers": 10,
                        "technical_builder_reviewers": 10,
                        "buyer_security_reviewers": 5,
                    },
                    "thresholds": {
                        "unique_slots": 25,
                        "named_reviewers": 25,
                        "unique_evaluators": 25,
                        "unique_companies": 20,
                        "founder_operator_reviewers": 8,
                        "technical_builder_reviewers": 8,
                        "buyer_security_reviewers": 3,
                    },
                    "issues": [],
                },
                "reviewers": reviewers,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return manifest


if __name__ == "__main__":
    unittest.main()
