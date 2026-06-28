#!/usr/bin/env python3
"""Tests for founder feedback scoring gates."""

from __future__ import annotations

import importlib.util
import hashlib
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "founder-feedback-summary.py"

spec = importlib.util.spec_from_file_location("founder_feedback_summary", SCRIPT)
assert spec and spec.loader
founder_feedback_summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(founder_feedback_summary)


SHA_A = "sha256:" + ("a" * 64)
SHA_B = "sha256:" + ("b" * 64)
SHA_C = "sha256:" + ("c" * 64)
SHA_D = "sha256:" + ("d" * 64)
SHA_E = "sha256:" + ("e" * 64)
SHA_F = "sha256:" + ("f" * 64)


def feedback_form(
    company: str,
    *,
    command: str = "python3 billing_agent.py",
    real_agent: str = "yes",
    unassisted: str = "yes",
    demo: str = "no",
    evidence: str = "yes",
    policy: str = "yes",
    pay: str = "pilot",
    sticky: str = "Weekly launch reviews before customer handoff.",
    package_path: str = ".agent-capsule/review-sessions/session/evidence/pkg.json",
    policy_patch_path: str = ".agent-capsule/review-sessions/session/policy-patches/pkg.policy-patch.yaml",
    report_path: str = ".agent-capsule/review-sessions/session/customer-reports/pkg.customer-report.json",
    trace_claim_path: str = ".agent-capsule/review-sessions/session/trust-records/pkg.trace-claim.jwt",
    gateway_claim_path: str = ".agent-capsule/review-sessions/session/trust-records/pkg.gateway-claim.jwt",
    trust_record_path: str = ".agent-capsule/review-sessions/session/trust-records/pkg.enterprise-trust-record.json",
    verification_summary_path: str = ".agent-capsule/readiness-summaries/session.real-agent-summary.json",
    package_sha: str = SHA_A,
    policy_patch_sha: str = SHA_C,
    report_sha: str = SHA_B,
    trace_claim_sha: str = SHA_E,
    gateway_claim_sha: str = SHA_F,
    trust_record_sha: str = SHA_D,
    evaluator_name: str = "Ava Patel",
    evaluator_type: str = "founder",
    role: str = "CTO",
    blocker: str = "none",
    confused: str = "none",
    missing_sdk: str = "none",
    improvements: str = "none",
) -> str:
    return f"""# Founder Evaluation Feedback

Evaluation date: 2026-06-26
Evaluator name: {evaluator_name}
Company: {company}
Role: {role}
Evaluator type: {evaluator_type}
Agent/runtime tested: Python billing agent
Command used after --: {command}
Time from checkout to review console: 8 minutes
Did the first screen show your real agent? {real_agent}
Did the private review link open on your real run without Agent Capsule team help? {unassisted}
Did anything feel canned or disconnected from your real agent? {demo}
Could you explain where data went after 5 minutes? yes
Could you identify a policy change to make? {policy}
Could you generate and verify customer evidence? {evidence}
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
What would make this sticky enough to use weekly? {sticky}
What confused you? {confused}
What felt production-ready enough for customer review? Local evidence with hash verification.
Would you pay for this today? {pay}
Price expectation: Pilot budget
Security/procurement concern: {blocker}
Missing SDK/runtime support: {missing_sdk}
Top 3 requested improvements: {improvements}
"""


def cohort_review_kwargs(index: int) -> dict[str, str]:
    if index < 10:
        return {
            "evaluator_name": f"Founder {index}",
            "evaluator_type": "founder",
            "role": "Founder CEO",
        }
    if index < 20:
        return {
            "evaluator_name": f"Developer {index}",
            "evaluator_type": "developer",
            "role": "Platform engineer",
        }
    return {
        "evaluator_name": f"Buyer {index}",
        "evaluator_type": "security reviewer",
        "role": "Customer security buyer",
    }


def feedback_session_paths(index: int) -> dict[str, str]:
    session_id = f"session-{index:03d}"
    session = f".agent-capsule/review-sessions/{session_id}"
    return {
        "package_path": f"{session}/evidence/pkg.json",
        "policy_patch_path": f"{session}/policy-patches/pkg.policy-patch.yaml",
        "report_path": f"{session}/customer-reports/pkg.customer-report.json",
        "trace_claim_path": f"{session}/trust-records/pkg.trace-claim.jwt",
        "gateway_claim_path": f"{session}/trust-records/pkg.gateway-claim.jwt",
        "trust_record_path": f"{session}/trust-records/pkg.enterprise-trust-record.json",
        "verification_summary_path": f".agent-capsule/readiness-summaries/{session_id}.real-agent-summary.json",
    }


class FounderFeedbackSummaryTests(unittest.TestCase):
    def test_legacy_signed_url_feedback_labels_parse_and_count(self) -> None:
        content = (
            feedback_form("NewCopyCo", **feedback_session_paths(0))
            .replace("Time from checkout to review console", "Time from clone to signed URL")
            .replace(
                "Did the private review link open on your real run without Agent Capsule team help?",
                "Did you open the signed URL on your real run without Agent Capsule team help?",
            )
        )
        path = write_temp_feedback(content)

        fields = founder_feedback_summary.parse_feedback(path)
        summary = founder_feedback_summary.score_feedback([path])

        self.assertEqual(fields["Time from checkout to review console"], "8 minutes")
        self.assertEqual(fields["Did the private review link open on your real run without Agent Capsule team help?"], "yes")
        self.assertEqual(summary["metrics"]["completed_real_evaluations"], 1)
        self.assertTrue(summary["reviews"][0]["completed_real_evaluation"])
        self.assertTrue(summary["reviews"][0]["unassisted_private_review_link"])

    def test_strict_threshold_passes_only_real_complete_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_dir = Path(tmp)
            for index in range(25):
                path = input_dir / f"founder-{index:03d}.md"
                path.write_text(
                    feedback_form(
                        f"Company {index}",
                        **feedback_session_paths(index),
                        **cohort_review_kwargs(index),
                    ),
                    encoding="utf-8",
                )

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir)
            )

            self.assertTrue(summary["ok"])
            self.assertFalse(summary["ok_to_claim_founder_readiness"])
            self.assertIn("--verify-artifacts was not enabled", summary["claim_readiness_blockers"])
            self.assertEqual(summary["metrics"]["completed_real_evaluations"], 25)
            self.assertEqual(summary["metrics"]["unique_evaluators"], 25)
            self.assertEqual(summary["metrics"]["unique_verified_review_sessions"], 25)
            self.assertEqual(summary["metrics"]["real_agent_opened"], 25)
            self.assertEqual(summary["metrics"]["enterprise_trust_recorded"], 25)
            self.assertEqual(summary["metrics"]["used_example"], 0)

    def test_verified_complete_batch_can_claim_founder_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback"
            input_dir.mkdir()
            for index in range(25):
                paths = write_verified_artifacts(root, session_id=f"session-{index:03d}")
                (input_dir / f"founder-{index:03d}.md").write_text(
                    feedback_form(f"Company {index}", **paths, **cohort_review_kwargs(index)),
                    encoding="utf-8",
                )

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=root,
            )

            self.assertTrue(summary["ok"])
            self.assertTrue(summary["ok_to_claim_founder_readiness"])
            self.assertEqual(summary["claim_readiness_blockers"], [])
            self.assertEqual(summary["metrics"]["unique_verified_review_sessions"], 25)

    def test_duplicate_verified_review_session_cannot_claim_founder_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            input_dir = root / "feedback"
            input_dir.mkdir()
            for index in range(25):
                (input_dir / f"founder-{index:03d}.md").write_text(
                    feedback_form(f"Company {index}", **paths, **cohort_review_kwargs(index)),
                    encoding="utf-8",
                )

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=root,
            )

            self.assertFalse(summary["ok"])
            self.assertFalse(summary["ok_to_claim_founder_readiness"])
            self.assertEqual(summary["metrics"]["completed_real_evaluations"], 25)
            self.assertEqual(summary["metrics"]["unique_verified_review_sessions"], 1)
            self.assertFalse(summary["gates"]["unique_verified_review_sessions"])

    def test_example_command_and_non_real_agent_screen_do_not_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_dir = Path(tmp)
            (input_dir / "example.md").write_text(
                feedback_form("ExampleCo", command="python3 agent.py --example"),
                encoding="utf-8",
            )
            (input_dir / "not-real.md").write_text(
                feedback_form("NotRealCo", real_agent="no"),
                encoding="utf-8",
            )

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir)
            )

            self.assertFalse(summary["ok"])
            self.assertEqual(summary["metrics"]["completed_real_evaluations"], 0)
            self.assertEqual(summary["metrics"]["used_example"], 1)
            self.assertFalse(summary["gates"]["used_example"])

    def test_artifacts_require_hashes_and_customer_report_suffix(self) -> None:
        fields = founder_feedback_summary.parse_feedback(
            write_temp_feedback(
                feedback_form(
                    "ArtifactCo",
                    package_path=".agent-capsule/review-sessions/session/evidence/pkg.json",
                    report_path=".agent-capsule/review-sessions/session/customer-reports/pkg.json",
                )
            )
        )

        self.assertFalse(founder_feedback_summary.artifact_evidence_recorded(fields))

    def test_artifacts_must_share_same_review_session(self) -> None:
        fields = founder_feedback_summary.parse_feedback(
            write_temp_feedback(
                feedback_form(
                    "SessionCo",
                    package_path=".agent-capsule/review-sessions/session-a/evidence/pkg.json",
                    policy_patch_path=".agent-capsule/review-sessions/session-b/policy-patches/pkg.policy-patch.yaml",
                    report_path=".agent-capsule/review-sessions/session-a/customer-reports/pkg.customer-report.json",
                    trust_record_path=".agent-capsule/review-sessions/session-a/trust-records/pkg.enterprise-trust-record.json",
                )
            )
        )

        self.assertFalse(founder_feedback_summary.artifact_evidence_recorded(fields))

    def test_artifacts_require_trace_claim(self) -> None:
        fields = founder_feedback_summary.parse_feedback(
            write_temp_feedback(
                feedback_form(
                    "TraceCo",
                    trace_claim_path="",
                )
            )
        )

        self.assertFalse(founder_feedback_summary.artifact_evidence_recorded(fields))

    def test_artifacts_require_gateway_claim(self) -> None:
        fields = founder_feedback_summary.parse_feedback(
            write_temp_feedback(
                feedback_form(
                    "GatewayCo",
                    gateway_claim_path="",
                )
            )
        )

        self.assertFalse(founder_feedback_summary.artifact_evidence_recorded(fields))

    def test_verify_artifacts_requires_existing_files_and_matching_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            input_dir = root / "feedback"
            input_dir.mkdir()
            (input_dir / "founder.md").write_text(feedback_form("VerifiedCo", **paths), encoding="utf-8")

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                artifact_root=root,
            )

            review = summary["reviews"][0]
            self.assertTrue(review["evidence_artifacts_recorded"])
            self.assertTrue(review["artifact_hashes_verified"])
            self.assertEqual(review["artifact_verification_issues"], [])
            self.assertEqual(summary["artifact_verification_mode"], "files_and_sidecars")

    def test_verify_artifacts_rejects_tampered_file_or_missing_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            package_path = root / paths["package_path"]
            package_path.write_text("tampered", encoding="utf-8")
            (root / paths["gateway_claim_path"]).with_suffix(".jwt.sha256").unlink()
            input_dir = root / "feedback"
            input_dir.mkdir()
            (input_dir / "founder.md").write_text(feedback_form("TamperedCo", **paths), encoding="utf-8")

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                artifact_root=root,
            )

            review = summary["reviews"][0]
            self.assertFalse(review["evidence_artifacts_recorded"])
            self.assertFalse(review["artifact_hashes_verified"])
            self.assertGreaterEqual(len(review["artifact_verification_issues"]), 2)
            self.assertIn("hash mismatch", "\n".join(review["artifact_verification_issues"]))
            self.assertIn("sidecar missing", "\n".join(review["artifact_verification_issues"]))

    def test_require_verification_summary_binds_artifact_paths_and_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            input_dir = root / "feedback"
            input_dir.mkdir()
            (input_dir / "founder.md").write_text(feedback_form("SummaryCo", **paths), encoding="utf-8")

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=root,
            )

            review = summary["reviews"][0]
            self.assertTrue(review["evidence_artifacts_recorded"])
            self.assertTrue(review["real_agent_verification_summary_bound"])
            self.assertEqual(review["real_agent_verification_summary_issues"], [])
            self.assertTrue(summary["verification_summary_required"])

    def test_require_verification_summary_rejects_mismatched_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            summary_path = root / paths["verification_summary_path"]
            payload = json.loads(summary_path.read_text(encoding="utf-8"))
            payload["artifacts"]["policy_patch"]["sha256"] = "sha256:" + ("0" * 64)
            summary_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            input_dir = root / "feedback"
            input_dir.mkdir()
            (input_dir / "founder.md").write_text(feedback_form("MismatchCo", **paths), encoding="utf-8")

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=root,
            )

            review = summary["reviews"][0]
            self.assertFalse(review["evidence_artifacts_recorded"])
            self.assertFalse(review["real_agent_verification_summary_bound"])
            self.assertIn("Policy patch SHA-256", "\n".join(review["real_agent_verification_summary_issues"]))

    def test_duplicate_evaluator_does_not_satisfy_unique_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_dir = Path(tmp)
            for index in range(25):
                path = input_dir / f"founder-{index:03d}.md"
                path.write_text(
                    feedback_form("SameCo", evaluator_name="Same Reviewer"),
                    encoding="utf-8",
                )

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir)
            )

            self.assertFalse(summary["ok"])
            self.assertEqual(summary["metrics"]["completed_real_evaluations"], 25)
            self.assertEqual(summary["metrics"]["unique_evaluators"], 1)
            self.assertFalse(summary["gates"]["unique_evaluators"])

    def test_weak_cohort_mix_cannot_satisfy_founder_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_dir = Path(tmp)
            for index in range(25):
                path = input_dir / f"founder-{index:03d}.md"
                path.write_text(
                    feedback_form(
                        f"Company {index}",
                        evaluator_name=f"Founder {index}",
                        evaluator_type="founder",
                        role="Founder",
                    ),
                    encoding="utf-8",
                )

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir)
            )

            self.assertFalse(summary["ok"])
            self.assertEqual(summary["metrics"]["founder_operator_reviewers"], 25)
            self.assertEqual(summary["metrics"]["technical_builder_reviewers"], 0)
            self.assertEqual(summary["metrics"]["buyer_security_reviewers"], 0)
            self.assertFalse(summary["gates"]["technical_builder_reviewers"])
            self.assertFalse(summary["gates"]["buyer_security_reviewers"])

    def test_markdown_summary_output_includes_next_batch_rule(self) -> None:
        summary = founder_feedback_summary.score_feedback([])
        markdown = founder_feedback_summary.markdown_summary(summary)

        self.assertIn("Founder Feedback Batch Summary", markdown)
        self.assertIn("Next Batch Rule", markdown)
        self.assertIn("Fix Backlog", markdown)
        self.assertIn("Do not count forms that used `--example`", markdown)

    def test_repeated_feedback_themes_create_actionable_fix_backlog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_dir = Path(tmp)
            for index in range(2):
                (input_dir / f"founder-{index}.md").write_text(
                    feedback_form(
                        f"Company {index}",
                        blocker="Security team needs SOC2 language before a customer pilot.",
                        missing_sdk="Need PHP SDK support.",
                        confused="The evidence hash flow was unclear.",
                        improvements="- Better onboarding checklist",
                    ),
                    encoding="utf-8",
                )

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir)
            )

            self.assertEqual(summary["metrics"]["repeated_unresolved_issue_themes"], 4)
            backlog = summary["fix_backlog"]
            self.assertEqual(len(backlog), 4)
            themes = {item["theme"]: item for item in backlog}
            self.assertEqual(themes["need php sdk support."]["owner"], "sdk")
            self.assertEqual(themes["need php sdk support."]["severity"], "blocker")
            self.assertIn("SDK/runtime support", themes["need php sdk support."]["next_action"])
            self.assertEqual(
                themes["security team needs soc2 language before a customer pilot."]["owner"],
                "security",
            )

    def test_resolved_backlog_requires_hash_verification_before_closing_theme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            input_dir = root / "feedback"
            input_dir.mkdir()
            theme = "Security team needs SOC2 language before a customer pilot."
            for index in range(25):
                (input_dir / f"founder-{index:03d}.md").write_text(
                    feedback_form(
                        f"Company {index}",
                        **cohort_review_kwargs(index),
                        blocker=theme,
                        **paths,
                    ),
                    encoding="utf-8",
                )
            resolved_backlog = write_resolved_backlog(root, theme, input_dir)

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=root,
                resolved_backlog=resolved_backlog,
                verify_backlog_fixes=False,
            )

            self.assertFalse(summary["ok"])
            self.assertFalse(summary["ok_to_claim_founder_readiness"])
            self.assertEqual(summary["metrics"]["repeated_issue_themes"], 1)
            self.assertEqual(summary["metrics"]["resolved_repeated_issue_themes"], 0)
            self.assertEqual(summary["metrics"]["repeated_unresolved_issue_themes"], 1)
            self.assertEqual(len(summary["fix_backlog"]), 1)
            self.assertIn(
                "resolved backlog evidence is incomplete or unverified",
                summary["claim_readiness_blockers"],
            )
            self.assertIn("hash-verified", "\n".join(summary["resolved_backlog_verification"]["issues"]))

    def test_verified_resolved_backlog_closes_repeated_theme_without_deleting_feedback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback"
            input_dir.mkdir()
            theme = "Security team needs SOC2 language before a customer pilot."
            for index in range(25):
                paths = write_verified_artifacts(root, session_id=f"session-{index:03d}")
                (input_dir / f"founder-{index:03d}.md").write_text(
                    feedback_form(
                        f"Company {index}",
                        **cohort_review_kwargs(index),
                        blocker=theme,
                        **paths,
                    ),
                    encoding="utf-8",
                )
            resolved_backlog = write_resolved_backlog(root, theme, input_dir)

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=root,
                resolved_backlog=resolved_backlog,
                verify_backlog_fixes=True,
            )

            self.assertTrue(summary["ok"])
            self.assertTrue(summary["ok_to_claim_founder_readiness"])
            self.assertEqual(summary["metrics"]["repeated_issue_themes"], 1)
            self.assertEqual(summary["metrics"]["resolved_repeated_issue_themes"], 1)
            self.assertEqual(summary["metrics"]["repeated_unresolved_issue_themes"], 0)
            self.assertEqual(summary["fix_backlog"], [])
            self.assertTrue(summary["gates"]["repeated_unresolved_issue_themes"])
            self.assertEqual(summary["resolved_backlog_verification"]["issues"], [])

    def test_resolved_backlog_requires_current_backlog_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            input_dir = root / "feedback"
            input_dir.mkdir()
            theme = "Security team needs SOC2 language before a customer pilot."
            for index in range(25):
                (input_dir / f"founder-{index:03d}.md").write_text(
                    feedback_form(
                        f"Company {index}",
                        **cohort_review_kwargs(index),
                        blocker=theme,
                        **paths,
                    ),
                    encoding="utf-8",
                )
            resolved_backlog = write_resolved_backlog(root, theme, input_dir)
            resolved_backlog["items"][0]["source_feedback_digest"] = "sha256:" + ("0" * 64)

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=root,
                resolved_backlog=resolved_backlog,
                verify_backlog_fixes=True,
            )

            self.assertFalse(summary["ok"])
            self.assertEqual(summary["metrics"]["resolved_repeated_issue_themes"], 0)
            self.assertEqual(summary["metrics"]["repeated_unresolved_issue_themes"], 1)
            self.assertIn("source_feedback_digest", "\n".join(summary["resolved_backlog_verification"]["issues"]))

    def test_resolved_backlog_requires_verification_artifact_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            input_dir = root / "feedback"
            input_dir.mkdir()
            theme = "Security team needs SOC2 language before a customer pilot."
            for index in range(25):
                (input_dir / f"founder-{index:03d}.md").write_text(
                    feedback_form(
                        f"Company {index}",
                        **cohort_review_kwargs(index),
                        blocker=theme,
                        **paths,
                    ),
                    encoding="utf-8",
                )
            resolved_backlog = write_resolved_backlog(root, theme, input_dir)
            artifact_path = root / str(resolved_backlog["items"][0]["verification_artifact_path"])
            artifact_path.with_suffix(artifact_path.suffix + ".sha256").unlink()

            summary = founder_feedback_summary.score_feedback(
                founder_feedback_summary.discover_feedback(input_dir),
                verify_artifacts=True,
                require_verification_summary=True,
                artifact_root=root,
                resolved_backlog=resolved_backlog,
                verify_backlog_fixes=True,
            )

            self.assertFalse(summary["ok"])
            self.assertEqual(summary["metrics"]["resolved_repeated_issue_themes"], 0)
            self.assertIn("sidecar", "\n".join(summary["resolved_backlog_verification"]["issues"]))

    def test_cli_writes_fix_backlog_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback"
            input_dir.mkdir()
            for index in range(2):
                (input_dir / f"founder-{index}.md").write_text(
                    feedback_form(
                        f"Company {index}",
                        confused="Evidence hash flow was unclear.",
                    ),
                    encoding="utf-8",
                )
            backlog_path = root / "fix-backlog.json"

            with redirect_stdout(StringIO()):
                result = founder_feedback_summary.main([
                    "--input-dir",
                    str(input_dir),
                    "--backlog-output",
                    str(backlog_path),
                ])

            self.assertEqual(result, 0)
            payload = json.loads(backlog_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["backlog_type"], "agent_capsule.founder_feedback_fix_backlog")
            self.assertFalse(payload["ok_to_claim_founder_readiness"])
            self.assertIn("--verify-artifacts was not enabled", payload["claim_readiness_blockers"])
            self.assertEqual(payload["open_repeated_issue_count"], 1)
            self.assertEqual(payload["items"][0]["theme"], "evidence hash flow was unclear.")
            self.assertTrue(payload["items"][0]["id"].startswith("FF-"))
            self.assertRegex(payload["items"][0]["theme_fingerprint"], r"^sha256:[0-9a-f]{64}$")
            self.assertRegex(payload["items"][0]["source_feedback_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(len(payload["items"][0]["source_feedback_forms"]), 2)

    def test_cli_strict_requires_artifact_and_summary_verification_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_dir = Path(tmp) / "feedback"
            input_dir.mkdir()
            stderr = StringIO()

            with redirect_stdout(StringIO()), redirect_stderr(stderr):
                result = founder_feedback_summary.main([
                    "--input-dir",
                    str(input_dir),
                    "--strict",
                ])

            self.assertEqual(result, 2)
            self.assertIn("--verify-artifacts and --require-verification-summary", stderr.getvalue())

    def test_cli_strict_requires_hash_verified_resolved_backlog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback"
            input_dir.mkdir()
            resolved_path = root / "resolved-backlog.json"
            resolved_path.write_text(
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
            stderr = StringIO()

            with redirect_stdout(StringIO()), redirect_stderr(stderr):
                result = founder_feedback_summary.main([
                    "--input-dir",
                    str(input_dir),
                    "--verify-artifacts",
                    "--require-verification-summary",
                    "--artifact-root",
                    str(root),
                    "--resolved-backlog",
                    str(resolved_path),
                    "--strict",
                ])

            self.assertEqual(result, 2)
            self.assertIn("--verify-backlog-fixes", stderr.getvalue())

    def test_cli_strict_with_required_verification_flags_scores_normally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_dir = Path(tmp) / "feedback"
            input_dir.mkdir()

            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                result = founder_feedback_summary.main([
                    "--input-dir",
                    str(input_dir),
                    "--verify-artifacts",
                    "--require-verification-summary",
                    "--artifact-root",
                    tmp,
                    "--strict",
                ])

            self.assertEqual(result, 1)

    def test_claim_receipt_refuses_unverified_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback"
            input_dir.mkdir()
            receipt_path = root / "claim-receipt.json"

            with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as stderr:
                result = founder_feedback_summary.main([
                    "--input-dir",
                    str(input_dir),
                    "--claim-receipt-output",
                    str(receipt_path),
                ])

            self.assertEqual(result, 1)
            self.assertFalse(receipt_path.exists())
            self.assertIn("Founder readiness claim receipt refused", stderr.getvalue())

    def test_claim_receipt_refuses_missing_batch_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback"
            input_dir.mkdir()
            for index in range(25):
                paths = write_verified_artifacts(root, session_id=f"session-{index:03d}")
                (input_dir / f"founder-{index:03d}.md").write_text(
                    feedback_form(f"Company {index}", **paths, **cohort_review_kwargs(index)),
                    encoding="utf-8",
                )
            receipt_path = root / "claim-receipt.json"

            with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as stderr:
                result = founder_feedback_summary.main([
                    "--input-dir",
                    str(input_dir),
                    "--verify-artifacts",
                    "--require-verification-summary",
                    "--artifact-root",
                    str(root),
                    "--claim-receipt-output",
                    str(receipt_path),
                    "--strict",
                ])

            self.assertEqual(result, 1)
            self.assertFalse(receipt_path.exists())
            self.assertIn("batch manifest is missing or not sendable", stderr.getvalue())

    def test_claim_receipt_writes_only_for_verified_claimable_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_dir = root / "feedback"
            input_dir.mkdir()
            for index in range(25):
                paths = write_verified_artifacts(root, session_id=f"session-{index:03d}")
                (input_dir / f"founder-{index:03d}.md").write_text(
                    feedback_form(f"Company {index}", **paths, **cohort_review_kwargs(index)),
                    encoding="utf-8",
                )
            receipt_path = root / "claim-receipt.json"
            batch_manifest = write_batch_manifest(root, input_dir)

            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                result = founder_feedback_summary.main([
                    "--input-dir",
                    str(input_dir),
                    "--verify-artifacts",
                    "--require-verification-summary",
                    "--artifact-root",
                    str(root),
                    "--batch-manifest",
                    str(batch_manifest),
                    "--claim-receipt-output",
                    str(receipt_path),
                    "--strict",
                ])

            self.assertEqual(result, 0)
            payload = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.founder_readiness_claim_receipt")
            self.assertEqual(payload["status"], "verified")
            self.assertTrue(payload["ok_to_claim_founder_readiness"])
            self.assertEqual(payload["batch_manifest"], str(batch_manifest))
            self.assertEqual(payload["batch_manifest_status"]["status"], "passed")
            self.assertEqual(payload["claim_readiness_blockers"], [])
            self.assertEqual(payload["metrics"]["completed_real_evaluations"], 25)
            self.assertEqual(payload["metrics"]["unique_verified_review_sessions"], 25)
            self.assertEqual(len(payload["feedback_forms"]), 25)
            self.assertTrue(all(item["sha256"].startswith("sha256:") for item in payload["feedback_forms"]))


def write_temp_feedback(content: str) -> Path:
    directory = Path(tempfile.mkdtemp())
    path = directory / "feedback.md"
    path.write_text(content, encoding="utf-8")
    return path


def write_verified_artifacts(root: Path, *, session_id: str = "session") -> dict[str, str]:
    package_id = "pkg"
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
    summary_relative = Path(".agent-capsule/readiness-summaries") / f"{session_id}.real-agent-summary.json"
    summary_path = root / summary_relative
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(
        json.dumps(
            {
                "summary_type": "agent_capsule.real_agent_readiness_verification",
                "summary_version": 1,
                "status": "passed",
                "review_session_id": session_id,
                "review_session_dir": f".agent-capsule/review-sessions/{session_id}",
                "trace_dir": f".agent-capsule/review-sessions/{session_id}/traces",
                "run_id": f"run_{session_id}",
                "package_id": package_id,
                "ci_command": f"python3 -m agent_capsule_cli ci check --trace-dir .agent-capsule/review-sessions/{session_id}/traces",
                "artifacts": {
                    "evidence_package": {
                        "relative_path": result["package_path"],
                        "sha256": result["package_sha"],
                    },
                    "policy_patch": {
                        "relative_path": result["policy_patch_path"],
                        "sha256": result["policy_patch_sha"],
                    },
                    "customer_report": {
                        "relative_path": result["report_path"],
                        "sha256": result["report_sha"],
                    },
                    "trace_claim": {
                        "relative_path": result["trace_claim_path"],
                        "sha256": result["trace_claim_sha"],
                    },
                    "gateway_claim": {
                        "relative_path": result["gateway_claim_path"],
                        "sha256": result["gateway_claim_sha"],
                    },
                    "enterprise_trust_record": {
                        "relative_path": result["trust_record_path"],
                        "sha256": result["trust_record_sha"],
                    },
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


def write_resolved_backlog(root: Path, theme: str, input_dir: Path) -> dict[str, object]:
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
    return {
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
    }


def write_batch_manifest(root: Path, input_dir: Path, *, send_status: str = "ready_to_send") -> Path:
    manifest = root / "batch-manifest.json"
    reviewers = []
    for index in range(25):
        feedback_path = input_dir / f"founder-{index:03d}.md"
        reviewers.append({
            "slot": f"founder-{index:03d}",
            "company": f"Company {index}",
            "evaluator_name": cohort_review_kwargs(index)["evaluator_name"],
            "role": cohort_review_kwargs(index)["role"],
            "evaluator_type": cohort_review_kwargs(index)["evaluator_type"],
            "feedback": feedback_path.as_posix(),
        })
    manifest.write_text(
        json.dumps(
            {
                "batch": "batch-1",
                "send_status": send_status,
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
