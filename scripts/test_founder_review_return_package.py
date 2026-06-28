#!/usr/bin/env python3
"""Tests for verified founder review return packages."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "package-founder-review-return.py"

spec = importlib.util.spec_from_file_location("founder_review_return_package", SCRIPT)
assert spec and spec.loader
founder_review_return_package = importlib.util.module_from_spec(spec)
sys.modules["founder_review_return_package"] = founder_review_return_package
spec.loader.exec_module(founder_review_return_package)


class FounderReviewReturnPackageTests(unittest.TestCase):
    def test_packages_verified_return_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            feedback = root / "feedback.md"
            feedback.write_text(feedback_form("FounderCo", **paths), encoding="utf-8")

            result = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(root),
                "--output-dir",
                str(root / "returns"),
                "--json",
            ])

            self.assertEqual(result["return_type"], "agent_capsule.founder_review_return_packet")
            self.assertTrue(result["ok_to_score"])
            zip_path = Path(result["zip_path"])
            self.assertTrue(zip_path.exists())
            self.assertTrue(Path(result["zip_sidecar_path"]).exists())
            self.assertTrue(result["zip_sha256"].startswith("sha256:"))
            with zipfile.ZipFile(zip_path) as archive:
                names = set(archive.namelist())
                self.assertTrue(any(name.endswith("/feedback-form.md") for name in names))
                self.assertTrue(any(name.endswith("/RETURN_MANIFEST.json") for name in names))
                self.assertTrue(any(name.endswith("/.agent-capsule/readiness-summaries/session.real-agent-summary.json") for name in names))
                self.assertTrue(any(name.endswith("/.agent-capsule/review-sessions/session/evidence/pkg.json") for name in names))
                self.assertTrue(any(name.endswith("/.agent-capsule/review-sessions/session/evidence/pkg.json.sha256") for name in names))
                self.assertFalse(any(name.endswith(".enc") for name in names))
                self.assertFalse(any(name.endswith(".log") for name in names))
                manifest_name = next(name for name in names if name.endswith("/RETURN_MANIFEST.json"))
                manifest_text = archive.read(manifest_name).decode("utf-8")
                self.assertNotIn(str(root), manifest_text)
                manifest = json.loads(manifest_text)
                self.assertEqual(manifest["feedback_form"], "feedback-form.md")
                self.assertEqual(manifest["artifact_root"], ".")
                self.assertEqual(manifest["zip_filename"], zip_path.name)
                self.assertNotIn("zip_path", manifest)
                self.assertEqual(sorted(manifest["file_sha256"]), sorted(manifest["included_files"]))
                for relative, expected_sha in manifest["file_sha256"].items():
                    archive_name = next(name for name in names if name.endswith("/" + relative))
                    actual_sha = "sha256:%s" % hashlib.sha256(archive.read(archive_name)).hexdigest()
                    self.assertEqual(expected_sha, actual_sha)

    def test_rejects_tampered_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            (root / paths["package_path"]).write_text("tampered", encoding="utf-8")
            feedback = root / "feedback.md"
            feedback.write_text(feedback_form("FounderCo", **paths), encoding="utf-8")

            with self.assertRaises(SystemExit):
                run_package([
                    "--feedback-form",
                    str(feedback),
                    "--artifact-root",
                    str(root),
                    "--output-dir",
                    str(root / "returns"),
                ])

    def test_rejects_signed_local_url_in_feedback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            feedback = root / "feedback.md"
            feedback.write_text(
                feedback_form(
                    "FounderCo",
                    sticky="Opened http://127.0.0.1:3022/?bridge=x&jwt=secret-token by accident.",
                    **paths,
                ),
                encoding="utf-8",
            )

            with self.assertRaises(SystemExit):
                run_package([
                    "--feedback-form",
                    str(feedback),
                    "--artifact-root",
                    str(root),
                    "--output-dir",
                    str(root / "returns"),
                ])

    def test_autofills_blank_artifacts_from_verification_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            feedback = root / "feedback.md"
            feedback.write_text(feedback_form_with_blank_artifacts("FounderCo", **paths), encoding="utf-8")

            result = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(root),
                "--output-dir",
                str(root / "returns"),
                "--autofill-artifacts",
                "--json",
            ])

            self.assertTrue(result["artifact_autofill"]["enabled"])
            self.assertIn("Evidence package path", result["artifact_autofill"]["updated_fields"])
            self.assertIn("Enterprise trust record SHA-256", result["artifact_autofill"]["updated_fields"])
            text = feedback.read_text(encoding="utf-8")
            self.assertIn(f'Evidence package path: {paths["package_path"]}', text)
            self.assertIn(f'Enterprise trust record SHA-256: {paths["trust_record_sha"]}', text)
            self.assertTrue(Path(result["zip_path"]).exists())

    def test_autofill_accepts_summary_path_argument(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            feedback = root / "feedback.md"
            feedback.write_text(
                feedback_form_with_blank_artifacts("FounderCo", include_summary=False, **paths),
                encoding="utf-8",
            )

            result = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(root),
                "--output-dir",
                str(root / "returns"),
                "--verification-summary",
                paths["verification_summary_path"],
                "--json",
            ])

            self.assertTrue(result["artifact_autofill"]["enabled"])
            self.assertIn("Real-agent verification summary path", result["artifact_autofill"]["updated_fields"])
            self.assertTrue(Path(result["zip_path"]).exists())

    def test_imports_console_customer_return_zip_and_packages_scoreable_return(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            receiver = root / "receiver"
            source.mkdir()
            receiver.mkdir()
            paths = write_verified_artifacts(source)
            customer_return_zip = write_customer_return_zip(source, paths)
            feedback = receiver / "feedback.md"
            feedback.write_text(
                feedback_form_with_blank_artifacts("FounderCo", include_summary=False, **paths),
                encoding="utf-8",
            )

            result = run_package([
                "--feedback-form",
                str(feedback),
                "--artifact-root",
                str(receiver),
                "--output-dir",
                str(receiver / "returns"),
                "--customer-return-zip",
                str(customer_return_zip),
                "--json",
            ])

            self.assertEqual(result["return_type"], "agent_capsule.founder_review_return_packet")
            self.assertTrue(result["ok_to_score"])
            self.assertTrue(Path(result["zip_sidecar_path"]).exists())
            self.assertTrue(result["customer_return_import"]["enabled"])
            self.assertIn("Evidence package path", result["customer_return_import"]["updated_fields"])
            self.assertIn("Real-agent verification summary path", result["customer_return_import"]["updated_fields"])
            summary_path = receiver / result["customer_return_import"]["verification_summary"]
            self.assertTrue(summary_path.exists())
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["summary_type"], "agent_capsule.real_agent_readiness_verification")
            self.assertEqual(summary["review_session_id"], "session")
            self.assertEqual(summary["source_customer_return_zip"], customer_return_zip.name)
            self.assertTrue((receiver / paths["package_path"]).exists())
            self.assertTrue((receiver / (paths["package_path"] + ".sha256")).exists())
            feedback_text = feedback.read_text(encoding="utf-8")
            self.assertIn(f'Evidence package path: {paths["package_path"]}', feedback_text)
            self.assertIn(f'Real-agent verification summary path: {result["customer_return_import"]["verification_summary"]}', feedback_text)
            with zipfile.ZipFile(Path(result["zip_path"])) as archive:
                names = set(archive.namelist())
                self.assertTrue(any(name.endswith("/feedback-form.md") for name in names))
                self.assertTrue(any(name.endswith("/%s" % paths["package_path"]) for name in names))
                self.assertTrue(any(name.endswith("/%s.sha256" % paths["package_path"]) for name in names))
                self.assertTrue(any(name.endswith("/%s" % result["customer_return_import"]["verification_summary"]) for name in names))
                manifest_name = next(name for name in names if name.endswith("/RETURN_MANIFEST.json"))
                manifest_text = archive.read(manifest_name).decode("utf-8")
                self.assertNotIn(str(root), manifest_text)
                manifest = json.loads(manifest_text)
                self.assertEqual(manifest["customer_return_import"]["customer_return_zip"], customer_return_zip.name)

    def test_autofill_rejects_missing_verification_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            feedback = root / "feedback.md"
            feedback.write_text(
                feedback_form_with_blank_artifacts("FounderCo", include_summary=False, **paths),
                encoding="utf-8",
            )

            with self.assertRaises(SystemExit):
                run_package([
                    "--feedback-form",
                    str(feedback),
                    "--artifact-root",
                    str(root),
                    "--output-dir",
                    str(root / "returns"),
                    "--autofill-artifacts",
                ])

    def test_autofill_rejects_conflicting_existing_artifact_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = write_verified_artifacts(root)
            feedback = root / "feedback.md"
            feedback.write_text(
                feedback_form_with_blank_artifacts("FounderCo", **paths).replace(
                    "Evidence package SHA-256:",
                    "Evidence package SHA-256: sha256:" + ("0" * 64),
                ),
                encoding="utf-8",
            )

            with self.assertRaises(SystemExit):
                run_package([
                    "--feedback-form",
                    str(feedback),
                    "--artifact-root",
                    str(root),
                    "--output-dir",
                    str(root / "returns"),
                    "--autofill-artifacts",
                ])


def run_package(argv: list[str]) -> dict[str, object]:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        founder_review_return_package.main(argv)
    text = output.getvalue().strip()
    return json.loads(text) if text.startswith("{") else {}


def feedback_form(company: str, *, sticky: str = "Weekly customer launch reviews.", **paths: str) -> str:
    return f"""# Founder Evaluation Feedback

Evaluation date: 2026-06-27
Evaluator name: Ava Patel
Company: {company}
Role: CTO
Evaluator type: founder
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
What would make this sticky enough to use weekly? {sticky}
What confused you? none
What felt production-ready enough for customer review? Local evidence with hash verification.
Would you pay for this today? pilot
Price expectation: Pilot budget
Security/procurement concern: none
Missing SDK/runtime support: none
Top 3 requested improvements: none
"""


def feedback_form_with_blank_artifacts(company: str, *, include_summary: bool = True, **paths: str) -> str:
    summary_path = paths["verification_summary_path"] if include_summary else ""
    return f"""# Founder Evaluation Feedback

Evaluation date: 2026-06-27
Evaluator name: Ava Patel
Company: {company}
Role: CTO
Evaluator type: founder
Agent/runtime tested: Python billing agent
Command used after --: python3 billing_agent.py
Time from checkout to review console: 8 minutes
Did the first screen show your real agent? yes
Did the private review link open on your real run without Agent Capsule team help? yes
Did anything feel canned or disconnected from your real agent? no
Could you explain where data went after 5 minutes? yes
Could you identify a policy change to make? yes
Could you generate and verify customer evidence? yes
Real-agent verification summary path: {summary_path}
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


def write_verified_artifacts(root: Path) -> dict[str, str]:
    session = Path(".agent-capsule/review-sessions/session")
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
    summary_relative = Path(".agent-capsule/readiness-summaries/session.real-agent-summary.json")
    summary_path = root / summary_relative
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(
        json.dumps(
            {
                "summary_type": "agent_capsule.real_agent_readiness_verification",
                "summary_version": 1,
                "status": "passed",
                "review_session_id": "session",
                "review_session_dir": ".agent-capsule/review-sessions/session",
                "trace_dir": ".agent-capsule/review-sessions/session/traces",
                "run_id": "run_session",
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


def write_customer_return_zip(root: Path, paths: dict[str, str]) -> Path:
    mapping = {
        "evidence_package": ("package_path", "package_sha"),
        "policy_patch": ("policy_patch_path", "policy_patch_sha"),
        "customer_report": ("report_path", "report_sha"),
        "trace_claim": ("trace_claim_path", "trace_claim_sha"),
        "gateway_claim": ("gateway_claim_path", "gateway_claim_sha"),
        "enterprise_trust_record": ("trust_record_path", "trust_record_sha"),
    }
    package_id = "pkg"
    root_name = "agent-capsule-customer-return-pkg"
    artifacts = []
    output = root / "returns" / "pkg.customer-return.zip"
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for kind, (path_key, sha_key) in mapping.items():
            relative_path = paths[path_key]
            source = root / relative_path
            sidecar = source.with_suffix(source.suffix + ".sha256")
            package_path = "%s/%s" % (kind, source.name)
            sidecar_package_path = "%s.sha256" % package_path
            artifacts.append({
                "kind": kind,
                "relative_path": relative_path,
                "sidecar_relative_path": relative_path + ".sha256",
                "package_path": package_path,
                "sidecar_package_path": sidecar_package_path,
                "sha256": paths[sha_key],
                "sidecar_sha256": "sha256:%s" % hashlib.sha256(sidecar.read_bytes()).hexdigest(),
                "hash_verified": True,
            })
            archive.write(source, "%s/%s" % (root_name, package_path))
            archive.write(sidecar, "%s/%s" % (root_name, sidecar_package_path))
        manifest = {
            "return_type": "agent_capsule.customer_return_package",
            "return_version": 1,
            "package_id": package_id,
            "verification": {
                "all_artifact_hashes_verified": True,
                "plaintext_payloads_excluded": True,
                "verifier_claim_artifacts_do_not_grant_console_access": True,
            },
            "artifacts": artifacts,
        }
        archive.writestr("%s/RETURN_MANIFEST.json" % root_name, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return output


if __name__ == "__main__":
    unittest.main()
