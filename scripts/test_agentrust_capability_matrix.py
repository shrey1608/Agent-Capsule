#!/usr/bin/env python3
"""Tests for the buyer-facing AgentTrust capability matrix."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MATRIX_SCRIPT = ROOT / "scripts" / "agentrust-capability-matrix.py"


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


matrix = load_module(MATRIX_SCRIPT, "agenttrust_capability_matrix_for_tests")


class AgentTrustCapabilityMatrixTests(unittest.TestCase):
    def test_static_matrix_documents_baseline_and_advantages(self) -> None:
        payload = matrix.build_matrix()

        self.assertEqual(payload["status"], "passed")
        baseline_repos = {repo["repo"] for repo in payload["agentrust_public_baseline"]}
        self.assertGreaterEqual(baseline_repos, {"agent-manifest", "trace-spec", "trace-tests", "cmcp", "integrations"})
        self.assertGreaterEqual(baseline_repos, {"agentrust-io.github.io", "awesome-ai-governance", "demos", "examples"})
        self.assertEqual(payload["agentrust_public_baseline_observation"]["repo_count"], len(payload["agentrust_public_baseline"]))
        rows = {row["id"]: row for row in payload["rows"]}
        self.assertEqual(rows["recipient_verifiable_buyer_packet"]["status"], "advantage")
        self.assertEqual(rows["local_first_plaintext_exclusion"]["status"], "advantage")
        self.assertEqual(rows["trace_tests_module_readiness"]["status"], "covered")
        self.assertIn("TR-ENV", rows["trace_tests_module_readiness"]["agent_capsule_position"])
        self.assertEqual(rows["public_baseline_currentness"]["status"], "partial")
        self.assertIn("static offline snapshot", rows["public_baseline_currentness"]["buyer_value"])
        self.assertEqual(rows["public_ecosystem_surface"]["status"], "partial")
        self.assertIn("source-controlled standards hub", rows["public_ecosystem_surface"]["agent_capsule_position"])
        self.assertIn("docs/README.md", rows["public_ecosystem_surface"]["evidence"])
        self.assertEqual(rows["external_trace_tests"]["status"], "not_claimed")
        self.assertIn("No third-party AgentTrust acceptance is claimed.", payload["non_claims"])
        self.assertIn("No AgentTrust integrations listing is claimed unless AgentTrust maintainers list or verify the integration.", payload["non_claims"])

    def test_writes_json_and_markdown_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            json_path = root / "matrix.json"
            markdown_path = root / "matrix.md"

            result = matrix.main(["--output", str(json_path), "--markdown", str(markdown_path)])

            self.assertEqual(result, 0)
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["report_type"], "agent_capsule.agentrust_capability_matrix")
            markdown = markdown_path.read_text(encoding="utf-8")
            self.assertIn("AgentTrust Capability Matrix", markdown)
            self.assertIn("Public Baseline Verification", markdown)
            self.assertIn("Not run. Use `--verify-public-baseline`", markdown)
            self.assertIn("recipient-side verifier", markdown)
            self.assertIn("Public docs, runnable references, and governance index", markdown)

    def test_live_public_baseline_verification_passes_for_current_shape(self) -> None:
        observed = [
            {"repo": repo["repo"], "url": repo["url"], "description": repo["public_surface"]}
            for repo in matrix.AGENTTRUST_PUBLIC_BASELINE
        ]

        verification = matrix.verify_public_baseline(observed)
        payload = matrix.build_matrix(public_baseline_verification=verification)

        self.assertEqual(verification["status"], "passed")
        self.assertEqual(payload["status"], "passed")
        rows = {row["id"]: row for row in payload["rows"]}
        self.assertEqual(rows["public_baseline_currentness"]["status"], "covered")
        self.assertEqual(verification["new_live_repos"], [])
        self.assertEqual(verification["missing_from_live"], [])

    def test_live_public_baseline_verification_fails_when_org_surface_changes(self) -> None:
        observed = [
            {"repo": repo["repo"], "url": repo["url"], "description": repo["public_surface"]}
            for repo in matrix.AGENTTRUST_PUBLIC_BASELINE
        ]
        observed.append(
            {
                "repo": "new-public-standard",
                "url": "https://github.com/agentrust-io/new-public-standard",
                "description": "New public AgentTrust repo.",
            }
        )

        verification = matrix.verify_public_baseline(observed)
        payload = matrix.build_matrix(public_baseline_verification=verification)

        self.assertEqual(verification["status"], "failed")
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(verification["new_live_repos"], ["new-public-standard"])
        rows = {row["id"]: row for row in payload["rows"]}
        self.assertEqual(rows["public_baseline_currentness"]["status"], "blocked")

    def test_rejects_unbound_demo_like_trust_record(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            record = Path(temp) / "bad.enterprise-trust-record.json"
            record.write_text(
                """{
  "record_type": "agent_capsule.enterprise_trust_record",
  "record_version": 1,
  "subject": {
    "execution_mode": "source_checkout_example",
    "evaluation_path": "source_checkout_validation"
  },
  "claims": {
    "safe_metadata_only": true,
    "plaintext_payloads_included": false
  },
  "artifacts": [],
  "assurance_matrix": {
    "profile": "agent_capsule.enterprise_assurance_matrix.v1",
    "checks": {}
  },
  "agenttrust_alignment": {}
}
""",
                encoding="utf-8",
            )

            payload = matrix.build_matrix(record)

            self.assertEqual(payload["status"], "failed")
            self.assertEqual(payload["record_audit_status"], "failed")


if __name__ == "__main__":
    unittest.main()
