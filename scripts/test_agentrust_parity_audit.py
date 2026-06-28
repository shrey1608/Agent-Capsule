#!/usr/bin/env python3
"""Tests for AgentTrust-style parity audit behavior."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PARITY_SCRIPT = ROOT / "scripts" / "agentrust-parity-audit.py"


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


parity = load_module(PARITY_SCRIPT, "agentrust_parity_audit_for_tests")


class AgentTrustParityAuditTests(unittest.TestCase):
    def test_static_audit_passes(self) -> None:
        result = parity.audit()
        self.assertEqual(result["status"], "passed")
        self.assertIsNone(result["record_audit"])
        checks = {check["id"]: check["status"] for check in result["checks"]}
        self.assertEqual(checks["trace_tests_readiness_map"], "passed")

    def test_trust_record_audit_passes_for_latest_real_agent_receipt(self) -> None:
        candidates = sorted(
            (ROOT / ".agent-capsule" / "review-sessions").glob(
                "*/trust-records/*.enterprise-trust-record.json"
            )
        )
        if not candidates:
            self.skipTest("no generated real-agent trust record is available")

        result = parity.audit(candidates[-1])
        self.assertEqual(result["status"], "passed")
        record_audit = result["record_audit"]
        self.assertEqual(record_audit["status"], "passed")
        self.assertEqual(
            [check["id"] for check in record_audit["checks"] if check["status"] != "passed"],
            [],
        )

    def test_trust_record_audit_rejects_demo_like_or_unbound_records(self) -> None:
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

            result = parity.audit(record)
            self.assertEqual(result["status"], "failed")
            record_audit = result["record_audit"]
            failed = {check["id"] for check in record_audit["checks"] if check["status"] != "passed"}
            self.assertIn("real_agent_subject", failed)
            self.assertIn("required_artifacts_bound", failed)
            self.assertIn("trace_claim_profile_bound", failed)
            self.assertIn("gateway_claim_profile_bound", failed)
            self.assertIn("assurance_matrix_complete", failed)


if __name__ == "__main__":
    unittest.main()
