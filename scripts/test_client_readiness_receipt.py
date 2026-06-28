#!/usr/bin/env python3
"""Tests for client readiness receipt writing."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "write-client-readiness-receipt.py"

spec = importlib.util.spec_from_file_location("client_readiness_receipt", SCRIPT)
assert spec and spec.loader
client_readiness_receipt = importlib.util.module_from_spec(spec)
sys.modules["client_readiness_receipt"] = client_readiness_receipt
spec.loader.exec_module(client_readiness_receipt)


class ClientReadinessReceiptTests(unittest.TestCase):
    def test_writes_handoff_ready_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary = root / "summary.json"
            preflight = root / "preflight.json"
            output = root / "receipt.json"
            summary.write_text(json.dumps(real_agent_summary(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
            preflight.write_text(json.dumps(preflight_receipt(), indent=2, sort_keys=True) + "\n", encoding="utf-8")

            receipt = client_readiness_receipt.write_receipt(
                output,
                summary,
                "FounderCo",
                ["python3", "billing_agent.py"],
                "scripts/client-readiness-check.sh",
                "abc123",
                preflight,
            )

            self.assertTrue(output.exists())
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload, receipt)
            self.assertEqual(payload["receipt_type"], "agent_capsule.client_readiness_receipt")
            self.assertEqual(payload["status"], "passed")
            self.assertEqual(payload["git_commit"], "abc123")
            self.assertEqual(payload["agent_command"], "python3 billing_agent.py")
            self.assertEqual(payload["agent_command_argv"], ["python3", "billing_agent.py"])
            self.assertEqual(payload["preflight_receipt"], str(preflight))
            self.assertEqual(payload["preflight"]["receipt_type"], "agent_capsule.local_review_preflight_receipt")
            self.assertEqual(payload["preflight"]["status"], "passed")
            self.assertFalse(payload["preflight"]["privacy"]["contains_jwt"])
            self.assertEqual(payload["real_agent_verification_summary"], str(summary))
            self.assertEqual(payload["real_agent_verification"]["artifacts"]["gateway_claim"]["sha256"], "sha256:" + "f" * 64)

    def test_rejects_incomplete_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary = root / "summary.json"
            output = root / "receipt.json"
            payload = real_agent_summary()
            del payload["artifacts"]["gateway_claim"]
            summary.write_text(json.dumps(payload), encoding="utf-8")

            with self.assertRaises(SystemExit):
                client_readiness_receipt.write_receipt(
                    output,
                    summary,
                    "FounderCo",
                    ["python3", "billing_agent.py"],
                    "scripts/client-readiness-check.sh",
                    "abc123",
                )

    def test_rejects_failed_or_unsafe_preflight_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary = root / "summary.json"
            preflight = root / "preflight.json"
            output = root / "receipt.json"
            summary.write_text(json.dumps(real_agent_summary()), encoding="utf-8")
            payload = preflight_receipt()
            payload["status"] = "failed"
            preflight.write_text(json.dumps(payload), encoding="utf-8")

            with self.assertRaises(SystemExit):
                client_readiness_receipt.write_receipt(
                    output,
                    summary,
                    "FounderCo",
                    ["python3", "billing_agent.py"],
                    "scripts/client-readiness-check.sh",
                    "abc123",
                    preflight,
                )


def real_agent_summary() -> dict[str, object]:
    session = ".agent-capsule/review-sessions/session-test-001"
    artifacts = {
        "evidence_package": "evidence/pkg.json",
        "policy_patch": "policy-patches/pkg.policy-patch.yaml",
        "customer_report": "customer-reports/pkg.customer-report.json",
        "enterprise_trust_record": "trust-records/pkg.enterprise-trust-record.json",
        "trace_claim": "trust-records/pkg.trace-claim.jwt",
        "gateway_claim": "trust-records/pkg.gateway-claim.jwt",
    }
    return {
        "summary_type": "agent_capsule.real_agent_readiness_verification",
        "summary_version": 1,
        "status": "passed",
        "review_session_id": "session-test-001",
        "review_session_dir": session,
        "trace_dir": "%s/traces" % session,
        "run_id": "run_invoice_agent_001",
        "package_id": "pkg",
        "ci_command": "python3 -m agent_capsule_cli ci check --trace-dir %s/traces" % session,
        "artifacts": {
            key: {
                "relative_path": "%s/%s" % (session, relative),
                "sha256": "sha256:" + chr(97 + index) * 64,
            }
            for index, (key, relative) in enumerate(artifacts.items())
        },
    }


def preflight_receipt() -> dict[str, object]:
    return {
        "receipt_type": "agent_capsule.local_review_preflight_receipt",
        "receipt_version": 1,
        "status": "passed",
        "failure_reason": None,
        "gate": "scripts/preflight-local-review.sh",
        "started_at": "2026-06-27T00:00:00Z",
        "generated_at": "2026-06-27T00:00:01Z",
        "python": {"command": "python3", "version": "3.11.0", "minimum": "3.10.0"},
        "node": {"version": "20.9.0", "minimum": "20.9.0"},
        "console": {"preferred_port": "3022", "port_state": "free:3022", "mode": "production", "build_status": "passed"},
        "required_paths_checked": ["README.md", "scripts/start-local-review.sh"],
        "privacy": {
            "contains_jwt": False,
            "contains_private_review_link": False,
            "contains_raw_payloads": False,
            "contains_bridge_logs": False,
        },
        "next_command": "bash scripts/start-local-review.sh -- <real-agent-command>",
    }


if __name__ == "__main__":
    unittest.main()
