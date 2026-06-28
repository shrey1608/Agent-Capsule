#!/usr/bin/env python3
"""Tests for enterprise pilot readiness report generation."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "enterprise-pilot-readiness-report.py"


def load_module():
    spec = importlib.util.spec_from_file_location("enterprise_pilot_readiness_report", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["enterprise_pilot_readiness_report"] = module
    spec.loader.exec_module(module)
    return module


reporter = load_module()


def base_record() -> dict:
    return {
        "record_type": "agent_capsule.enterprise_trust_record",
        "record_version": 1,
        "package_id": "evidence_run_123_abcdef",
        "subject": {
            "agent_name": "invoice-agent",
            "run_id": "run_123",
            "trace_id": "trc_123",
            "execution_mode": "real_agent",
            "evaluation_path": "customer_real_agent",
        },
        "claims": {
            "real_agent_execution": True,
            "safe_metadata_only": True,
            "plaintext_payloads_included": False,
            "policy_patch_verified": True,
            "ci_command": "python3 -m agent_capsule_cli ci check --policy agent-capsule.policy.yaml --trace-dir .agent-capsule/review-sessions/session-001/traces",
            "trace_claim_profile": "agent_capsule.trace_claim.v1",
            "trace_claim_sha256": "sha256:" + ("1" * 64),
            "gateway_claim_profile": "agent_capsule.gateway_claim.v1",
            "gateway_claim_sha256": "sha256:" + ("2" * 64),
        },
        "agent_manifest": {
            "configured": False,
            "manifest_hash": None,
            "validation_status": "missing",
            "signature_present": False,
        },
        "destinations": [
            {
                "id": "billing_system",
                "domain": "billing.example.com",
                "egress_risk": "high",
                "declared_in_policy": False,
            }
        ],
        "artifacts": [
            {"kind": "evidence_package", "relative_path": ".agent-capsule/review-sessions/session-001/evidence/pkg.json", "sha256": "sha256:" + ("a" * 64), "hash_verified": True},
            {"kind": "policy_patch", "relative_path": ".agent-capsule/review-sessions/session-001/policy-patches/pkg.yaml", "sha256": "sha256:" + ("b" * 64), "hash_verified": True},
            {"kind": "customer_report", "relative_path": ".agent-capsule/review-sessions/session-001/customer-reports/pkg.json", "sha256": "sha256:" + ("c" * 64), "hash_verified": True},
            {"kind": "trace_claim", "relative_path": ".agent-capsule/review-sessions/session-001/trust-records/pkg.trace-claim.jwt", "sha256": "sha256:" + ("d" * 64), "hash_verified": True},
            {"kind": "gateway_claim", "relative_path": ".agent-capsule/review-sessions/session-001/trust-records/pkg.gateway-claim.jwt", "sha256": "sha256:" + ("e" * 64), "hash_verified": True},
        ],
        "assurance_matrix": {
            "profile": "agent_capsule.enterprise_assurance_matrix.v1",
            "external_certification": {
                "trace_certified": False,
                "cmcp_certified": False,
                "hardware_attested": False,
            },
            "checks": {
                "tool_policy_enforcement": {"status": "software_local_policy_hooks"},
                "auth_posture": {"status": "localhost_jwt_hs256"},
                "supply_chain_provenance": {"status": "not_configured"},
                "model_configuration": {"status": "not_configured"},
                "prompt_tool_inventory": {"status": "not_configured"},
                "retrieval_corpus_inventory": {"status": "not_configured"},
                "memory_baseline_inventory": {"status": "not_configured"},
                "delegation_chain_inventory": {"status": "not_configured"},
                "hitl_policy_inventory": {"status": "not_configured"},
                "hitl_approval_controls": {"status": "policy_response_bound"},
                "a2a_delegation": {"status": "not_observed"},
                "workload_identity": {"status": "localhost_jwt_subject"},
            },
        },
    }


class EnterprisePilotReadinessReportTests(unittest.TestCase):
    def test_founder_ready_record_reports_enterprise_gaps(self) -> None:
        record = base_record()
        report = reporter.create_report(record, Path("trust-record.json"))

        self.assertEqual(report["overall_status"], "single_run_customer_review_ready_enterprise_gaps")
        self.assertEqual(report["lanes"]["founder_local_review"], "ready")
        self.assertEqual(report["lanes"]["enterprise_pilot"], "needs_enterprise_attachments")
        self.assertGreaterEqual(report["counts"]["founder_gates_passed"], 6)
        self.assertIn("Run `capsule build`", "\n".join(report["required_actions"]))
        self.assertIn("Attach a signed manifest", "\n".join(report["required_actions"]))
        self.assertIn("Commit the generated policy patch", "\n".join(report["required_actions"]))
        self.assertIn("No external TRACE certification is claimed", "\n".join(report["non_claims"]))

    def test_enterprise_attached_record_reports_pilot_ready(self) -> None:
        record = base_record()
        record["agent_manifest"] = {
            "configured": True,
            "manifest_hash": "sha256:" + ("f" * 64),
            "validation_status": "valid",
            "signature_present": True,
            "retrieval_corpus_hash_count": 1,
            "memory_baseline_hash_count": 1,
            "delegation_chain_hash_count": 0,
            "hitl_approval_policy_hash_count": 1,
        }
        record["destinations"][0]["declared_in_policy"] = True
        checks = record["assurance_matrix"]["checks"]
        checks["supply_chain_provenance"]["status"] = "signed_manifest_bound"
        checks["model_configuration"]["status"] = "manifest_bound"
        checks["prompt_tool_inventory"]["status"] = "manifest_bound"
        checks["retrieval_corpus_inventory"]["status"] = "manifest_bound"
        checks["memory_baseline_inventory"]["status"] = "manifest_bound"
        checks["delegation_chain_inventory"]["status"] = "not_configured"
        checks["hitl_policy_inventory"]["status"] = "manifest_bound"

        report = reporter.create_report(record, Path("trust-record.json"))

        self.assertEqual(report["overall_status"], "enterprise_pilot_ready")
        self.assertEqual(report["lanes"]["founder_local_review"], "ready")
        self.assertEqual(report["lanes"]["enterprise_pilot"], "ready")
        self.assertEqual(report["required_actions"], [])
        self.assertEqual(report["lanes"]["external_certification"], "not_certified")

    def test_cli_writes_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record_path = root / "record.enterprise-trust-record.json"
            record_path.write_text(json.dumps(base_record(), indent=2, sort_keys=True), encoding="utf-8")
            json_out = root / "readiness.json"
            md_out = root / "readiness.md"

            stdout = StringIO()
            with redirect_stdout(stdout):
                result = reporter.main([str(record_path), "--output", str(json_out), "--json"])
            self.assertEqual(result, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["overall_status"], "single_run_customer_review_ready_enterprise_gaps")
            saved = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(saved["report_type"], "agent_capsule.enterprise_pilot_readiness_report")

            with redirect_stdout(StringIO()):
                result = reporter.main([str(record_path), "--output", str(md_out), "--markdown"])
            self.assertEqual(result, 0)
            self.assertIn("Enterprise Pilot Readiness Report", md_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
