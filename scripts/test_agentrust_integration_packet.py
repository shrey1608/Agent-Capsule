#!/usr/bin/env python3
"""Tests for AgentTrust-style integration packet generation."""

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
TRUST_RECORD_SCRIPT = ROOT / "scripts" / "create-enterprise-trust-record.py"
PACKET_SCRIPT = ROOT / "scripts" / "create-agentrust-integration-packet.py"


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


trust_record = load_module(TRUST_RECORD_SCRIPT, "enterprise_trust_record_for_packet_tests")
packet = load_module(PACKET_SCRIPT, "agentrust_packet")


def external_assurance_payload() -> dict[str, object]:
    return {
        "profile": "agent_capsule.external_assurance_evidence.v1",
        "trace_certification": {
            "attested": True,
            "provider": "TRACE Labs",
            "evidence_sha256": "sha256:" + ("d" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "cmcp_certification": {
            "attested": True,
            "provider": "cMCP Labs",
            "evidence_sha256": "sha256:" + ("e" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "slsa_attestation": {
            "attested": True,
            "provider": "SLSA Verifier",
            "evidence_sha256": "sha256:" + ("4" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "sbom_aibom_certification": {
            "attested": True,
            "provider": "Supply Chain Labs",
            "evidence_sha256": "sha256:" + ("5" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "cbom_certification": {
            "attested": True,
            "provider": "Crypto Inventory Labs",
            "evidence_sha256": "sha256:" + ("6" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "transparency_anchoring": {
            "anchored": True,
            "provider": "Transparency Log",
            "evidence_sha256": "sha256:" + ("7" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "hardware_attestation": {
            "attested": True,
            "provider": "TEE Verifier",
            "evidence_sha256": "sha256:" + ("f" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
    }


def write_with_sidecar(path: Path, payload: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    digest = trust_record.sha256_bytes(payload)
    path.with_suffix(path.suffix + ".sha256").write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
    return digest


class AgentTrustIntegrationPacketTests(unittest.TestCase):
    def make_record(self, root: Path, external_assurance: bool = False) -> Path:
        session = root / ".agent-capsule" / "review-sessions" / "session-001"
        package_id = "evidence_run_123_abcdef"
        evidence_artifact = session / "evidence" / ("%s.json" % package_id)
        policy_patch = session / "policy-patches" / ("%s.policy-patch.yaml" % package_id)
        customer_report = session / "customer-reports" / ("%s.customer-report.json" % package_id)

        evidence_sha = write_with_sidecar(evidence_artifact, b'{"saved":"evidence"}')
        patch_sha = write_with_sidecar(policy_patch, b"patch_version: 1\nselected_action: redact\n")
        report_sha = write_with_sidecar(customer_report, b'{"saved":"customer-report"}')

        review_session = {"session_id": "session-001", "trace_dir": ".agent-capsule/review-sessions/session-001/traces"}
        evidence_response = {
            "ok": True,
            "package_id": package_id,
            "review_session": review_session,
            "run": {
                "run_id": "run_123",
                "trace_id": "trc_123",
                "agent": {"name": "invoice-agent", "version": "0.1.0"},
            },
            "agent_under_test": {
                "execution_mode": "real_agent",
                "evaluation_path": "customer_real_agent",
                "entrypoint": "python3 billing_agent.py",
                "source_file": "billing_agent.py",
                "instrumentation": ["model:invoice-classifier", "tool:billing-update"],
            },
            "ci_gate": {
                "real_agent_execution": True,
                "policy_patch_verified": True,
                "ci_command": "python3 -m agent_capsule_cli ci check --policy agent-capsule.policy.yaml --trace-dir .agent-capsule/review-sessions/session-001/traces",
            },
            "redaction_attestation": {"contains_plaintext_payloads": False},
            "coverage": {"scope": "single_run"},
            "manifest": {"configured": False, "validation_status": "missing"},
            "artifact": {"path": str(evidence_artifact), "sha256": evidence_sha},
            "policy_patch": {
                "artifact": {
                    "path": str(policy_patch),
                    "relative_path": ".agent-capsule/review-sessions/session-001/policy-patches/%s.policy-patch.yaml" % package_id,
                    "sha256": patch_sha,
                    "verification_status": "verified",
                }
            },
            "contents": {
                "privacy_map": {
                    "destinations": [
                        {
                            "id": "billing_system",
                            "domain": "billing.example.com",
                            "egress_risk": "high",
                            "declared_in_policy": False,
                            "observed_data_classes": ["account_id", "email"],
                            "findings": ["undeclared_high_risk_egress"],
                        }
                    ]
                },
                "safe_trace": {"spans": [{"span_id": "spn_1", "observed_data_classes": ["account_id", "email"]}]},
            },
        }
        report_response = {
            "ok": True,
            "package_id": package_id,
            "review_session": review_session,
            "privacy_summary": {"plaintext_payloads_included": False},
            "ci_gate": evidence_response["ci_gate"],
            "customer_summary": {
                "status": "needs_review",
                "headline": "Single-run proof verified for founder review; add broader coverage before customer-ready status.",
            },
            "destinations": evidence_response["contents"]["privacy_map"]["destinations"],
            "artifact": {
                "relative_path": ".agent-capsule/review-sessions/session-001/customer-reports/%s.customer-report.json" % package_id,
                "sha256": report_sha,
                "verification_status": "verified",
            },
        }

        evidence_response_path = root / "run" / "evidence-response.json"
        report_response_path = root / "run" / "report-response.json"
        evidence_response_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_response_path.write_text(json.dumps(evidence_response, indent=2, sort_keys=True), encoding="utf-8")
        report_response_path.write_text(json.dumps(report_response, indent=2, sort_keys=True), encoding="utf-8")
        output = session / "trust-records" / ("%s.enterprise-trust-record.json" % package_id)
        args = [
            "--repo-root",
            str(root),
            "--evidence-package",
            str(evidence_response_path),
            "--customer-report",
            str(report_response_path),
            "--signing-secret",
            "test-secret",
            "--output",
            str(output),
            "--json",
        ]
        if external_assurance:
            external_path = root / "external-assurance.json"
            external_path.write_text(json.dumps(external_assurance_payload(), indent=2, sort_keys=True), encoding="utf-8")
            args.extend(["--external-assurance-evidence", str(external_path)])
        with redirect_stdout(StringIO()):
            result = trust_record.main(args)
        self.assertEqual(result, 0)
        return output

    def test_creates_and_verifies_packet(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = self.make_record(root)
            stdout = StringIO()
            with redirect_stdout(stdout):
                result = packet.main([
                    str(record),
                    "--repo-root",
                    str(root),
                    "--output-root",
                    str(root / "packets"),
                    "--name",
                    "Agent Capsule Local Evidence Bridge",
                    "--json",
                ])
            self.assertEqual(result, 0)
            payload = json.loads(stdout.getvalue())
            packet_dir = Path(payload["packet_dir"])
            self.assertTrue((packet_dir / "integration.yaml").exists())
            self.assertTrue((packet_dir / "README.md").exists())
            manifest = json.loads((packet_dir / "ARTIFACTS.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["packet_type"], "agent_capsule.agentrust_integration_packet")
            self.assertFalse(manifest["non_certification"]["external_trace_certified"])
            self.assertFalse(manifest["non_certification"]["external_cmcp_certified"])
            self.assertEqual(
                manifest["gateway_claim"]["decision_audit_chain_profile"],
                "agent_capsule.gateway_decision_audit_chain.v1",
            )
            self.assertTrue(manifest["gateway_claim"]["decision_chain_root_sha256"].startswith("sha256:"))
            self.assertTrue(manifest["gateway_claim"]["decision_chain_tip_sha256"].startswith("sha256:"))
            self.assertGreaterEqual(manifest["gateway_claim"]["decision_count"], 1)
            self.assertEqual(manifest["assurance_matrix"]["profile"], "agent_capsule.enterprise_assurance_matrix.v1")
            self.assertEqual(
                manifest["assurance_matrix"]["checks"]["tool_policy_enforcement"]["status"],
                "software_local_policy_hooks",
            )
            self.assertEqual(
                {artifact["kind"] for artifact in manifest["artifacts"]},
                {"evidence_package", "policy_patch", "customer_report", "trace_claim", "gateway_claim"},
            )
            integration_yaml = (packet_dir / "integration.yaml").read_text(encoding="utf-8")
            self.assertIn("name: \"Agent Capsule Local Evidence Bridge\"", integration_yaml)
            self.assertIn("vendor: \"Agent Capsule\"", integration_yaml)
            self.assertIn("integrates_with:\n  - \"agent-manifest\"", integration_yaml)
            self.assertIn("maintainer:\n  github: \"agent-capsule\"", integration_yaml)
            self.assertIn("repository: \"https://github.com/agent-capsule/agent-capsule\"", integration_yaml)
            self.assertIn("license: \"MIT\"", integration_yaml)
            self.assertIn("tier: \"community\"", integration_yaml)
            self.assertNotIn("external_trace_certified", integration_yaml)
            self.assertNotIn("assurance_matrix_profile", integration_yaml)
            self.assertNotIn("gateway_mode", integration_yaml)
            self.assertEqual(manifest["integration_manifest"]["integrates_with"], ["agent-manifest"])
            self.assertEqual(
                manifest["agenttrust_integration_schema"]["status"],
                "passes_local_schema_guard",
            )

            verify_stdout = StringIO()
            with redirect_stdout(verify_stdout):
                verify_result = packet.main(["--verify", str(packet_dir), "--json"])
            self.assertEqual(verify_result, 0)
            verify_payload = json.loads(verify_stdout.getvalue())
            self.assertEqual(verify_payload["artifacts_checked"], 6)

    def test_packet_preserves_external_assurance_claims(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = self.make_record(root, external_assurance=True)
            stdout = StringIO()
            with redirect_stdout(stdout):
                result = packet.main([
                    str(record),
                    "--repo-root",
                    str(root),
                    "--output-root",
                    str(root / "packets"),
                    "--json",
                ])
            self.assertEqual(result, 0)
            packet_dir = Path(json.loads(stdout.getvalue())["packet_dir"])
            manifest = json.loads((packet_dir / "ARTIFACTS.json").read_text(encoding="utf-8"))
            self.assertTrue(manifest["non_certification"]["external_trace_certified"])
            self.assertTrue(manifest["non_certification"]["external_cmcp_certified"])
            self.assertTrue(manifest["non_certification"]["external_slsa_attested"])
            self.assertTrue(manifest["non_certification"]["external_sbom_aibom_attested"])
            self.assertTrue(manifest["non_certification"]["external_cbom_attested"])
            self.assertTrue(manifest["non_certification"]["external_transparency_anchored"])
            self.assertTrue(manifest["non_certification"]["hardware_attestation_included"])
            self.assertTrue(manifest["certification_claims"]["external_slsa_attested"])
            self.assertTrue(manifest["certification_claims"]["external_sbom_aibom_attested"])
            self.assertTrue(manifest["certification_claims"]["external_cbom_attested"])
            self.assertTrue(manifest["certification_claims"]["external_transparency_anchored"])
            self.assertEqual(
                manifest["external_assurance_evidence"]["profile"],
                "agent_capsule.external_assurance_evidence.v1",
            )
            integration_yaml = (packet_dir / "integration.yaml").read_text(encoding="utf-8")
            self.assertNotIn("external_trace_certified", integration_yaml)
            self.assertNotIn("external_cmcp_certified", integration_yaml)
            self.assertNotIn("external_slsa_attested", integration_yaml)
            self.assertNotIn("external_sbom_aibom_attested", integration_yaml)
            self.assertNotIn("external_cbom_attested", integration_yaml)
            self.assertNotIn("external_transparency_anchored", integration_yaml)
            self.assertNotIn("hardware_attestation_included", integration_yaml)
            self.assertIn("External TRACE certification: `attached`.", (packet_dir / "README.md").read_text(encoding="utf-8"))

            verify_stdout = StringIO()
            with redirect_stdout(verify_stdout):
                verify_result = packet.main(["--verify", str(packet_dir), "--json"])
            self.assertEqual(verify_result, 0)

    def test_verify_rejects_supply_chain_claim_without_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = self.make_record(root)
            with redirect_stdout(StringIO()):
                packet.main([
                    str(record),
                    "--repo-root",
                    str(root),
                    "--output-root",
                    str(root / "packets"),
                ])
            packet_dir = next((root / "packets").iterdir())
            manifest_path = packet_dir / "ARTIFACTS.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["non_certification"]["external_cbom_attested"] = True
            manifest["assurance_matrix"]["checks"]["supply_chain_provenance"]["external_cbom_attested"] = True
            manifest["assurance_matrix"]["external_certification"]["cbom_attested"] = True
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

            with self.assertRaises(SystemExit) as raised:
                packet.verify_packet(packet_dir)
            self.assertIn("external CBOM attestation", str(raised.exception))

    def test_verify_rejects_tampered_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = self.make_record(root)
            with redirect_stdout(StringIO()):
                packet.main([
                    str(record),
                    "--repo-root",
                    str(root),
                    "--output-root",
                    str(root / "packets"),
                ])
            packet_dir = next((root / "packets").iterdir())
            artifact = next((packet_dir / "artifacts").glob("*.gateway-claim.jwt"))
            artifact.write_text(artifact.read_text(encoding="utf-8") + "tampered", encoding="utf-8")

            with self.assertRaises(SystemExit) as raised:
                packet.verify_packet(packet_dir)
            self.assertIn("hash mismatch", str(raised.exception))

    def test_rejects_trust_record_without_assurance_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = self.make_record(root)
            payload = json.loads(record.read_text(encoding="utf-8"))
            payload.pop("assurance_matrix", None)

            with self.assertRaises(SystemExit) as raised:
                packet.validate_record(payload, record)
            self.assertIn("enterprise_assurance_matrix", str(raised.exception))

    def test_trace_integration_requires_conformance_level(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = self.make_record(root)
            with self.assertRaises(SystemExit) as raised:
                packet.main([
                    str(record),
                    "--repo-root",
                    str(root),
                    "--output-root",
                    str(root / "packets"),
                    "--integrates-with",
                    "trace",
                ])
            self.assertIn("trace_conformance_level", str(raised.exception))

    def test_trace_integration_writes_schema_compatible_fields_when_level_is_declared(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = self.make_record(root)
            stdout = StringIO()
            with redirect_stdout(stdout):
                result = packet.main([
                    str(record),
                    "--repo-root",
                    str(root),
                    "--output-root",
                    str(root / "packets"),
                    "--integrates-with",
                    "agent-manifest,trace,cmcp",
                    "--trace-conformance-level",
                    "0",
                    "--tested-against",
                    "agentrust-trace=0.2.0",
                    "--tested-against",
                    "cmcp-runtime=0.2.1",
                    "--json",
                ])
            self.assertEqual(result, 0)
            packet_dir = Path(json.loads(stdout.getvalue())["packet_dir"])
            integration_yaml = (packet_dir / "integration.yaml").read_text(encoding="utf-8")
            self.assertIn("  - \"agent-manifest\"", integration_yaml)
            self.assertIn("  - \"trace\"", integration_yaml)
            self.assertIn("  - \"cmcp\"", integration_yaml)
            self.assertIn("trace_conformance_level: 0", integration_yaml)
            self.assertIn("agentrust-trace: \"0.2.0\"", integration_yaml)
            manifest = json.loads((packet_dir / "ARTIFACTS.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["integration_manifest"]["trace_conformance_level"], 0)


if __name__ == "__main__":
    unittest.main()
