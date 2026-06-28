#!/usr/bin/env python3
"""Tests for signed enterprise trust record generation."""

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
SCRIPT = ROOT / "scripts" / "create-enterprise-trust-record.py"
MANIFEST_HASH = "sha256:" + ("a" * 64)


def load_module():
    spec = importlib.util.spec_from_file_location("enterprise_trust_record", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["enterprise_trust_record"] = module
    spec.loader.exec_module(module)
    return module


trust_record = load_module()


def external_assurance_payload() -> dict[str, object]:
    return {
        "profile": "agent_capsule.external_assurance_evidence.v1",
        "trace_certification": {
            "attested": True,
            "provider": "TRACE Labs",
            "evidence_sha256": "sha256:" + ("d" * 64),
            "evidence_uri": "https://example.com/trace/cert",
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "cmcp_certification": {
            "attested": True,
            "provider": "cMCP Labs",
            "evidence_sha256": "sha256:" + ("e" * 64),
            "evidence_uri": "https://example.com/cmcp/cert",
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "slsa_attestation": {
            "attested": True,
            "provider": "SLSA Verifier",
            "evidence_sha256": "sha256:" + ("4" * 64),
            "evidence_uri": "https://example.com/slsa/attestation",
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "sbom_aibom_certification": {
            "attested": True,
            "provider": "Supply Chain Labs",
            "evidence_sha256": "sha256:" + ("5" * 64),
            "evidence_uri": "https://example.com/sbom-aibom/cert",
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "cbom_certification": {
            "attested": True,
            "provider": "Crypto Inventory Labs",
            "evidence_sha256": "sha256:" + ("6" * 64),
            "evidence_uri": "https://example.com/cbom/cert",
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "transparency_anchoring": {
            "anchored": True,
            "provider": "Transparency Log",
            "evidence_sha256": "sha256:" + ("7" * 64),
            "evidence_uri": "https://example.com/transparency/inclusion",
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "hardware_attestation": {
            "attested": True,
            "provider": "TEE Verifier",
            "evidence_sha256": "sha256:" + ("f" * 64),
            "evidence_uri": "https://example.com/tee/attestation",
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "a2a_delegation": {
            "observed": True,
            "provider": "Delegation Verifier",
            "evidence_sha256": "sha256:" + ("1" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "workload_identity": {
            "attested": True,
            "issuer": "https://issuer.example.com",
            "subject": "agent://invoice-agent",
            "evidence_sha256": "sha256:" + ("2" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
        "hitl_audit": {
            "attested": True,
            "provider": "HITL Audit Co",
            "evidence_sha256": "sha256:" + ("3" * 64),
            "issued_at": "2026-06-27T00:00:00Z",
        },
    }


def write_with_sidecar(path: Path, payload: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    digest = trust_record.sha256_bytes(payload)
    path.with_suffix(path.suffix + ".sha256").write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
    return digest


def write_ed25519_private_key(path: Path):
    if trust_record.ed25519 is None or trust_record.serialization is None:
        raise unittest.SkipTest("cryptography Ed25519 support is not available")
    private_key = trust_record.ed25519.Ed25519PrivateKey.generate()
    path.write_bytes(private_key.private_bytes(
        encoding=trust_record.serialization.Encoding.PEM,
        format=trust_record.serialization.PrivateFormat.PKCS8,
        encryption_algorithm=trust_record.serialization.NoEncryption(),
    ))
    return private_key


def decode_jwt_payload(jwt: str) -> dict[str, object]:
    parts = jwt.split(".")
    if len(parts) != 3:
        raise AssertionError("expected compact JWT")
    return json.loads(trust_record.b64url_decode(parts[1]).decode("utf-8"))


class EnterpriseTrustRecordTests(unittest.TestCase):
    def make_artifacts(self, root: Path, execution_mode: str = "real_agent") -> dict[str, Path]:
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
                "execution_mode": execution_mode,
                "evaluation_path": "customer_real_agent" if execution_mode == "real_agent" else "source_checkout_validation",
                "entrypoint": "python3 billing_agent.py",
                "source_file": "billing_agent.py",
                "instrumentation": ["model:invoice-classifier", "tool:billing-update"],
            },
            "ci_gate": {
                "real_agent_execution": execution_mode == "real_agent",
                "policy_patch_verified": True,
                "ci_command": "python3 -m agent_capsule_cli ci check --policy agent-capsule.policy.yaml --trace-dir .agent-capsule/review-sessions/session-001/traces",
            },
            "redaction_attestation": {"contains_plaintext_payloads": False},
            "coverage": {"scope": "single_run"},
            "manifest": {
                "configured": True,
                "manifest_version": 1,
                "manifest_hash": MANIFEST_HASH,
                "validation_status": "valid",
                "agent_name": "invoice-agent",
                "agent_version": "0.1.0",
                "language": "python",
                "runtime_version": "3.11",
                "sdk_version": "0.1.0",
                "container_digest": "sha256:" + ("b" * 64),
                "dependency_hashes": {"requirements.txt": "sha256:" + ("d" * 64)},
                "prompt_template_hashes": {"invoice_prompt": "sha256:" + ("e" * 64)},
                "tool_definitions": [{"name": "billing.update_invoice", "version": "1.0.0", "schema_hash": "sha256:" + ("f" * 64)}],
                "model_configuration": {"provider": "Example Model", "model": "example-large", "configuration_hash": "sha256:" + ("1" * 64)},
                "retrieval_corpus_hashes": {"invoice_kb": "sha256:" + ("2" * 64)},
                "memory_baseline_hashes": {"default_memory": "sha256:" + ("3" * 64)},
                "delegation_chain_hashes": {},
                "hitl_approval_policy_hashes": {"invoice_review": "sha256:" + ("4" * 64)},
                "sbom_hashes": {"runtime": "sha256:" + ("5" * 64)},
                "aibom_hashes": {"model_inventory": "sha256:" + ("6" * 64)},
                "cbom_hashes": {"crypto_inventory": "sha256:" + ("8" * 64)},
                "slsa_provenance_hash": "sha256:" + ("7" * 64),
                "slsa_level": 1,
                "transparency_log_anchors": {"scitt_inclusion": "sha256:" + ("9" * 64)},
                "policy_hash": "sha256:" + ("c" * 64),
                "policy_version": 1,
                "network_destinations": [{"id": "billing_system", "domain": "billing.example.com"}],
                "required_secrets": ["BILLING_API_KEY"],
                "usage_meters": [{"name": "invoice_count", "unit": "invoice"}],
                "signature": {
                    "algorithm": "ed25519",
                    "key_id": "dev-key-001",
                    "present": True,
                },
            },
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
                "safe_trace": {
                    "spans": [
                        {"span_id": "spn_1", "observed_data_classes": ["account_id"]},
                        {"span_id": "spn_2", "observed_data_classes": ["email"]},
                    ]
                },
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
        return {
            "evidence_response": evidence_response_path,
            "report_response": report_response_path,
            "policy_patch": policy_patch,
            "output": session / "trust-records" / ("%s.enterprise-trust-record.json" % package_id),
        }

    def test_creates_and_verifies_signed_enterprise_record(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = self.make_artifacts(root)
            with redirect_stdout(StringIO()):
                result = trust_record.main([
                    "--repo-root",
                    str(root),
                    "--evidence-package",
                    str(paths["evidence_response"]),
                    "--customer-report",
                    str(paths["report_response"]),
                    "--signing-secret",
                    "test-secret",
                    "--json",
                ])
            self.assertEqual(result, 0)
            record = json.loads(paths["output"].read_text(encoding="utf-8"))
            self.assertEqual(record["record_type"], "agent_capsule.enterprise_trust_record")
            self.assertEqual(record["subject"]["execution_mode"], "real_agent")
            self.assertEqual(record["claims"]["observed_data_classes"], ["account_id", "email"])
            self.assertFalse(record["claims"]["plaintext_payloads_included"])
            self.assertEqual(record["agent_manifest"]["manifest_hash"], MANIFEST_HASH)
            self.assertEqual(record["agent_manifest"]["validation_status"], "valid")
            self.assertTrue(record["agent_manifest"]["signature_present"])
            self.assertTrue(record["claims"]["manifest_configured"])
            self.assertEqual(record["claims"]["manifest_hash"], MANIFEST_HASH)
            self.assertEqual(record["assurance_matrix"]["profile"], "agent_capsule.enterprise_assurance_matrix.v1")
            self.assertEqual(record["assurance_matrix"]["checks"]["agent_identity"]["status"], "signed_manifest_bound")
            self.assertEqual(record["assurance_matrix"]["checks"]["tool_policy_enforcement"]["status"], "software_local_policy_hooks")
            self.assertEqual(record["assurance_matrix"]["checks"]["supply_chain_provenance"]["status"], "signed_manifest_bound")
            self.assertEqual(record["agent_manifest"]["retrieval_corpus_hash_count"], 1)
            self.assertEqual(record["agent_manifest"]["memory_baseline_hash_count"], 1)
            self.assertEqual(record["agent_manifest"]["hitl_approval_policy_hash_count"], 1)
            self.assertEqual(record["agent_manifest"]["sbom_hash_count"], 1)
            self.assertEqual(record["agent_manifest"]["aibom_hash_count"], 1)
            self.assertEqual(record["agent_manifest"]["cbom_hash_count"], 1)
            self.assertEqual(record["agent_manifest"]["slsa_provenance_hash"], "sha256:" + ("7" * 64))
            self.assertEqual(record["agent_manifest"]["slsa_level"], 1)
            self.assertEqual(record["agent_manifest"]["transparency_log_anchor_count"], 1)
            supply_chain = record["assurance_matrix"]["checks"]["supply_chain_provenance"]
            self.assertEqual(supply_chain["sbom_hash_count"], 1)
            self.assertEqual(supply_chain["aibom_hash_count"], 1)
            self.assertEqual(supply_chain["cbom_hash_count"], 1)
            self.assertEqual(supply_chain["slsa_level"], 1)
            self.assertEqual(supply_chain["transparency_log_anchor_count"], 1)
            self.assertFalse(supply_chain["external_cbom_attested"])
            self.assertFalse(supply_chain["external_transparency_anchored"])
            self.assertEqual(record["assurance_matrix"]["checks"]["model_configuration"]["status"], "manifest_bound")
            self.assertEqual(record["assurance_matrix"]["checks"]["prompt_tool_inventory"]["status"], "manifest_bound")
            self.assertEqual(record["assurance_matrix"]["checks"]["retrieval_corpus_inventory"]["status"], "manifest_bound")
            self.assertEqual(record["assurance_matrix"]["checks"]["memory_baseline_inventory"]["status"], "manifest_bound")
            self.assertEqual(record["assurance_matrix"]["checks"]["delegation_chain_inventory"]["status"], "not_configured")
            self.assertEqual(record["assurance_matrix"]["checks"]["hitl_policy_inventory"]["status"], "manifest_bound")
            self.assertEqual(record["assurance_matrix"]["checks"]["a2a_delegation"]["status"], "not_observed")
            self.assertEqual(record["assurance_matrix"]["checks"]["hitl_approval_controls"]["status"], "policy_response_bound")
            self.assertEqual(record["assurance_matrix"]["checks"]["workload_identity"]["status"], "localhost_jwt_subject")
            self.assertFalse(record["assurance_matrix"]["external_certification"]["trace_certified"])
            self.assertFalse(record["assurance_matrix"]["external_certification"]["cmcp_certified"])
            self.assertEqual(record["trace_claim"]["profile"], "agent_capsule.trace_claim.v1")
            self.assertEqual(record["claims"]["trace_claim_sha256"], record["trace_claim"]["jwt_sha256"])
            self.assertEqual(record["gateway_claim"]["profile"], "agent_capsule.gateway_claim.v1")
            self.assertEqual(record["gateway_claim"]["gateway_mode"], "software_local_policy_hooks")
            self.assertFalse(record["gateway_claim"]["external_cmcp_certified"])
            self.assertEqual(record["claims"]["gateway_claim_sha256"], record["gateway_claim"]["jwt_sha256"])
            self.assertEqual(
                record["gateway_claim"]["decision_audit_chain_profile"],
                "agent_capsule.gateway_decision_audit_chain.v1",
            )
            self.assertTrue(record["gateway_claim"]["decision_chain_root_sha256"].startswith("sha256:"))
            self.assertTrue(record["gateway_claim"]["decision_chain_tip_sha256"].startswith("sha256:"))
            self.assertEqual(record["gateway_claim"]["decision_count"], record["claims"]["destination_count"])
            self.assertIn("cmcp_gateway", record["agenttrust_alignment"])
            self.assertEqual(record["signature"]["algorithm"], "HS256")
            trace_claim_path = paths["output"].with_name("%s.trace-claim.jwt" % record["package_id"])
            gateway_claim_path = paths["output"].with_name("%s.gateway-claim.jwt" % record["package_id"])
            self.assertTrue(trace_claim_path.exists())
            self.assertTrue(trace_claim_path.with_suffix(trace_claim_path.suffix + ".sha256").exists())
            self.assertTrue(gateway_claim_path.exists())
            self.assertTrue(gateway_claim_path.with_suffix(gateway_claim_path.suffix + ".sha256").exists())
            gateway_payload = decode_jwt_payload(gateway_claim_path.read_text(encoding="utf-8").strip())
            gateway_chain = gateway_payload["decision_audit_chain"]
            self.assertEqual(gateway_chain["profile"], record["gateway_claim"]["decision_audit_chain_profile"])
            self.assertEqual(gateway_chain["root_sha256"], record["gateway_claim"]["decision_chain_root_sha256"])
            self.assertEqual(gateway_chain["tip_sha256"], record["gateway_claim"]["decision_chain_tip_sha256"])
            self.assertEqual(gateway_chain["decision_count"], record["gateway_claim"]["decision_count"])
            self.assertIn(
                "trace_claim",
                {artifact["kind"] for artifact in record["artifacts"]},
            )
            self.assertIn(
                "gateway_claim",
                {artifact["kind"] for artifact in record["artifacts"]},
            )

            verify = trust_record.verify_record(paths["output"], "test-secret")
            self.assertTrue(verify["ok"])
            self.assertEqual(verify["verification_status"], "verified")

    def test_creates_public_verifiable_ed25519_record(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = self.make_artifacts(root)
            private_key_path = root / "review-signing-key.pem"
            write_ed25519_private_key(private_key_path)
            public_key_path = root / "review-public-key.json"
            with redirect_stdout(StringIO()):
                result = trust_record.main([
                    "--repo-root",
                    str(root),
                    "--evidence-package",
                    str(paths["evidence_response"]),
                    "--customer-report",
                    str(paths["report_response"]),
                    "--signing-secret",
                    "test-secret",
                    "--ed25519-private-key",
                    str(private_key_path),
                    "--public-key-output",
                    str(public_key_path),
                    "--json",
                ])
            self.assertEqual(result, 0)
            record = json.loads(paths["output"].read_text(encoding="utf-8"))
            self.assertEqual(record["signature"]["algorithm"], "Ed25519")
            self.assertEqual(record["signature"]["verification_method"], "public_key_ed25519")
            self.assertTrue(record["signature"]["value"].startswith("ed25519:"))
            self.assertTrue(record["signature"]["public_key"].startswith("ed25519:"))
            self.assertEqual(
                record["signature"]["public_key_sha256"],
                json.loads(public_key_path.read_text(encoding="utf-8"))["public_key_sha256"],
            )

            embedded_verify = trust_record.verify_record(paths["output"])
            self.assertTrue(embedded_verify["ok"])
            self.assertEqual(embedded_verify["signature_algorithm"], "Ed25519")
            self.assertTrue(embedded_verify["signature_verified"])
            self.assertTrue(embedded_verify["public_key_sha256_verified"])

            explicit_verify = trust_record.verify_record(paths["output"], public_key=str(public_key_path))
            self.assertTrue(explicit_verify["ok"])

            wrong_key_path = root / "wrong-public-key.json"
            wrong_private = write_ed25519_private_key(root / "wrong-private-key.pem")
            trust_record.write_ed25519_public_key(wrong_key_path, wrong_private, "wrong-key")
            wrong_verify = trust_record.verify_record(paths["output"], public_key=str(wrong_key_path))
            self.assertFalse(wrong_verify["ok"])
            self.assertEqual(wrong_verify["verification_status"], "mismatch")
            self.assertFalse(wrong_verify["signature_verified"])

    def test_external_assurance_evidence_upgrades_only_bound_claims(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = self.make_artifacts(root)
            external_path = root / "external-assurance.json"
            external_path.write_text(json.dumps(external_assurance_payload(), indent=2, sort_keys=True), encoding="utf-8")
            with redirect_stdout(StringIO()):
                result = trust_record.main([
                    "--repo-root",
                    str(root),
                    "--evidence-package",
                    str(paths["evidence_response"]),
                    "--customer-report",
                    str(paths["report_response"]),
                    "--external-assurance-evidence",
                    str(external_path),
                    "--signing-secret",
                    "test-secret",
                    "--json",
                ])
            self.assertEqual(result, 0)
            record = json.loads(paths["output"].read_text(encoding="utf-8"))
            self.assertEqual(
                record["external_assurance_evidence"]["profile"],
                "agent_capsule.external_assurance_evidence.v1",
            )
            self.assertEqual(
                record["external_assurance_evidence"]["source_sha256"],
                trust_record.sha256_file(external_path),
            )
            matrix = record["assurance_matrix"]
            self.assertTrue(matrix["external_certification"]["trace_certified"])
            self.assertTrue(matrix["external_certification"]["cmcp_certified"])
            self.assertTrue(matrix["external_certification"]["slsa_attested"])
            self.assertTrue(matrix["external_certification"]["sbom_aibom_attested"])
            self.assertTrue(matrix["external_certification"]["cbom_attested"])
            self.assertTrue(matrix["external_certification"]["transparency_anchored"])
            self.assertTrue(matrix["external_certification"]["hardware_attested"])
            self.assertTrue(matrix["checks"]["trace_evidence"]["external_trace_certified"])
            self.assertTrue(matrix["checks"]["tool_policy_enforcement"]["external_cmcp_certified"])
            self.assertTrue(matrix["checks"]["supply_chain_provenance"]["external_slsa_attested"])
            self.assertTrue(matrix["checks"]["supply_chain_provenance"]["external_sbom_aibom_attested"])
            self.assertTrue(matrix["checks"]["supply_chain_provenance"]["external_cbom_attested"])
            self.assertTrue(matrix["checks"]["supply_chain_provenance"]["external_transparency_anchored"])
            self.assertIn(
                "external_assurance_evidence.transparency_anchoring",
                matrix["checks"]["supply_chain_provenance"]["evidence"],
            )
            self.assertEqual(matrix["checks"]["protocol_gateway_attestation"]["status"], "external_cmcp_gateway_attested")
            self.assertEqual(matrix["checks"]["hardware_attestation"]["status"], "hardware_attested")
            self.assertEqual(matrix["checks"]["a2a_delegation"]["status"], "signed_delegation_bound")
            self.assertEqual(matrix["checks"]["hitl_approval_controls"]["status"], "externally_audited_policy_response")
            self.assertEqual(matrix["checks"]["workload_identity"]["status"], "external_identity_bound")
            self.assertTrue(record["claims"]["external_slsa_attested"])
            self.assertTrue(record["claims"]["external_sbom_aibom_attested"])
            self.assertTrue(record["claims"]["external_cbom_attested"])
            self.assertTrue(record["claims"]["external_transparency_anchored"])
            self.assertTrue(record["trace_claim"]["external_trace_certified"])
            self.assertTrue(record["gateway_claim"]["external_cmcp_certified"])
            self.assertTrue(record["gateway_claim"]["cmcp_gateway_attested"])

    def test_rejects_source_checkout_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = self.make_artifacts(root, execution_mode="source_checkout_example")
            with self.assertRaises(SystemExit) as raised:
                with redirect_stdout(StringIO()):
                    trust_record.main([
                        "--repo-root",
                        str(root),
                        "--evidence-package",
                        str(paths["evidence_response"]),
                        "--customer-report",
                        str(paths["report_response"]),
                        "--signing-secret",
                        "test-secret",
                    ])
            self.assertIn("real local agent", str(raised.exception))

    def test_verify_fails_with_wrong_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = self.make_artifacts(root)
            with redirect_stdout(StringIO()):
                result = trust_record.main([
                    "--repo-root",
                    str(root),
                    "--evidence-package",
                    str(paths["evidence_response"]),
                    "--customer-report",
                    str(paths["report_response"]),
                    "--signing-secret",
                    "test-secret",
                ])
            self.assertEqual(result, 0)
            verify = trust_record.verify_record(paths["output"], "wrong-secret")
            self.assertFalse(verify["ok"])
            self.assertEqual(verify["verification_status"], "mismatch")


if __name__ == "__main__":
    unittest.main()
