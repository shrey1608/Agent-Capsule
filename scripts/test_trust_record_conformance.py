#!/usr/bin/env python3
"""Tests for enterprise trust-record conformance validation."""

from __future__ import annotations

import importlib.util
import copy
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CREATE_SCRIPT = ROOT / "scripts" / "create-enterprise-trust-record.py"
CONFORMANCE_SCRIPT = ROOT / "scripts" / "trust-record-conformance.py"
MANIFEST_HASH = "sha256:" + ("a" * 64)


def load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


trust_record = load_script("enterprise_trust_record_for_conformance_tests", CREATE_SCRIPT)
conformance = load_script("trust_record_conformance", CONFORMANCE_SCRIPT)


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


class TrustRecordConformanceTests(unittest.TestCase):
    def make_record(
        self,
        root: Path,
        signing_secret: str = "test-secret",
        external_assurance: bool = False,
        ed25519_private_key: Path | None = None,
        public_key_output: Path | None = None,
    ) -> Path:
        session = root / ".agent-capsule" / "review-sessions" / "session-001"
        package_id = "evidence_run_123_abcdef"
        evidence_artifact = session / "evidence" / ("%s.json" % package_id)
        policy_patch = session / "policy-patches" / ("%s.policy-patch.yaml" % package_id)
        customer_report = session / "customer-reports" / ("%s.customer-report.json" % package_id)

        evidence_sha = write_with_sidecar(evidence_artifact, b'{"saved":"evidence"}')
        patch_sha = write_with_sidecar(policy_patch, b"patch_version: 1\nselected_action: redact\n")
        report_sha = write_with_sidecar(customer_report, b'{"saved":"customer-report"}')

        review_session = {
            "session_id": "session-001",
            "trace_dir": ".agent-capsule/review-sessions/session-001/traces",
        }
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
        output = session / "trust-records" / ("%s.enterprise-trust-record.json" % package_id)
        args = [
            "--repo-root",
            str(root),
            "--evidence-package",
            str(evidence_response_path),
            "--customer-report",
            str(report_response_path),
            "--signing-secret",
            signing_secret,
            "--output",
            str(output),
            "--json",
        ]
        if external_assurance:
            external_path = root / "external-assurance.json"
            external_path.write_text(json.dumps(external_assurance_payload(), indent=2, sort_keys=True), encoding="utf-8")
            args.extend(["--external-assurance-evidence", str(external_path)])
        if ed25519_private_key is not None:
            args.extend(["--ed25519-private-key", str(ed25519_private_key)])
        if public_key_output is not None:
            args.extend(["--public-key-output", str(public_key_output)])
        with redirect_stdout(StringIO()):
            result = trust_record.main(args)
        self.assertEqual(result, 0)
        return output

    def run_conformance(
        self,
        record: Path,
        signing_secret: str | None = "test-secret",
        ed25519_public_key: Path | None = None,
    ) -> tuple[int, dict[str, object]]:
        args = [str(record), "--json"]
        if signing_secret is not None:
            args.extend(["--signing-secret", signing_secret])
        if ed25519_public_key is not None:
            args.extend(["--ed25519-public-key", str(ed25519_public_key)])
        stdout = StringIO()
        with redirect_stdout(stdout):
            result = conformance.main(args)
        return result, json.loads(stdout.getvalue())

    def test_conformance_passes_for_generated_record(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            record = self.make_record(Path(temp))
            result, payload = self.run_conformance(record)
            self.assertEqual(result, 0)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["profile"], "agent_capsule.enterprise_trust_record.v1")
            self.assertEqual(payload["subject"]["execution_mode"], "real_agent")
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["trace_claim_profile"], "pass")
            self.assertEqual(checks["trace_claim_jwt_hash"], "pass")
            self.assertEqual(checks["gateway_claim_profile"], "pass")
            self.assertEqual(checks["gateway_claim_jwt_hash"], "pass")
            self.assertEqual(checks["gateway_claim_mode"], "pass")
            self.assertEqual(checks["gateway_claim_decision_audit_chain"], "pass")
            self.assertEqual(checks["gateway_claim_signed_decision_audit_chain"], "pass")
            self.assertEqual(checks["assurance_matrix_profile"], "pass")
            self.assertEqual(checks["assurance_matrix_checks"], "pass")
            self.assertEqual(checks["assurance_matrix_policy_gateway"], "pass")
            self.assertEqual(checks["agent_manifest_supply_chain_fields"], "pass")
            self.assertEqual(checks["assurance_matrix_supply_chain"], "pass")
            self.assertEqual(checks["assurance_matrix_model_configuration"], "pass")
            self.assertEqual(checks["assurance_matrix_prompt_tool_inventory"], "pass")
            self.assertEqual(checks["assurance_matrix_retrieval_corpus_inventory"], "pass")
            self.assertEqual(checks["assurance_matrix_memory_baseline_inventory"], "pass")
            self.assertEqual(checks["assurance_matrix_delegation_chain_inventory"], "pass")
            self.assertEqual(checks["assurance_matrix_hitl_policy_inventory"], "pass")
            self.assertEqual(checks["assurance_matrix_a2a_delegation"], "pass")
            self.assertEqual(checks["assurance_matrix_hitl"], "pass")
            self.assertEqual(checks["assurance_matrix_workload_identity"], "pass")
            self.assertEqual(checks["assurance_matrix_hardware"], "pass")
            readiness = payload["trace_tests_readiness"]
            self.assertEqual(readiness["profile"], "agent_capsule.trace_tests_readiness.v1")
            self.assertEqual(readiness["source_baseline"]["repo"], "trace-tests")
            self.assertFalse(readiness["external_trace_certification_claimed"])
            modules = {item["id"]: item for item in readiness["modules"]}
            self.assertEqual({"TR-ENV", "TR-SIG", "TR-RTE", "TR-POL", "TR-TXN", "TR-ANC", "TR-SCA"}, set(modules))
            self.assertEqual(modules["TR-ENV"]["status"], "covered")
            self.assertEqual(modules["TR-SIG"]["status"], "covered")
            self.assertEqual(modules["TR-RTE"]["status"], "not_claimed")
            self.assertEqual(modules["TR-POL"]["status"], "partial")
            self.assertEqual(modules["TR-TXN"]["status"], "partial")
            self.assertEqual(modules["TR-ANC"]["status"], "not_claimed")
            self.assertEqual(modules["TR-SCA"]["status"], "covered")

    def test_conformance_verifies_public_ed25519_signature(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            private_key_path = root / "review-signing-key.pem"
            write_ed25519_private_key(private_key_path)
            public_key_path = root / "review-public-key.json"
            record = self.make_record(
                root,
                ed25519_private_key=private_key_path,
                public_key_output=public_key_path,
            )

            result, payload = self.run_conformance(record, signing_secret=None)
            self.assertEqual(result, 0)
            self.assertTrue(payload["ok"])
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["signature_algorithm"], "pass")
            self.assertEqual(checks["signature_public_key"], "pass")
            self.assertEqual(checks["signature_public_key_sha256"], "pass")
            self.assertEqual(checks["signature_verified"], "pass")
            modules = {item["id"]: item for item in payload["trace_tests_readiness"]["modules"]}
            self.assertEqual(modules["TR-SIG"]["status"], "covered")

            result, payload = self.run_conformance(
                record,
                signing_secret=None,
                ed25519_public_key=public_key_path,
            )
            self.assertEqual(result, 0)
            self.assertTrue(payload["ok"])

    def test_conformance_fails_with_wrong_ed25519_public_key(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            private_key_path = root / "review-signing-key.pem"
            write_ed25519_private_key(private_key_path)
            record = self.make_record(root, ed25519_private_key=private_key_path)
            wrong_private = write_ed25519_private_key(root / "wrong-private-key.pem")
            wrong_public_key = root / "wrong-public-key.json"
            trust_record.write_ed25519_public_key(wrong_public_key, wrong_private, "wrong-key")

            result, payload = self.run_conformance(
                record,
                signing_secret=None,
                ed25519_public_key=wrong_public_key,
            )
            self.assertEqual(result, 1)
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["signature_public_key_sha256"], "fail")
            self.assertEqual(checks["signature_verified"], "fail")

    def test_conformance_passes_for_external_assurance_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            record = self.make_record(Path(temp), external_assurance=True)
            result, payload = self.run_conformance(record)
            self.assertEqual(result, 0)
            self.assertTrue(payload["ok"])
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["external_assurance_evidence_profile"], "pass")
            self.assertEqual(checks["trace_claim_external_certification"], "pass")
            self.assertEqual(checks["gateway_claim_mode"], "pass")
            self.assertEqual(checks["assurance_matrix_trace_external"], "pass")
            self.assertEqual(checks["assurance_matrix_policy_gateway"], "pass")
            self.assertEqual(checks["assurance_matrix_supply_chain"], "pass")
            self.assertEqual(checks["assurance_matrix_hardware"], "pass")
            self.assertEqual(checks["assurance_matrix_external_certification"], "pass")
            readiness = payload["trace_tests_readiness"]
            self.assertTrue(readiness["external_trace_certification_claimed"])
            self.assertEqual(readiness["status"], "external_trace_evidence_attached")
            modules = {item["id"]: item for item in readiness["modules"]}
            self.assertEqual(modules["TR-RTE"]["status"], "external_evidence_attached")
            self.assertEqual(modules["TR-POL"]["status"], "external_evidence_attached")
            self.assertEqual(modules["TR-ANC"]["status"], "external_evidence_attached")

    def test_conformance_rejects_external_claim_without_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            record_path = self.make_record(Path(temp))
            record = json.loads(record_path.read_text(encoding="utf-8"))
            unsigned = dict(record)
            unsigned.pop("signature", None)
            unsigned.pop("external_assurance_evidence", None)
            unsigned["trace_claim"] = {
                **unsigned["trace_claim"],
                "external_trace_certified": True,
            }
            unsigned["gateway_claim"] = {
                **unsigned["gateway_claim"],
                "external_cmcp_certified": True,
                "cmcp_gateway_attested": True,
            }
            matrix = copy.deepcopy(unsigned["assurance_matrix"])
            matrix["checks"]["trace_evidence"]["external_trace_certified"] = True
            matrix["checks"]["tool_policy_enforcement"]["external_cmcp_certified"] = True
            matrix["checks"]["protocol_gateway_attestation"]["cmcp_gateway_attested"] = True
            matrix["checks"]["supply_chain_provenance"]["external_slsa_attested"] = True
            matrix["checks"]["supply_chain_provenance"]["external_sbom_aibom_attested"] = True
            matrix["checks"]["supply_chain_provenance"]["external_cbom_attested"] = True
            matrix["checks"]["supply_chain_provenance"]["external_transparency_anchored"] = True
            matrix["checks"]["hardware_attestation"]["hardware_attestation_included"] = True
            matrix["checks"]["hardware_attestation"]["external_hardware_attested"] = True
            matrix["external_certification"] = {
                "trace_certified": True,
                "cmcp_certified": True,
                "slsa_attested": True,
                "sbom_aibom_attested": True,
                "cbom_attested": True,
                "transparency_anchored": True,
                "hardware_attested": True,
            }
            unsigned["assurance_matrix"] = matrix
            resigned = trust_record.sign_record(unsigned, "test-secret", "resigned-test")
            trust_record.write_record(record_path, resigned)

            result, payload = self.run_conformance(record_path)
            self.assertEqual(result, 1)
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["trace_claim_external_certification"], "fail")
            self.assertEqual(checks["gateway_claim_mode"], "fail")
            self.assertEqual(checks["assurance_matrix_trace_external"], "fail")
            self.assertEqual(checks["assurance_matrix_policy_gateway"], "fail")
            self.assertEqual(checks["assurance_matrix_supply_chain"], "fail")
            self.assertEqual(checks["assurance_matrix_external_certification"], "fail")

    def test_conformance_fails_with_wrong_signing_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            record = self.make_record(Path(temp))
            result, payload = self.run_conformance(record, signing_secret="wrong-secret")
            self.assertEqual(result, 1)
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["signature_verified"], "fail")
            self.assertEqual(checks["agent_manifest_hash"], "pass")
            self.assertEqual(checks["trace_claim_profile"], "pass")
            self.assertEqual(checks["gateway_claim_profile"], "pass")

    def test_conformance_rejects_source_checkout_marker_even_when_resigned(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            record_path = self.make_record(Path(temp))
            record = json.loads(record_path.read_text(encoding="utf-8"))
            unsigned = dict(record)
            unsigned.pop("signature", None)
            unsigned["subject"] = {
                **unsigned["subject"],
                "execution_mode": "source_checkout_example",
                "evaluation_path": "source_checkout_validation",
            }
            unsigned["claims"] = {
                **unsigned["claims"],
                "real_agent_execution": False,
            }
            resigned = trust_record.sign_record(unsigned, "test-secret", "resigned-test")
            trust_record.write_record(record_path, resigned)

            result, payload = self.run_conformance(record_path)
            self.assertEqual(result, 1)
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["subject_real_agent"], "fail")
            self.assertEqual(checks["subject_customer_path"], "fail")
            self.assertEqual(checks["claim_real_agent"], "fail")
            self.assertEqual(checks["no_source_checkout_markers"], "fail")

    def test_conformance_rejects_configured_unsigned_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            record_path = self.make_record(Path(temp))
            record = json.loads(record_path.read_text(encoding="utf-8"))
            unsigned = dict(record)
            unsigned.pop("signature", None)
            unsigned["agent_manifest"] = {
                **unsigned["agent_manifest"],
                "signature_present": False,
            }
            unsigned["claims"] = {
                **unsigned["claims"],
                "manifest_signature_present": False,
            }
            resigned = trust_record.sign_record(unsigned, "test-secret", "resigned-test")
            trust_record.write_record(record_path, resigned)

            result, payload = self.run_conformance(record_path)
            self.assertEqual(result, 1)
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["agent_manifest_signed"], "fail")
            self.assertEqual(checks["claim_manifest_signed"], "fail")

    def test_conformance_rejects_missing_assurance_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            record_path = self.make_record(Path(temp))
            record = json.loads(record_path.read_text(encoding="utf-8"))
            unsigned = dict(record)
            unsigned.pop("signature", None)
            unsigned.pop("assurance_matrix", None)
            resigned = trust_record.sign_record(unsigned, "test-secret", "resigned-test")
            trust_record.write_record(record_path, resigned)

            result, payload = self.run_conformance(record_path)
            self.assertEqual(result, 1)
            checks = {item["id"]: item["status"] for item in payload["checks"]}
            self.assertEqual(checks["assurance_matrix_profile"], "fail")
            self.assertEqual(checks["assurance_matrix_checks"], "fail")


if __name__ == "__main__":
    unittest.main()
