#!/usr/bin/env python3
"""Tests for receiver-side enterprise buyer packet verification."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / "scripts" / "verify-enterprise-buyer-packet.py"


class EnterpriseBuyerPacketVerifierTests(unittest.TestCase):
    def test_verifies_directory_with_packet_local_public_key(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            conformance = write_fake_conformance(root / "fake-conformance.py")
            packet_dir = make_buyer_packet(root / "buyer-packet", signature_mode="ed25519_public_key")

            result = run_verifier([str(packet_dir), "--json"], conformance)

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], "verified")
        self.assertTrue(payload["signature_verification"]["independently_verified"])
        self.assertEqual(payload["signature_verification"]["mode"], "ed25519_public_key")
        self.assertEqual(payload["integration_packet"]["artifacts_checked"], 1)
        self.assertEqual(payload["agentrust_capability_matrix"]["status"], "passed")
        self.assertEqual(payload["readiness_report"]["overall_status"], "enterprise_pilot_ready")

    def test_verifies_nested_zip_packet(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            conformance = write_fake_conformance(root / "fake-conformance.py")
            packet_dir = make_buyer_packet(root / "buyer-packet", signature_mode="ed25519_public_key")
            zip_path = root / "buyer-packet.enterprise-buyer-packet.zip"
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(packet_dir.rglob("*")):
                    if path.is_file():
                        archive.write(path, path.relative_to(packet_dir.parent).as_posix())

            result = run_verifier([str(zip_path), "--json"], conformance)

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["extracted_from_zip"])
        self.assertIn("/buyer-packet", payload["packet_dir"])

    def test_rejects_received_packet_with_signed_local_url(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            conformance = write_fake_conformance(root / "fake-conformance.py")
            packet_dir = make_buyer_packet(root / "buyer-packet", signature_mode="ed25519_public_key")
            (packet_dir / "unsafe-link.txt").write_text("http://127.0.0.1:3021/?bridge=x&jwt=secret-token\n", encoding="utf-8")

            result = run_verifier([str(packet_dir), "--json"], conformance)

        self.assertNotEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["ok"])
        failed = [check for check in payload["checks"] if check["status"] == "fail"]
        self.assertTrue(any(check["id"] == "recipient_safety_rescan" for check in failed))

    def test_require_public_signature_rejects_hmac_only_packet(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            conformance = write_fake_conformance(root / "fake-conformance.py")
            packet_dir = make_buyer_packet(root / "buyer-packet", signature_mode="hs256_private_secret")

            warning_result = run_verifier([str(packet_dir), "--json"], conformance)
            strict_result = run_verifier([str(packet_dir), "--json", "--require-public-signature"], conformance)

        self.assertEqual(warning_result.returncode, 0, warning_result.stderr)
        warning_payload = json.loads(warning_result.stdout)
        self.assertEqual(warning_payload["status"], "verified_with_warnings")
        self.assertNotEqual(strict_result.returncode, 0)
        strict_payload = json.loads(strict_result.stdout)
        self.assertFalse(strict_payload["ok"])
        self.assertTrue(any(check["id"] == "require_public_signature" for check in strict_payload["checks"]))

    def test_require_agentrust_public_baseline_rejects_missing_verification(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            conformance = write_fake_conformance(root / "fake-conformance.py")
            packet_dir = make_buyer_packet(root / "buyer-packet", signature_mode="ed25519_public_key")

            result = run_verifier([str(packet_dir), "--json", "--require-agentrust-public-baseline"], conformance)

        self.assertNotEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["ok"])
        self.assertTrue(
            any(check["id"] == "agentrust_public_baseline_verification" for check in payload["checks"])
        )

    def test_required_agentrust_public_baseline_passes_with_packet_local_verification(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            conformance = write_fake_conformance(root / "fake-conformance.py")
            packet_dir = make_buyer_packet(
                root / "buyer-packet",
                signature_mode="ed25519_public_key",
                public_baseline_verification=True,
                receipt_requires_public_baseline=True,
            )

            result = run_verifier([str(packet_dir), "--json", "--require-agentrust-public-baseline"], conformance)

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(
            payload["agentrust_capability_matrix"]["public_baseline_verification"]["status"],
            "passed",
        )
        self.assertTrue(
            any(
                check["id"] == "agentrust_public_baseline_verification"
                and check["status"] == "pass"
                for check in payload["checks"]
            )
        )


def run_verifier(args: list[str], conformance: Path) -> subprocess.CompletedProcess[str]:
    command_env = os.environ.copy()
    command_env["AGENT_CAPSULE_TRUST_RECORD_CONFORMANCE"] = str(conformance)
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        cwd=ROOT,
        env=command_env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def make_buyer_packet(
    packet_dir: Path,
    *,
    signature_mode: str,
    public_baseline_verification: bool = False,
    receipt_requires_public_baseline: bool = False,
) -> Path:
    packet_dir.mkdir(parents=True)
    integration_dir = packet_dir / "agentrust-integration-packets" / "packet-001"
    artifacts_dir = integration_dir / "artifacts"
    artifacts_dir.mkdir(parents=True)
    trust_record = artifacts_dir / "record.enterprise-trust-record.json"
    write_json(
        trust_record,
        {
            "record_type": "agent_capsule.enterprise_trust_record",
            "record_version": 1,
            "package_id": "evidence_run_invoice_agent_001",
        },
    )
    trust_record_sha = sha256_file(trust_record)
    integration_yaml = integration_dir / "integration.yaml"
    integration_yaml.write_text("name: Agent Capsule Local Evidence Bridge\n", encoding="utf-8")
    (integration_dir / "README.md").write_text("# Agent Capsule Integration Packet\n", encoding="utf-8")
    write_json(
        integration_dir / "ARTIFACTS.json",
        {
            "packet_type": "agent_capsule.agentrust_integration_packet",
            "packet_version": 1,
            "integration_yaml_sha256": sha256_file(integration_yaml),
            "integration_manifest": {
                "name": "Agent Capsule Local Evidence Bridge",
                "vendor": "Agent Capsule",
                "integrates_with": ["agent-manifest"],
                "description": "Creates local evidence packets for real AI agent reviews.",
                "maintainer": {"github": "agent-capsule"},
                "repository": "https://github.com/agent-capsule/agent-capsule",
                "license": "MIT",
                "tier": "community",
            },
            "agenttrust_integration_schema": {"status": "passes_local_schema_guard"},
            "assurance_matrix": {
                "profile": "agent_capsule.enterprise_assurance_matrix.v1",
                "external_certification": {
                    "trace_certified": False,
                    "cmcp_certified": False,
                    "hardware_attested": False,
                },
            },
            "external_assurance_evidence": None,
            "gateway_claim": {
                "profile": "agent_capsule.gateway_claim.v1",
                "decision_audit_chain_profile": "agent_capsule.gateway_decision_audit_chain.v1",
                "decision_chain_root_sha256": "sha256:" + ("c" * 64),
                "decision_chain_tip_sha256": "sha256:" + ("d" * 64),
                "decision_count": 1,
            },
            "non_certification": {
                "external_trace_certified": False,
                "external_cmcp_certified": False,
                "hardware_attestation_included": False,
            },
            "trust_record": {
                "kind": "enterprise_trust_record",
                "packet_path": "artifacts/record.enterprise-trust-record.json",
                "sha256": trust_record_sha,
            },
            "artifacts": [],
        },
    )
    public_key_artifact = None
    if signature_mode == "ed25519_public_key":
        public_key_artifact = packet_dir / "public-verification" / "trust-record-ed25519-public-key.json"
        write_json(
            public_key_artifact,
            {
                "key_type": "Ed25519",
                "key_id": "review-key",
                "public_key": "ed25519:" + ("A" * 43),
                "public_key_sha256": "sha256:" + ("b" * 64),
            },
        )
    checks = [{"id": "signed_payload_hash", "status": "pass"}]
    if signature_mode == "ed25519_public_key":
        checks.extend(
            [
                {"id": "signature_public_key_sha256", "status": "pass"},
                {"id": "signature_verified", "status": "pass"},
            ]
        )
    write_json(
        packet_dir / "trust-record-conformance.json",
        {
            "ok": True,
            "profile": "agent_capsule.enterprise_trust_record.v1",
            "record_sha256": trust_record_sha,
            "summary": "3/3 checks passed",
            "checks": checks,
        },
    )
    write_json(
        packet_dir / "agentrust-integration-packet.verify.json",
        {"ok": True, "packet_dir": str(integration_dir), "artifacts_checked": 1},
    )
    write_json(
        packet_dir / "agentrust-parity-audit.json",
        {
            "audit_type": "agent_capsule.agentrust_parity_audit",
            "status": "passed",
            "checks": [{"id": "static_coverage", "status": "passed"}],
        },
    )
    (packet_dir / "agentrust-parity-audit.md").write_text("# AgentTrust Parity Audit\n", encoding="utf-8")
    baseline_verification = {
        "verification_type": "agent_capsule.agentrust_public_baseline_verification",
        "verification_version": 1,
        "status": "passed",
        "source": "https://api.github.com/orgs/agentrust-io/repos?per_page=100&sort=full_name",
        "expected_repo_count": 10,
        "observed_repo_count": 10,
        "matched_repo_count": 10,
        "expected_repos": [
            ".github",
            "agent-manifest",
            "agentrust-io.github.io",
            "awesome-ai-governance",
            "cmcp",
            "demos",
            "examples",
            "integrations",
            "trace-spec",
            "trace-tests",
        ],
        "matched_repos": [
            ".github",
            "agent-manifest",
            "agentrust-io.github.io",
            "awesome-ai-governance",
            "cmcp",
            "demos",
            "examples",
            "integrations",
            "trace-spec",
            "trace-tests",
        ],
        "new_live_repos": [],
        "missing_from_live": [],
    }
    matrix_payload = {
        "report_type": "agent_capsule.agentrust_capability_matrix",
        "status": "passed",
        "summary": {"advantage": 1, "covered": 1},
        "rows": [{"id": "recipient_verifiable_buyer_packet", "status": "advantage"}],
    }
    if public_baseline_verification:
        matrix_payload["agentrust_public_baseline_verification"] = baseline_verification
    write_json(
        packet_dir / "agentrust-capability-matrix.json",
        matrix_payload,
    )
    (packet_dir / "agentrust-capability-matrix.md").write_text("# AgentTrust Capability Matrix\n", encoding="utf-8")
    write_json(
        packet_dir / "enterprise-pilot-readiness.json",
        {
            "report_type": "agent_capsule.enterprise_pilot_readiness_report",
            "overall_status": "enterprise_pilot_ready",
            "required_actions": [],
        },
    )
    (packet_dir / "enterprise-pilot-readiness.md").write_text("# Enterprise Pilot Readiness\n", encoding="utf-8")
    write_json(
        packet_dir / "ENTERPRISE_BUYER_PACKET_SAFETY.json",
        {
            "receipt_type": "agent_capsule.enterprise_buyer_packet_safety_scan",
            "receipt_version": 1,
            "status": "passed",
            "problems": [],
        },
    )
    receipt_matrix = {
        "json": sender_path("agentrust-capability-matrix.json"),
        "markdown": sender_path("agentrust-capability-matrix.md"),
        "status": "passed",
        "public_baseline_verification_required": receipt_requires_public_baseline,
    }
    if public_baseline_verification:
        receipt_matrix["public_baseline_verification"] = baseline_verification
    write_json(
        packet_dir / "ENTERPRISE_BUYER_PACKET_RECEIPT.json",
        {
            "receipt_type": "agent_capsule.enterprise_buyer_packet_receipt",
            "receipt_version": 1,
            "status": "ready_to_send",
            "send_status": "enterprise_pilot_ready_packet_created",
            "strict_status": "passed",
            "trust_record_sha256": trust_record_sha,
            "public_key_artifact": sender_path("public-verification/trust-record-ed25519-public-key.json") if public_key_artifact else None,
            "conformance": {
                "path": sender_path("trust-record-conformance.json"),
                "ok": True,
                "signature_verification": {
                    "mode": signature_mode,
                    "signature_verified": "pass" if signature_mode == "ed25519_public_key" else "not_requested",
                    "public_key_artifact": sender_path("public-verification/trust-record-ed25519-public-key.json")
                    if public_key_artifact
                    else None,
                },
            },
            "integration_packet": {
                "packet_dir": sender_path("agentrust-integration-packets/packet-001"),
                "verify_result": sender_path("agentrust-integration-packet.verify.json"),
                "artifacts_checked": 1,
            },
            "agentrust_parity": {
                "json": sender_path("agentrust-parity-audit.json"),
                "markdown": sender_path("agentrust-parity-audit.md"),
                "status": "passed",
            },
            "agentrust_capability_matrix": receipt_matrix,
            "readiness_report": {
                "json": sender_path("enterprise-pilot-readiness.json"),
                "markdown": sender_path("enterprise-pilot-readiness.md"),
                "overall_status": "enterprise_pilot_ready",
                "required_actions": [],
            },
            "send_only": ["enterprise_buyer_packet_dir", "sendable_zip", "enterprise buyer packet receipt"],
            "do_not_send": [
                "private review links",
                "review access JWTs or bearer tokens",
                "Ed25519 private keys",
                "raw .agent-capsule review session directories",
                "local service logs",
            ],
            "not_a_substitute_for": ["third-party AgentTrust acceptance", "customer procurement approval"],
        },
    )
    return packet_dir


def sender_path(relative: str) -> str:
    return "/sender/machine/buyer-packet/%s" % relative


def write_fake_conformance(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import hashlib, json, sys\n"
        "record = sys.argv[1]\n"
        "digest = 'sha256:' + hashlib.sha256(open(record, 'rb').read()).hexdigest()\n"
        "checks = [{'id': 'signed_payload_hash', 'status': 'pass'}]\n"
        "if '--ed25519-public-key' in sys.argv:\n"
        "    checks.extend([\n"
        "        {'id': 'signature_public_key_sha256', 'status': 'pass'},\n"
        "        {'id': 'signature_verified', 'status': 'pass'},\n"
        "    ])\n"
        "print(json.dumps({'ok': True, 'record_sha256': digest, 'checks': checks}, indent=2, sort_keys=True))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
