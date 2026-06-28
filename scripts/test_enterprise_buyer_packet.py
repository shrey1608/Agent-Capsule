#!/usr/bin/env python3
"""Tests for enterprise buyer packet wrapper behavior."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "scripts" / "create-enterprise-buyer-packet.sh"


class EnterpriseBuyerPacketWrapperTests(unittest.TestCase):
    def test_dry_run_prints_buyer_packet_flow(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = write_trust_record(root / "record.enterprise-trust-record.json")

            result = run_wrapper(["--trust-record", str(record), "--dry-run"])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Enterprise buyer packet", result.stdout)
        self.assertIn("agent_capsule.enterprise_buyer_packet_receipt", result.stdout)
        self.assertIn("trust-record-conformance.py", result.stdout)
        self.assertIn("create-agentrust-integration-packet.py", result.stdout)
        self.assertIn("agentrust-parity-audit.py", result.stdout)
        self.assertIn("agentrust-capability-matrix.py", result.stdout)
        self.assertIn("enterprise-pilot-readiness-report.py", result.stdout)
        self.assertIn("Dry run complete", result.stdout)

    def test_creates_receipt_and_self_contained_zip_with_stubbed_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = write_trust_record(root / "record.enterprise-trust-record.json")
            conformance = write_fake_conformance(root / "conformance.py")
            packet = write_fake_packet(root / "packet.py")
            report = write_fake_report(root / "report.py")
            parity = write_fake_parity(root / "parity.py")
            matrix = write_fake_matrix(root / "matrix.py")
            receipt = root / "receipt.json"
            output_root = root / "buyer-packets"

            result = run_wrapper(
                [
                    "--trust-record",
                    str(record),
                    "--output-root",
                    str(output_root),
                    "--receipt-output",
                    str(receipt),
                    "--signing-secret",
                    "test-secret",
                ],
                env={
                    "AGENT_CAPSULE_TRUST_RECORD_CONFORMANCE": str(conformance),
                    "AGENT_CAPSULE_CREATE_AGENTTRUST_PACKET": str(packet),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT": str(report),
                    "AGENT_CAPSULE_AGENTTRUST_PARITY_AUDIT": str(parity),
                    "AGENT_CAPSULE_AGENTTRUST_CAPABILITY_MATRIX": str(matrix),
                    "FAKE_ENTERPRISE_STATUS": "enterprise_pilot_ready",
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.enterprise_buyer_packet_receipt")
            self.assertEqual(payload["status"], "ready_to_send")
            self.assertEqual(payload["send_status"], "enterprise_pilot_ready_packet_created")
            self.assertEqual(payload["strict_status"], "passed")
            self.assertTrue(payload["signing_secret_provided"])
            self.assertTrue(payload["conformance"]["ok"])
            self.assertEqual(payload["integration_packet"]["artifacts_checked"], 6)
            self.assertEqual(payload["agentrust_parity"]["status"], "passed")
            self.assertGreaterEqual(payload["agentrust_parity"]["check_count"], 1)
            self.assertEqual(payload["agentrust_parity"]["failed_check_count"], 0)
            self.assertEqual(payload["agentrust_capability_matrix"]["status"], "passed")
            self.assertGreaterEqual(payload["agentrust_capability_matrix"]["row_count"], 1)
            self.assertEqual(payload["readiness_report"]["overall_status"], "enterprise_pilot_ready")
            self.assertEqual(payload["safety"]["scan"], "required_before_zip_export")
            self.assertIn("external TRACE certification", " ".join(payload["not_a_substitute_for"]))
            self.assertIn("review access JWTs or bearer tokens", payload["do_not_send"])
            self.assertIn("private review links", payload["do_not_send"])
            self.assertIn("local service logs", payload["do_not_send"])
            self.assertNotIn("signed localhost URLs", payload["do_not_send"])
            self.assertNotIn("bridge logs", payload["do_not_send"])

            zip_path = Path(payload["sendable_zip"])
            self.assertTrue(zip_path.exists())
            with zipfile.ZipFile(zip_path) as archive:
                names = set(archive.namelist())
                self.assertTrue(any(name.endswith("/ENTERPRISE_BUYER_PACKET_RECEIPT.json") for name in names))
                self.assertTrue(any(name.endswith("/ENTERPRISE_BUYER_PACKET_SAFETY.json") for name in names))
                self.assertTrue(any(name.endswith("/agentrust-parity-audit.md") for name in names))
                self.assertTrue(any(name.endswith("/agentrust-parity-audit.json") for name in names))
                self.assertTrue(any(name.endswith("/agentrust-capability-matrix.md") for name in names))
                self.assertTrue(any(name.endswith("/agentrust-capability-matrix.json") for name in names))
                self.assertTrue(any(name.endswith("/enterprise-pilot-readiness.md") for name in names))
                self.assertTrue(any(name.endswith("/integration.yaml") for name in names))

    def test_includes_public_key_verification_in_buyer_packet(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = write_trust_record(root / "record.enterprise-trust-record.json")
            public_key = write_public_key(root / "review-public-key.json")
            conformance = write_fake_conformance(root / "conformance.py")
            packet = write_fake_packet(root / "packet.py")
            report = write_fake_report(root / "report.py")
            parity = write_fake_parity(root / "parity.py")
            matrix = write_fake_matrix(root / "matrix.py")
            receipt = root / "receipt.json"
            output_root = root / "buyer-packets"

            result = run_wrapper(
                [
                    "--trust-record",
                    str(record),
                    "--output-root",
                    str(output_root),
                    "--receipt-output",
                    str(receipt),
                    "--ed25519-public-key",
                    str(public_key),
                ],
                env={
                    "AGENT_CAPSULE_TRUST_RECORD_CONFORMANCE": str(conformance),
                    "AGENT_CAPSULE_CREATE_AGENTTRUST_PACKET": str(packet),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT": str(report),
                    "AGENT_CAPSULE_AGENTTRUST_PARITY_AUDIT": str(parity),
                    "AGENT_CAPSULE_AGENTTRUST_CAPABILITY_MATRIX": str(matrix),
                    "EXPECT_ED25519_PUBLIC_KEY": "1",
                    "FAKE_ENTERPRISE_STATUS": "enterprise_pilot_ready",
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--ed25519-public-key", result.stdout)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertFalse(payload["signing_secret_provided"])
            self.assertTrue(payload["ed25519_public_key_provided"])
            self.assertEqual(payload["conformance"]["signature_verification"]["mode"], "ed25519_public_key")
            self.assertEqual(payload["conformance"]["signature_verification"]["signature_verified"], "pass")
            public_key_artifact = Path(payload["public_key_artifact"])
            self.assertTrue(public_key_artifact.exists())
            self.assertEqual(
                json.loads(public_key_artifact.read_text(encoding="utf-8"))["public_key"],
                json.loads(public_key.read_text(encoding="utf-8"))["public_key"],
            )
            self.assertIn("Ed25519 private keys", payload["do_not_send"])
            self.assertIn("private review links", payload["do_not_send"])

            with zipfile.ZipFile(Path(payload["sendable_zip"])) as archive:
                names = set(archive.namelist())
                self.assertTrue(any(name.endswith("/public-verification/trust-record-ed25519-public-key.json") for name in names))

    def test_strict_mode_fails_when_enterprise_gaps_remain(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = write_trust_record(root / "record.enterprise-trust-record.json")
            conformance = write_fake_conformance(root / "conformance.py")
            packet = write_fake_packet(root / "packet.py")
            report = write_fake_report(root / "report.py")
            parity = write_fake_parity(root / "parity.py")
            matrix = write_fake_matrix(root / "matrix.py")
            receipt = root / "receipt.json"

            result = run_wrapper(
                [
                    "--trust-record",
                    str(record),
                    "--output-root",
                    str(root / "buyer-packets"),
                    "--receipt-output",
                    str(receipt),
                    "--require-enterprise-ready",
                ],
                env={
                    "AGENT_CAPSULE_TRUST_RECORD_CONFORMANCE": str(conformance),
                    "AGENT_CAPSULE_CREATE_AGENTTRUST_PACKET": str(packet),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT": str(report),
                    "AGENT_CAPSULE_AGENTTRUST_PARITY_AUDIT": str(parity),
                    "AGENT_CAPSULE_AGENTTRUST_CAPABILITY_MATRIX": str(matrix),
                    "FAKE_ENTERPRISE_STATUS": "single_run_customer_review_ready_enterprise_gaps",
                },
            )

            self.assertEqual(result.returncode, 1)
            self.assertIn("enterprise-ready handoff is blocked", result.stderr)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "ready_to_send_with_enterprise_gaps")
            self.assertEqual(payload["strict_status"], "failed_enterprise_required_gates")
            self.assertEqual(payload["readiness_report"]["required_action_count"], 1)
            self.assertTrue(Path(payload["sendable_zip"]).exists())

    def test_refuses_zip_when_packet_contains_signed_local_url(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = write_trust_record(root / "record.enterprise-trust-record.json")
            conformance = write_fake_conformance(root / "conformance.py")
            packet = write_fake_packet(root / "packet.py")
            report = write_fake_report(root / "report.py")
            parity = write_fake_parity(root / "parity.py")
            matrix = write_fake_matrix(root / "matrix.py")
            output_root = root / "buyer-packets"

            result = run_wrapper(
                [
                    "--trust-record",
                    str(record),
                    "--output-root",
                    str(output_root),
                ],
                env={
                    "AGENT_CAPSULE_TRUST_RECORD_CONFORMANCE": str(conformance),
                    "AGENT_CAPSULE_CREATE_AGENTTRUST_PACKET": str(packet),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT": str(report),
                    "AGENT_CAPSULE_AGENTTRUST_PARITY_AUDIT": str(parity),
                    "AGENT_CAPSULE_AGENTTRUST_CAPABILITY_MATRIX": str(matrix),
                    "FAKE_ENTERPRISE_STATUS": "enterprise_pilot_ready",
                    "FAKE_PACKET_UNSAFE": "signed-url",
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("enterprise buyer packet safety scan failed", result.stderr)
            self.assertIn("private review link", result.stderr)
            self.assertFalse(any(output_root.glob("*.enterprise-buyer-packet.zip")))

    def test_refuses_public_key_packet_when_signature_not_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            record = write_trust_record(root / "record.enterprise-trust-record.json")
            public_key = write_public_key(root / "review-public-key.json")
            conformance = write_fake_conformance(root / "conformance.py")
            packet = write_fake_packet(root / "packet.py")
            report = write_fake_report(root / "report.py")
            parity = write_fake_parity(root / "parity.py")
            matrix = write_fake_matrix(root / "matrix.py")

            result = run_wrapper(
                [
                    "--trust-record",
                    str(record),
                    "--output-root",
                    str(root / "buyer-packets"),
                    "--ed25519-public-key",
                    str(public_key),
                ],
                env={
                    "AGENT_CAPSULE_TRUST_RECORD_CONFORMANCE": str(conformance),
                    "AGENT_CAPSULE_CREATE_AGENTTRUST_PACKET": str(packet),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT": str(report),
                    "AGENT_CAPSULE_AGENTTRUST_PARITY_AUDIT": str(parity),
                    "AGENT_CAPSULE_AGENTTRUST_CAPABILITY_MATRIX": str(matrix),
                    "FAKE_ED25519_VERIFY_FAIL": "1",
                },
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Ed25519 public-key verification was requested", result.stderr)


def run_wrapper(args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    command_env = os.environ.copy()
    if env:
        command_env.update(env)
    return subprocess.run(
        ["bash", str(WRAPPER), *args],
        cwd=ROOT,
        env=command_env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def write_trust_record(path: Path) -> Path:
    path.write_text(
        json.dumps(
            {
                "record_type": "agent_capsule.enterprise_trust_record",
                "record_version": 1,
                "package_id": "evidence_run_invoice_agent_001",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def write_public_key(path: Path) -> Path:
    path.write_text(
        json.dumps(
            {
                "key_type": "Ed25519",
                "key_id": "review-key",
                "public_key": "ed25519:" + ("A" * 43),
                "public_key_sha256": "sha256:" + ("b" * 64),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def write_fake_conformance(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "if os.environ.get('EXPECT_ED25519_PUBLIC_KEY') == '1' and '--ed25519-public-key' not in sys.argv:\n"
        "    raise SystemExit('missing --ed25519-public-key')\n"
        "checks = [{'id': 'signature_algorithm', 'status': 'pass'}, {'id': 'signed_payload_hash', 'status': 'pass'}]\n"
        "if '--ed25519-public-key' in sys.argv and os.environ.get('FAKE_ED25519_VERIFY_FAIL') != '1':\n"
        "    checks.extend([\n"
        "        {'id': 'signature_public_key_sha256', 'status': 'pass'},\n"
        "        {'id': 'signature_verified', 'status': 'pass'},\n"
        "    ])\n"
        "elif '--signing-secret' in sys.argv:\n"
        "    checks.append({'id': 'signature_verified', 'status': 'pass'})\n"
        "payload = {\n"
        "    'ok': True,\n"
        "    'profile': 'agent_capsule.enterprise_trust_record.v1',\n"
        "    'record': sys.argv[1],\n"
        "    'record_sha256': 'sha256:' + 'a' * 64,\n"
        "    'package_id': 'evidence_run_invoice_agent_001',\n"
        "    'summary': '42/42 checks passed',\n"
        "    'checks': checks,\n"
        "}\n"
        "print(json.dumps(payload, indent=2, sort_keys=True))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def write_fake_packet(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "if '--verify' in sys.argv:\n"
        "    packet_dir = Path(sys.argv[sys.argv.index('--verify') + 1])\n"
        "    print(json.dumps({'ok': True, 'packet_dir': str(packet_dir), 'artifacts_checked': 6}, indent=2, sort_keys=True))\n"
        "    raise SystemExit(0)\n"
        "output_root = Path(sys.argv[sys.argv.index('--output-root') + 1])\n"
        "packet_dir = output_root / 'packet-001'\n"
        "packet_dir.mkdir(parents=True, exist_ok=True)\n"
        "(packet_dir / 'integration.yaml').write_text('name: Agent Capsule\\n', encoding='utf-8')\n"
        "(packet_dir / 'README.md').write_text('# Packet\\n', encoding='utf-8')\n"
        "(packet_dir / 'ARTIFACTS.json').write_text(json.dumps({'packet_type': 'agent_capsule.agentrust_integration_packet'}), encoding='utf-8')\n"
        "if os.environ.get('FAKE_PACKET_UNSAFE') == 'signed-url':\n"
        "    (packet_dir / 'unsafe.txt').write_text('http://127.0.0.1:3022?bridge=x&jwt=secret-token\\n', encoding='utf-8')\n"
        "print(json.dumps({\n"
        "    'ok': True,\n"
        "    'packet_dir': str(packet_dir),\n"
        "    'integration_yaml': str(packet_dir / 'integration.yaml'),\n"
        "    'artifact_manifest': str(packet_dir / 'ARTIFACTS.json'),\n"
        "    'trust_record_sha256': 'sha256:' + 'a' * 64,\n"
        "}, indent=2, sort_keys=True))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def write_fake_parity(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "output = sys.argv[sys.argv.index('--output') + 1] if '--output' in sys.argv else None\n"
        "payload = {\n"
        "    'audit_type': 'agent_capsule.agentrust_parity_audit',\n"
        "    'audit_version': 2,\n"
        "    'status': 'passed',\n"
        "    'scope': 'stubbed test parity audit',\n"
        "    'checks': [{'id': 'static_coverage', 'status': 'passed'}],\n"
        "    'record_audit': {\n"
        "        'status': 'passed',\n"
        "        'checks': [{'id': 'record_profile', 'status': 'passed'}],\n"
        "    },\n"
        "}\n"
        "if output:\n"
        "    from pathlib import Path\n"
        "    Path(output).write_text('# Stub parity audit\\n', encoding='utf-8')\n"
        "print(json.dumps(payload, indent=2, sort_keys=True))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def write_fake_matrix(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "output = sys.argv[sys.argv.index('--output') + 1] if '--output' in sys.argv else None\n"
        "markdown = sys.argv[sys.argv.index('--markdown') + 1] if '--markdown' in sys.argv else None\n"
        "payload = {\n"
        "    'report_type': 'agent_capsule.agentrust_capability_matrix',\n"
        "    'report_version': 1,\n"
        "    'status': 'passed',\n"
        "    'summary': {'advantage': 1, 'covered': 1, 'partial': 1, 'not_claimed': 1},\n"
        "    'rows': [\n"
        "        {'id': 'recipient_verifiable_buyer_packet', 'status': 'advantage'},\n"
        "        {'id': 'trace_runtime_evidence', 'status': 'covered'},\n"
        "    ],\n"
        "    'non_claims': ['No third-party AgentTrust acceptance is claimed.'],\n"
        "}\n"
        "if output:\n"
        "    Path(output).write_text(json.dumps(payload, indent=2, sort_keys=True) + '\\n', encoding='utf-8')\n"
        "if markdown:\n"
        "    Path(markdown).write_text('# AgentTrust Capability Matrix\\n', encoding='utf-8')\n"
        "print(json.dumps(payload, indent=2, sort_keys=True))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def write_fake_report(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "status = os.environ.get('FAKE_ENTERPRISE_STATUS', 'enterprise_pilot_ready')\n"
        "output = Path(sys.argv[sys.argv.index('--output') + 1])\n"
        "required_actions = [] if status == 'enterprise_pilot_ready' else ['Attach a signed manifest.']\n"
        "report = {\n"
        "    'report_type': 'agent_capsule.enterprise_pilot_readiness_report',\n"
        "    'overall_status': status,\n"
        "    'lanes': {\n"
        "        'founder_local_review': 'ready',\n"
        "        'enterprise_pilot': 'ready' if status == 'enterprise_pilot_ready' else 'needs_enterprise_attachments',\n"
        "        'external_certification': 'not_certified',\n"
        "    },\n"
        "    'counts': {'enterprise_required_passed': 10, 'enterprise_required_total': 10},\n"
        "    'required_actions': required_actions,\n"
        "    'optional_actions': ['Attach third-party TRACE certification evidence before claiming TRACE certification.'],\n"
        "    'non_claims': ['No third-party AgentTrust acceptance is claimed.'],\n"
        "}\n"
        "output.parent.mkdir(parents=True, exist_ok=True)\n"
        "if '--markdown' in sys.argv:\n"
        "    output.write_text('# Enterprise Pilot Readiness Report\\n', encoding='utf-8')\n"
        "else:\n"
        "    output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\\n', encoding='utf-8')\n"
        "print(json.dumps({'ok': True, 'output': str(output), 'overall_status': status, 'required_action_count': len(required_actions)}, indent=2, sort_keys=True))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


if __name__ == "__main__":
    unittest.main()
