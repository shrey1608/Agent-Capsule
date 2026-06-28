#!/usr/bin/env python3
"""Tests for one-command enterprise pilot review send wrapper behavior."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "scripts" / "send-enterprise-pilot-review.sh"


class EnterprisePilotReviewSendTests(unittest.TestCase):
    def test_dry_run_prints_enterprise_send_flow(self) -> None:
        result = run_wrapper([
            "--agent-name",
            "invoice-agent",
            "--container-digest",
            "sha256:" + ("a" * 64),
            "--destination",
            "billing_system:external_tool:billing.example.com:high",
            "--model-provider",
            "local-evaluation",
            "--model",
            "invoice-reviewer",
            "--trust-record-ed25519-public-key",
            "review-public-key.json",
            "--dry-run",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Enterprise pilot review send packet", result.stdout)
        self.assertIn("agent_capsule.enterprise_pilot_review_send_receipt", result.stdout)
        self.assertIn("create-enterprise-pilot-assets.py", result.stdout)
        self.assertIn("enterprise-pilot-check.sh", result.stdout)
        self.assertIn("create-enterprise-buyer-packet.sh", result.stdout)
        self.assertIn("verify-enterprise-buyer-packet.py", result.stdout)
        self.assertIn("--require-enterprise-ready", result.stdout)
        self.assertIn("--ed25519-public-key", result.stdout)
        self.assertIn("--require-public-signature", result.stdout)
        self.assertIn("Dry run complete", result.stdout)

    def test_require_public_signature_requires_public_key(self) -> None:
        result = run_wrapper([
            "--agent-name",
            "invoice-agent",
            "--container-digest",
            "sha256:" + ("a" * 64),
            "--destination",
            "billing_system:external_tool:billing.example.com:high",
            "--model-provider",
            "local-evaluation",
            "--model",
            "invoice-reviewer",
            "--require-public-signature",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--require-public-signature requires --trust-record-ed25519-public-key", result.stderr)

    def test_rejects_source_checkout_example_before_running_tools(self) -> None:
        result = run_wrapper([
            "--agent-name",
            "invoice-agent",
            "--container-digest",
            "sha256:" + ("a" * 64),
            "--destination",
            "billing_system:external_tool:billing.example.com:high",
            "--model-provider",
            "local-evaluation",
            "--model",
            "invoice-reviewer",
            "--",
            "python3",
            "examples/claims-triage-python/claims_triage.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)
        self.assertIn("examples/claims-triage-python", result.stderr)

    def test_creates_receipt_and_sendable_zip_with_stubbed_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            assets = write_fake_assets(root / "assets.py")
            pilot = write_fake_pilot_check(root / "pilot.py")
            buyer = write_fake_buyer_packet(root / "buyer.py")
            verifier = write_fake_buyer_packet_verifier(root / "verify_buyer.py")
            public_key = root / "review-public-key.json"
            public_key.write_text('{"public_key":"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}\n', encoding="utf-8")
            external_assurance = root / "external-assurance.json"
            external_assurance.write_text('{"profile":"agent_capsule.external_assurance_evidence.v1"}\n', encoding="utf-8")
            receipt = root / "enterprise-pilot-review-send-receipt.json"
            output_root = root / "sends"

            result = run_wrapper(
                [
                    "--agent-name",
                    "invoice-agent",
                    "--agent-version",
                    "0.1.0",
                    "--container-digest",
                    "sha256:" + ("a" * 64),
                    "--destination",
                    "billing_system:external_tool:billing.example.com:high",
                    "--redact-data",
                    "billing_system=email,account_id",
                    "--model-provider",
                    "local-evaluation",
                    "--model",
                    "invoice-reviewer",
                    "--required-secret",
                    "BILLING_API_TOKEN",
                    "--usage-meter",
                    "reviewed_invoices:run",
                    "--trust-record-ed25519-public-key",
                    str(public_key),
                    "--external-assurance-evidence",
                    str(external_assurance),
                    "--output-root",
                    str(output_root),
                    "--receipt-output",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
                env={
                    "AGENT_CAPSULE_CREATE_ENTERPRISE_PILOT_ASSETS": str(assets),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_CHECK": str(pilot),
                    "AGENT_CAPSULE_CREATE_ENTERPRISE_BUYER_PACKET": str(buyer),
                    "AGENT_CAPSULE_VERIFY_ENTERPRISE_BUYER_PACKET": str(verifier),
                    "FAKE_ENTERPRISE_SEND_ROOT": str(root),
                    "EXPECT_ED25519_PUBLIC_KEY": "1",
                    "EXPECT_REQUIRE_PUBLIC_SIGNATURE": "1",
                    "EXPECT_EXTERNAL_ASSURANCE": str(external_assurance),
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Sendable enterprise buyer zip:", result.stdout)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.enterprise_pilot_review_send_receipt")
            self.assertEqual(payload["status"], "ready_to_send")
            self.assertEqual(payload["send_status"], "enterprise_pilot_ready_buyer_packet_created")
            self.assertEqual(payload["founder_validation_status"], "not_claimed_until_25_qualified_real_agent_reviews")
            self.assertEqual(payload["agent_command_argv"], ["python3", "billing_agent.py"])
            self.assertEqual(payload["enterprise_pilot_status"], "enterprise_pilot_ready")
            self.assertTrue(payload["trust_record_ed25519_public_key_provided"])
            self.assertTrue(payload["public_signature_required"])
            self.assertTrue(payload["external_assurance_attached"])
            self.assertEqual(payload["external_assurance_evidence"], str(external_assurance))
            self.assertIn("--external-assurance-evidence", payload["strict_pilot_gate"]["command"])
            self.assertIn(str(external_assurance), payload["strict_pilot_gate"]["command"])
            self.assertIn("--require-public-signature", payload["enterprise_buyer_packet_verification"]["command"])
            self.assertTrue(payload["enterprise_buyer_packet_verification"]["ok"])
            self.assertEqual(payload["enterprise_buyer_packet_verification"]["status"], "verified")
            self.assertTrue(payload["enterprise_buyer_packet_verification"]["signature_verification"]["independently_verified"])
            self.assertTrue(Path(payload["enterprise_pilot_assets"]["policy"]).exists())
            self.assertTrue(Path(payload["enterprise_pilot_assets"]["manifest"]).exists())
            self.assertTrue(Path(payload["strict_pilot_gate"]["trust_record"]).exists())
            self.assertTrue(Path(payload["enterprise_buyer_packet"]["receipt"]).exists())
            self.assertTrue(Path(payload["enterprise_buyer_packet"]["sendable_zip"]).exists())
            self.assertEqual(payload["send_only"], ["sendable_zip"])
            self.assertIn("enterprise pilot readiness JSON/Markdown report", payload["zip_contents_include"])
            self.assertIn("review access JWTs or bearer tokens", payload["do_not_send"])
            self.assertIn("private review links", payload["do_not_send"])
            self.assertIn("local service logs", payload["do_not_send"])
            self.assertNotIn("signed localhost URLs", payload["do_not_send"])
            self.assertNotIn("bridge logs", payload["do_not_send"])
            self.assertIn("third-party AgentTrust acceptance", payload["not_a_substitute_for"])

            with zipfile.ZipFile(payload["enterprise_buyer_packet"]["sendable_zip"]) as archive:
                names = set(archive.namelist())
                self.assertIn("ENTERPRISE_BUYER_PACKET_RECEIPT.json", names)
                self.assertIn("README.md", names)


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


def write_fake_assets(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "def value(flag):\n"
        "    return sys.argv[sys.argv.index(flag) + 1]\n"
        "asset_dir = Path(value('--output-dir'))\n"
        "policy = Path(value('--policy-output'))\n"
        "manifest = Path(value('--manifest-output'))\n"
        "report = Path(value('--build-report-output'))\n"
        "asset_dir.mkdir(parents=True, exist_ok=True)\n"
        "policy.parent.mkdir(parents=True, exist_ok=True)\n"
        "manifest.parent.mkdir(parents=True, exist_ok=True)\n"
        "report.parent.mkdir(parents=True, exist_ok=True)\n"
        "policy.write_text('version: 1\\nagent:\\n  name: invoice-agent\\n', encoding='utf-8')\n"
        "manifest.write_text(json.dumps({'agent_name': value('--agent-name'), 'container_digest': value('--container-digest')}, indent=2) + '\\n', encoding='utf-8')\n"
        "report.write_text(json.dumps({'signature': {'present': True}}, indent=2) + '\\n', encoding='utf-8')\n"
        "print(json.dumps({\n"
        "    'profile': 'agent_capsule.enterprise_pilot_assets.v1',\n"
        "    'status': 'created',\n"
        "    'policy': str(policy),\n"
        "    'manifest': str(manifest),\n"
        "    'build_report': str(report),\n"
        "    'asset_dir': str(asset_dir),\n"
        "}, indent=2, sort_keys=True))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def write_fake_pilot_check(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "expected_external = os.environ.get('EXPECT_EXTERNAL_ASSURANCE')\n"
        "if expected_external and ('--external-assurance-evidence' not in sys.argv or expected_external not in sys.argv):\n"
        "    raise SystemExit('missing --external-assurance-evidence')\n"
        "root = Path(os.environ['FAKE_ENTERPRISE_SEND_ROOT']) / 'pilot-output'\n"
        "root.mkdir(parents=True, exist_ok=True)\n"
        "trust = root / 'invoice.enterprise-trust-record.json'\n"
        "report = root / 'enterprise-pilot-readiness.md'\n"
        "summary = root / 'summary.json'\n"
        "trust.write_text(json.dumps({'record_type': 'agent_capsule.enterprise_trust_record', 'package_id': 'invoice'}, indent=2) + '\\n', encoding='utf-8')\n"
        "report.write_text('# Ready\\n', encoding='utf-8')\n"
        "summary.write_text(json.dumps({'overall_status': 'enterprise_pilot_ready'}, indent=2) + '\\n', encoding='utf-8')\n"
        "print('Enterprise pilot check')\n"
        "print('Enterprise pilot check passed.')\n"
        "print('Trust record: %s' % trust)\n"
        "print('Readiness report: %s' % report)\n"
        "print('Summary: %s' % summary)\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def write_fake_buyer_packet(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys, zipfile\n"
        "from pathlib import Path\n"
        "def value(flag):\n"
        "    return sys.argv[sys.argv.index(flag) + 1]\n"
        "if '--require-enterprise-ready' not in sys.argv:\n"
        "    raise SystemExit('missing --require-enterprise-ready')\n"
        "if os.environ.get('EXPECT_ED25519_PUBLIC_KEY') == '1' and '--ed25519-public-key' not in sys.argv:\n"
        "    raise SystemExit('missing --ed25519-public-key')\n"
        "output_root = Path(value('--output-root'))\n"
        "receipt = Path(value('--receipt-output'))\n"
        "trust = Path(value('--trust-record'))\n"
        "packet_dir = output_root / 'packet'\n"
        "zip_path = output_root / 'packet.enterprise-buyer-packet.zip'\n"
        "packet_dir.mkdir(parents=True, exist_ok=True)\n"
        "receipt.parent.mkdir(parents=True, exist_ok=True)\n"
        "(packet_dir / 'README.md').write_text('# Enterprise buyer packet\\n', encoding='utf-8')\n"
        "payload = {\n"
        "    'receipt_type': 'agent_capsule.enterprise_buyer_packet_receipt',\n"
        "    'status': 'ready_to_send',\n"
        "    'send_status': 'enterprise_pilot_ready_packet_created',\n"
        "    'trust_record': str(trust),\n"
        "    'enterprise_buyer_packet_dir': str(packet_dir),\n"
        "    'sendable_zip': str(zip_path),\n"
        "    'readiness_report': {'overall_status': 'enterprise_pilot_ready'},\n"
        "    'agentrust_parity': {'status': 'passed'},\n"
        "    'safety': {'scan': 'required_before_zip_export'},\n"
        "}\n"
        "receipt.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\\n', encoding='utf-8')\n"
        "with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:\n"
        "    archive.write(receipt, 'ENTERPRISE_BUYER_PACKET_RECEIPT.json')\n"
        "    archive.write(packet_dir / 'README.md', 'README.md')\n"
        "print('Enterprise buyer packet directory: %s' % packet_dir)\n"
        "print('Sendable enterprise buyer zip: %s' % zip_path)\n"
        "print('Enterprise buyer packet receipt: %s' % receipt)\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def write_fake_buyer_packet_verifier(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "if os.environ.get('EXPECT_REQUIRE_PUBLIC_SIGNATURE') == '1' and '--require-public-signature' not in sys.argv:\n"
        "    raise SystemExit('missing --require-public-signature')\n"
        "if os.environ.get('EXPECT_REQUIRE_AGENTTRUST_BASELINE') == '1' and '--require-agentrust-public-baseline' not in sys.argv:\n"
        "    raise SystemExit('missing --require-agentrust-public-baseline')\n"
        "packet = Path(sys.argv[1])\n"
        "if not packet.exists():\n"
        "    raise SystemExit('missing packet %s' % packet)\n"
        "payload = {\n"
        "    'receipt_type': 'agent_capsule.enterprise_buyer_packet_verification',\n"
        "    'ok': True,\n"
        "    'status': 'verified',\n"
        "    'packet_dir': str(packet),\n"
        "    'warning_count': 0,\n"
        "    'signature_verification': {\n"
        "        'mode': 'ed25519_public_key' if '--require-public-signature' in sys.argv else 'hmac_sha256',\n"
        "        'independently_verified': '--require-public-signature' in sys.argv,\n"
        "    },\n"
        "    'agentrust_capability_matrix': {\n"
        "        'status': 'passed',\n"
        "        'public_baseline_verification': {'status': 'passed'} if '--require-agentrust-public-baseline' in sys.argv else None,\n"
        "    },\n"
        "}\n"
        "print(json.dumps(payload, indent=2, sort_keys=True))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


if __name__ == "__main__":
    unittest.main()
