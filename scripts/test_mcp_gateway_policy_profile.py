#!/usr/bin/env python3
"""Tests for MCP/gateway policy profile generation and verification."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "create-mcp-gateway-policy-profile.py"


POLICY_TEXT = """version: 1
agent:
  name: invoice-agent
  owner: platform-team

destinations:
  billing_system:
    type: external_tool
    domain: billing.example.com
    risk: high
    allowed_data:
      - account_id
    redact:
      - account_notes
    require_approval:
      - medical_information
  model_provider:
    type: model_provider
    domain: api.model.example
    risk: medium
    allowed_data:
      - prompt_content
    redact:
      - secrets
    require_approval: []

defaults:
  undeclared_high_risk_egress: block
  undeclared_destination: warn
  secrets: block
"""


class McpGatewayPolicyProfileTests(unittest.TestCase):
    def test_creates_safe_profile_and_sha_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root / "agent-capsule.policy.yaml"
            output = root / "mcp-gateway-policy-profile.json"
            policy.write_text(POLICY_TEXT, encoding="utf-8")

            result = run_script(["--policy", str(policy), "--output", str(output), "--json"])

            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertEqual(summary["profile_type"], "agent_capsule.mcp_gateway_policy_profile")
            self.assertEqual(summary["tool_destination_count"], 1)
            self.assertTrue(output.exists())
            self.assertTrue(output.with_suffix(".json.sha256").exists())
            profile = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(profile["gateway_mode"], "software_local_policy_hooks")
            self.assertEqual(profile["agent"]["name"], "invoice-agent")
            self.assertFalse(profile["reviewer_safety"]["contains_raw_payloads"])
            self.assertFalse(profile["certification_claims"]["external_cmcp_certified"])
            self.assertFalse(profile["certification_claims"]["hardware_gateway_attested"])
            self.assertEqual(profile["default_rules"]["secrets"], "block")
            destination = profile["tool_destinations"][0]
            self.assertEqual(destination["destination_id"], "billing_system")
            self.assertEqual(destination["enforcement"]["redact_before_egress"], ["account_notes"])
            self.assertEqual(destination["enforcement"]["require_human_approval_for"], ["medical_information"])
            self.assertTrue(destination["enforcement"]["block_secrets_by_default"])

    def test_verifies_profile_against_source_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root / "agent-capsule.policy.yaml"
            output = root / "mcp-gateway-policy-profile.json"
            verification = root / "mcp-gateway-policy-profile.verify.json"
            policy.write_text(POLICY_TEXT, encoding="utf-8")
            create = run_script(["--policy", str(policy), "--output", str(output)])
            self.assertEqual(create.returncode, 0, create.stderr)

            result = run_script([
                "--verify",
                str(output),
                "--policy",
                str(policy),
                "--verification-output",
                str(verification),
                "--json",
            ])

            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["verification_type"], "agent_capsule.mcp_gateway_policy_profile_verification")
            self.assertEqual(payload["status"], "verified")
            self.assertEqual(payload["errors"], [])
            self.assertEqual(json.loads(verification.read_text(encoding="utf-8"))["status"], "verified")

    def test_rejects_external_certification_claims_without_external_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root / "agent-capsule.policy.yaml"
            output = root / "mcp-gateway-policy-profile.json"
            policy.write_text(POLICY_TEXT, encoding="utf-8")
            create = run_script(["--policy", str(policy), "--output", str(output)])
            self.assertEqual(create.returncode, 0, create.stderr)
            profile = json.loads(output.read_text(encoding="utf-8"))
            profile["certification_claims"]["external_cmcp_certified"] = True
            output.write_text(json.dumps(profile, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            result = run_script(["--verify", str(output), "--policy", str(policy), "--json"])

            self.assertEqual(result.returncode, 1)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["status"], "failed")
            self.assertIn("certification_claims.external_cmcp_certified", "\n".join(payload["errors"]))


def run_script(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["python3", str(SCRIPT), *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


if __name__ == "__main__":
    unittest.main()
