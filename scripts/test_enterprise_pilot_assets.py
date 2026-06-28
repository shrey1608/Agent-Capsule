#!/usr/bin/env python3
"""Tests for enterprise pilot asset generation."""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ASSET_SCRIPT = ROOT / "scripts" / "create-enterprise-pilot-assets.py"


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


assets = load_module(ASSET_SCRIPT, "enterprise_pilot_assets_for_tests")


class EnterprisePilotAssetTests(unittest.TestCase):
    def test_creates_policy_manifest_and_inventory_assets(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output_dir = root / "assets"
            policy = root / "agent-capsule.policy.yaml"
            manifest = root / "capsule-manifest.json"
            report = root / "capsule-manifest.build-report.json"

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                result = assets.main([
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
                    "--output-dir",
                    str(output_dir),
                    "--policy-output",
                    str(policy),
                    "--manifest-output",
                    str(manifest),
                    "--build-report-output",
                    str(report),
                    "--json",
                ])

            self.assertEqual(result, 0)
            policy_text = policy.read_text(encoding="utf-8")
            self.assertIn("billing_system:", policy_text)
            self.assertIn("allowed_data: []", policy_text)
            self.assertIn("- account_id", policy_text)
            self.assertIn("- email", policy_text)
            payload = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(payload["agent_name"], "invoice-agent")
            self.assertEqual(payload["container_digest"], "sha256:" + ("a" * 64))
            self.assertEqual(payload["network_destinations"][0]["id"], "billing_system")
            self.assertEqual(payload["required_secrets"], ["BILLING_API_TOKEN"])
            self.assertEqual(payload["usage_meters"], [{"name": "reviewed_invoices", "unit": "run"}])
            self.assertTrue(payload["prompt_template_hashes"])
            self.assertTrue(payload["tool_definitions"])
            self.assertTrue(payload["model_configuration"])
            self.assertTrue(payload["retrieval_corpus_hashes"])
            self.assertTrue(payload["memory_baseline_hashes"])
            self.assertTrue(payload["hitl_approval_policy_hashes"])
            self.assertTrue(payload["sbom_hashes"])
            self.assertTrue(payload["aibom_hashes"])
            self.assertTrue(payload["cbom_hashes"])
            self.assertTrue(payload["slsa_provenance_hash"].startswith("sha256:"))
            self.assertEqual(payload["slsa_level"], 1)
            self.assertTrue(payload["transparency_log_anchors"])
            self.assertEqual(payload["signature"]["algorithm"], "hmac-sha256")
            self.assertTrue(payload["signature"]["value"].startswith("hmac-sha256:"))
            build_report = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(build_report["manifest"], str(manifest.resolve()))
            self.assertEqual(build_report["signature"]["present"], True)
            self.assertEqual(build_report["sbom_names"], ["pilot_sbom"])
            self.assertEqual(build_report["aibom_names"], ["pilot_aibom"])
            self.assertEqual(build_report["cbom_names"], ["pilot_cbom"])
            self.assertEqual(build_report["slsa_level"], 1)
            self.assertEqual(build_report["transparency_log_anchor_names"], ["pilot_transparency_anchor"])

    def test_requires_container_digest(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            assets.main([
                "--agent-name",
                "invoice-agent",
                "--destination",
                "billing_system:external_tool:billing.example.com:high",
                "--model-provider",
                "local-evaluation",
                "--model",
                "invoice-reviewer",
                "--json",
            ])

        self.assertIn("--container-digest is required", str(raised.exception))

    def test_json_stdout_is_machine_parseable(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            result = subprocess.run(
                [
                    "python3",
                    str(ASSET_SCRIPT),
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
                    "--output-dir",
                    str(root / "assets"),
                    "--policy-output",
                    str(root / "agent-capsule.policy.yaml"),
                    "--manifest-output",
                    str(root / "capsule-manifest.json"),
                    "--build-report-output",
                    str(root / "capsule-manifest.build-report.json"),
                    "--json",
                ],
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["profile"], "agent_capsule.enterprise_pilot_assets.v1")
        self.assertEqual(payload["status"], "created")
        self.assertIn("Capsule manifest written:", result.stderr)


if __name__ == "__main__":
    unittest.main()
