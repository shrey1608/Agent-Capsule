#!/usr/bin/env python3
"""Tests for external assurance evidence creation."""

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
SCRIPT = ROOT / "scripts" / "create-external-assurance-evidence.py"


def load_module():
    spec = importlib.util.spec_from_file_location("external_assurance_evidence", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["external_assurance_evidence"] = module
    spec.loader.exec_module(module)
    return module


external_assurance = load_module()


class ExternalAssuranceEvidenceTests(unittest.TestCase):
    def test_creates_hash_bound_external_assurance_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            trace = root / "trace-tests-result.json"
            cmcp = root / "cmcp-result.json"
            output = root / "external-assurance.json"
            trace.write_text('{"status":"passed","module":"TRACE"}\n', encoding="utf-8")
            cmcp.write_text('{"status":"passed","profile":"cMCP"}\n', encoding="utf-8")

            stdout = StringIO()
            with redirect_stdout(stdout):
                result = external_assurance.main([
                    "--output",
                    str(output),
                    "--default-issued-at",
                    "2026-06-28T00:00:00Z",
                    "--trace-certification",
                    str(trace),
                    "--trace-certification-provider",
                    "TRACE Labs",
                    "--trace-certification-uri",
                    "https://verifier.example.com/trace/result",
                    "--cmcp-certification",
                    str(cmcp),
                    "--cmcp-certification-provider",
                    "cMCP Labs",
                    "--json",
                ])

            self.assertEqual(result, 0)
            receipt = json.loads(stdout.getvalue())
            self.assertEqual(receipt["receipt_type"], "agent_capsule.external_assurance_evidence_creation")
            self.assertEqual(receipt["status"], "created")
            self.assertEqual(set(receipt["sections"]), {"trace_certification", "cmcp_certification"})
            self.assertTrue(output.exists())
            self.assertTrue(output.with_suffix(output.suffix + ".sha256").exists())
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["profile"], "agent_capsule.external_assurance_evidence.v1")
            self.assertEqual(payload["trace_certification"]["attested"], True)
            self.assertEqual(payload["trace_certification"]["provider"], "TRACE Labs")
            self.assertEqual(payload["trace_certification"]["issued_at"], "2026-06-28T00:00:00Z")
            self.assertRegex(payload["trace_certification"]["evidence_sha256"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(payload["cmcp_certification"]["provider"], "cMCP Labs")
            self.assertEqual(payload["generated_from"]["trace_certification"]["path"], trace.as_posix())

            verify_stdout = StringIO()
            with redirect_stdout(verify_stdout):
                verify_result = external_assurance.main(["--verify", str(output), "--json"])
            self.assertEqual(verify_result, 0)
            verify_receipt = json.loads(verify_stdout.getvalue())
            self.assertEqual(verify_receipt["receipt_type"], "agent_capsule.external_assurance_evidence_verification")
            self.assertEqual(verify_receipt["status"], "passed")

    def test_rejects_sidecar_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            evidence = root / "hardware-attestation.json"
            output = root / "external-assurance.json"
            evidence.write_text('{"status":"passed"}\n', encoding="utf-8")
            evidence.with_suffix(evidence.suffix + ".sha256").write_text("sha256:" + ("0" * 64) + "  hardware-attestation.json\n", encoding="utf-8")

            with self.assertRaises(SystemExit) as raised:
                external_assurance.main([
                    "--output",
                    str(output),
                    "--hardware-attestation",
                    str(evidence),
                    "--hardware-attestation-provider",
                    "TEE Verifier",
                    "--hardware-attestation-issued-at",
                    "2026-06-28T00:00:00Z",
                ])

            self.assertIn("sidecar hash mismatch", str(raised.exception))

    def test_requires_provider_and_issued_at(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            evidence = root / "slsa.json"
            evidence.write_text('{"status":"passed"}\n', encoding="utf-8")

            with self.assertRaises(SystemExit) as missing_provider:
                external_assurance.main([
                    "--output",
                    str(root / "external-assurance.json"),
                    "--slsa-attestation",
                    str(evidence),
                    "--slsa-attestation-issued-at",
                    "2026-06-28T00:00:00Z",
                ])
            self.assertIn("requires --slsa-attestation-provider", str(missing_provider.exception))

            with self.assertRaises(SystemExit) as missing_issued_at:
                external_assurance.main([
                    "--output",
                    str(root / "external-assurance.json"),
                    "--slsa-attestation",
                    str(evidence),
                    "--slsa-attestation-provider",
                    "SLSA Verifier",
                ])
            self.assertIn("requires --slsa-attestation-issued-at", str(missing_issued_at.exception))


if __name__ == "__main__":
    unittest.main()
