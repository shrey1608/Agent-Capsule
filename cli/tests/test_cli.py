import contextlib
import base64
import io
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from unittest import mock
from pathlib import Path

import agent_capsule_cli.main as cli_main_module
from agent_capsule_cli.main import main


ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "examples" / "claims-triage-python" / "claims_triage.py"
MANIFEST = ROOT / "fixtures" / "manifests" / "signed-manifest.json"
CRM_POLICY = ROOT / "fixtures" / "policies" / "crm-policy.json"
RESTRICTIVE_POLICY = ROOT / "fixtures" / "policies" / "restrictive-policy.json"
CRM_REVIEW_TRACE = ROOT / "fixtures" / "traces" / "crm-privacy-review.json"
FAILED_MODEL_TRACE = ROOT / "fixtures" / "traces" / "failed-model-call.json"
TOOL_SENSITIVE_TRACE = ROOT / "fixtures" / "traces" / "tool-call-sensitive-payload.json"
SYNTHETIC_SIGNATURE = "sig" + "_test_value"


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_init_creates_policy_config_and_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code, stdout, stderr = self.run_cli(["init"])
                self.assertEqual(code, 0, stderr)
                self.assertIn("Initialized Agent Capsule", stdout)
                self.assertTrue(Path("agent-capsule.policy.yaml").exists())
                self.assertTrue(Path(".agent-capsule/config.json").exists())
                self.assertTrue(Path(".agent-capsule/traces/keys/local.key").exists())

    def test_policy_check_valid_and_malformed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                self.assertEqual(self.run_cli(["init"])[0], 0)
                code, stdout, _stderr = self.run_cli(["policy", "check", "--json"])
                self.assertEqual(code, 0)
                self.assertTrue(json.loads(stdout)["ok"])

                Path("bad-policy.yaml").write_text("version: 1\n", encoding="utf-8")
                code, stdout, _stderr = self.run_cli(["policy", "check", "--policy", "bad-policy.yaml", "--json"])
                self.assertEqual(code, 1)
                self.assertFalse(json.loads(stdout)["ok"])

    def test_run_and_trace_list_do_not_print_raw_payloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                self.assertEqual(self.run_cli(["init"])[0], 0)
                code, stdout, stderr = self.run_cli([
                    "run",
                    "--mode",
                    "observe",
                    "--",
                    "python3",
                    str(SAMPLE),
                ])
                self.assertEqual(code, 0, stderr)
                self.assertNotIn("@".join(["claimant", "example.com"]), stdout + stderr)
                self.assertTrue(list(Path(".agent-capsule/traces/metadata").glob("*.json")))

                code, stdout, stderr = self.run_cli(["trace", "list", "--json"])
                self.assertEqual(code, 0, stderr)
                listed = json.loads(stdout)
                self.assertEqual(len(listed["traces"]), 1)
                self.assertNotIn("@".join(["claimant", "example.com"]), stdout)

    def test_trace_export_safe_writes_shareable_artifact(self):
        raw_values = [
            "@".join(["claimant", "example.com"]),
            " ".join(["Neck pain", "reported", "after", "accident"]),
            "Rear-end collision at low speed",
            "Claim requires review because medical context is present",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                self.assertEqual(self.run_cli(["init"])[0], 0)
                code, _stdout, stderr = self.run_cli([
                    "run",
                    "--mode",
                    "observe",
                    "--",
                    "python3",
                    str(SAMPLE),
                ])
                self.assertEqual(code, 0, stderr)
                code, stdout, stderr = self.run_cli(["trace", "list", "--json"])
                self.assertEqual(code, 0, stderr)
                run_id = json.loads(stdout)["traces"][0]["run_id"]

                code, stdout, stderr = self.run_cli([
                    "trace",
                    "export",
                    "--safe",
                    run_id,
                    "--output",
                    "safe-trace.json",
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                self.assertTrue(json.loads(stdout)["ok"])
                safe_trace = json.loads(Path("safe-trace.json").read_text(encoding="utf-8"))
                serialized = json.dumps(safe_trace, sort_keys=True)
                self.assertEqual(safe_trace["redaction_profile"], "team_debug")
                self.assertTrue(safe_trace["workflow_graph"]["nodes"])
                self.assertTrue(safe_trace["content_hashes"])
                for raw_value in raw_values:
                    self.assertNotIn(raw_value, serialized + stdout + stderr)

    def test_trace_replay_writes_safe_artifact_and_comparison(self):
        raw_values = [
            "@".join(["claimant", "example.com"]),
            " ".join(["Neck pain", "reported", "after", "accident"]),
            "Rear-end collision at low speed",
            "Claim requires review because medical context is present",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                self.assertEqual(self.run_cli(["init"])[0], 0)
                code, _stdout, stderr = self.run_cli([
                    "run",
                    "--mode",
                    "observe",
                    "--",
                    "python3",
                    str(SAMPLE),
                ])
                self.assertEqual(code, 0, stderr)
                code, stdout, stderr = self.run_cli(["trace", "list", "--json"])
                self.assertEqual(code, 0, stderr)
                run_id = json.loads(stdout)["traces"][0]["run_id"]

                code, stdout, stderr = self.run_cli([
                    "trace",
                    "replay",
                    run_id,
                    "--mode",
                    "mocked",
                    "--output",
                    "replay.json",
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                self.assertTrue(json.loads(stdout)["ok"])
                replay = json.loads(Path("replay.json").read_text(encoding="utf-8"))
                self.assertEqual(replay["mode"], "mocked")
                self.assertFalse(replay["payload_policy"]["raw_payloads_exported"])
                self.assertIn("mocked_model_response", {span["replay_action"] for span in replay["spans"]})

                code, stdout, stderr = self.run_cli([
                    "trace",
                    "replay",
                    run_id,
                    "--compare",
                    "replay.json",
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                comparison = json.loads(stdout)
                self.assertEqual(comparison["status"], "match")

                serialized = json.dumps(replay, sort_keys=True) + stdout + stderr
                for raw_value in raw_values:
                    self.assertNotIn(raw_value, serialized)

    def test_approved_plaintext_replay_requires_explicit_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                self.assertEqual(self.run_cli(["init"])[0], 0)
                code, _stdout, stderr = self.run_cli([
                    "run",
                    "--mode",
                    "observe",
                    "--",
                    "python3",
                    str(SAMPLE),
                ])
                self.assertEqual(code, 0, stderr)
                code, stdout, stderr = self.run_cli(["trace", "list", "--json"])
                self.assertEqual(code, 0, stderr)
                run_id = json.loads(stdout)["traces"][0]["run_id"]

                code, stdout, _stderr = self.run_cli([
                    "trace",
                    "replay",
                    run_id,
                    "--mode",
                    "approved_plaintext",
                    "--json",
                ])
                self.assertEqual(code, 1)
                self.assertFalse(json.loads(stdout)["ok"])

                code, stdout, stderr = self.run_cli([
                    "trace",
                    "replay",
                    run_id,
                    "--mode",
                    "approved_plaintext",
                    "--approve-plaintext",
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                replay = json.loads(stdout)
                self.assertTrue(replay["payload_policy"]["encrypted_payloads_decrypted"])
                self.assertGreater(replay["payload_policy"]["plaintext_payloads_used"], 0)
                self.assertNotIn("@".join(["claimant", "example.com"]), stdout)

    def test_manifest_inspect_returns_safe_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code, stdout, stderr = self.run_cli(["manifest", "inspect", str(MANIFEST), "--json"])
                self.assertEqual(code, 0, stderr)
                output = json.loads(stdout)
                self.assertEqual(output["agent_name"], "claims-triage")
                self.assertTrue(output["signature"]["present"])
                self.assertNotIn(SYNTHETIC_SIGNATURE, stdout)

    def test_build_creates_signed_manifest_and_safe_report(self):
        raw_prompt = "Never expose this proprietary prompt template"
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                Path("requirements.txt").write_text("agent-capsule==0.1.0\n", encoding="utf-8")
                Path("prompt.txt").write_text(raw_prompt, encoding="utf-8")
                Path("crm-tool.schema.json").write_text(
                    json.dumps({"type": "object", "properties": {"account_id": {"type": "string"}}}),
                    encoding="utf-8",
                )
                Path("rag-corpus.json").write_text("private retrieval corpus inventory", encoding="utf-8")
                Path("memory-baseline.json").write_text("private memory baseline", encoding="utf-8")
                Path("delegation-chain.json").write_text("private delegation chain", encoding="utf-8")
                Path("approval-policy.md").write_text("private approval runbook", encoding="utf-8")
                Path("sbom.spdx.json").write_text("private package inventory", encoding="utf-8")
                Path("aibom.json").write_text("private model and prompt inventory", encoding="utf-8")
                Path("cbom.json").write_text("private crypto inventory with key management details", encoding="utf-8")
                Path("slsa-provenance.json").write_text("private provenance builder details", encoding="utf-8")
                Path("scitt-anchor.json").write_text("private transparency log inclusion receipt", encoding="utf-8")
                code, stdout, stderr = self.run_cli([
                    "build",
                    "--policy",
                    str(ROOT / "fixtures" / "policies" / "crm-policy.json"),
                    "--output",
                    "capsule-manifest.json",
                    "--build-report",
                    "build-report.json",
                    "--prompt-template",
                    "claim_classification=prompt.txt",
                    "--tool-schema",
                    "crm.upsert_account:1.0.0:crm-tool.schema.json",
                    "--model-provider",
                    "Example Model",
                    "--model",
                    "example-large",
                    "--retrieval-corpus",
                    "claims_kb=rag-corpus.json",
                    "--memory-baseline",
                    "default_memory=memory-baseline.json",
                    "--delegation-chain",
                    "agent_chain=delegation-chain.json",
                    "--hitl-approval-policy",
                    "medical_context=approval-policy.md",
                    "--sbom",
                    "runtime=sbom.spdx.json",
                    "--aibom",
                    "model_inventory=aibom.json",
                    "--cbom",
                    "crypto_inventory=cbom.json",
                    "--slsa-provenance",
                    "slsa-provenance.json",
                    "--slsa-level",
                    "1",
                    "--transparency-log-anchor",
                    "scitt_inclusion=scitt-anchor.json",
                    "--required-secret",
                    "MODEL_PROVIDER_API_KEY",
                    "--usage-meter",
                    "claim_count:claim",
                    "--signing-key",
                    "test-signing-key",
                    "--key-id",
                    "test-key",
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                output = json.loads(stdout)
                self.assertTrue(output["ok"])
                manifest = json.loads(Path("capsule-manifest.json").read_text(encoding="utf-8"))
                report = json.loads(Path("build-report.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["agent_name"], "claims-triage")
                self.assertEqual(manifest["signature"]["algorithm"], "hmac-sha256")
                self.assertEqual(manifest["signature"]["key_id"], "test-key")
                self.assertTrue(manifest["signature"]["value"].startswith("hmac-sha256:"))
                self.assertIn("requirements.txt", manifest["dependency_hashes"])
                self.assertIn("claim_classification", manifest["prompt_template_hashes"])
                self.assertEqual(manifest["tool_definitions"][0]["name"], "crm.upsert_account")
                self.assertEqual(manifest["model_configuration"]["provider"], "Example Model")
                self.assertIn("claims_kb", manifest["retrieval_corpus_hashes"])
                self.assertIn("default_memory", manifest["memory_baseline_hashes"])
                self.assertIn("agent_chain", manifest["delegation_chain_hashes"])
                self.assertIn("medical_context", manifest["hitl_approval_policy_hashes"])
                self.assertIn("runtime", manifest["sbom_hashes"])
                self.assertIn("model_inventory", manifest["aibom_hashes"])
                self.assertIn("crypto_inventory", manifest["cbom_hashes"])
                self.assertTrue(manifest["slsa_provenance_hash"].startswith("sha256:"))
                self.assertEqual(manifest["slsa_level"], 1)
                self.assertIn("scitt_inclusion", manifest["transparency_log_anchors"])
                self.assertEqual(manifest["required_secrets"], ["MODEL_PROVIDER_API_KEY"])
                self.assertEqual(report["prompt_template_names"], ["claim_classification"])
                self.assertEqual(report["retrieval_corpus_names"], ["claims_kb"])
                self.assertEqual(report["memory_baseline_names"], ["default_memory"])
                self.assertEqual(report["delegation_chain_names"], ["agent_chain"])
                self.assertEqual(report["hitl_approval_policy_names"], ["medical_context"])
                self.assertEqual(report["sbom_names"], ["runtime"])
                self.assertEqual(report["aibom_names"], ["model_inventory"])
                self.assertEqual(report["cbom_names"], ["crypto_inventory"])
                self.assertEqual(report["slsa_level"], 1)
                self.assertEqual(report["transparency_log_anchor_names"], ["scitt_inclusion"])
                self.assertEqual(output["retrieval_corpus_count"], 1)
                self.assertEqual(output["memory_baseline_count"], 1)
                self.assertEqual(output["delegation_chain_count"], 1)
                self.assertEqual(output["hitl_approval_policy_count"], 1)
                self.assertEqual(output["sbom_count"], 1)
                self.assertEqual(output["aibom_count"], 1)
                self.assertEqual(output["cbom_count"], 1)
                self.assertEqual(output["slsa_level"], 1)
                self.assertEqual(output["transparency_log_anchor_count"], 1)
                serialized = json.dumps(manifest, sort_keys=True) + json.dumps(report, sort_keys=True) + stdout + stderr
                self.assertNotIn(raw_prompt, serialized)
                self.assertNotIn("private retrieval corpus inventory", serialized)
                self.assertNotIn("private memory baseline", serialized)
                self.assertNotIn("private delegation chain", serialized)
                self.assertNotIn("private approval runbook", serialized)
                self.assertNotIn("private package inventory", serialized)
                self.assertNotIn("private model and prompt inventory", serialized)
                self.assertNotIn("private crypto inventory", serialized)
                self.assertNotIn("private provenance builder details", serialized)
                self.assertNotIn("private transparency log inclusion receipt", serialized)
                self.assertNotIn(manifest["signature"]["value"], stdout)

                code, inspect_stdout, inspect_stderr = self.run_cli([
                    "manifest",
                    "inspect",
                    "capsule-manifest.json",
                    "--json",
                ])
                self.assertEqual(code, 0, inspect_stderr)
                inspected = json.loads(inspect_stdout)
                self.assertTrue(inspected["signature"]["present"])
                self.assertEqual(inspected["prompt_template_hashes"], manifest["prompt_template_hashes"])
                self.assertEqual(inspected["retrieval_corpus_hashes"], manifest["retrieval_corpus_hashes"])
                self.assertEqual(inspected["memory_baseline_hashes"], manifest["memory_baseline_hashes"])
                self.assertEqual(inspected["delegation_chain_hashes"], manifest["delegation_chain_hashes"])
                self.assertEqual(inspected["hitl_approval_policy_hashes"], manifest["hitl_approval_policy_hashes"])
                self.assertEqual(inspected["sbom_hashes"], manifest["sbom_hashes"])
                self.assertEqual(inspected["aibom_hashes"], manifest["aibom_hashes"])
                self.assertEqual(inspected["cbom_hashes"], manifest["cbom_hashes"])
                self.assertEqual(inspected["slsa_provenance_hash"], manifest["slsa_provenance_hash"])
                self.assertEqual(inspected["slsa_level"], manifest["slsa_level"])
                self.assertEqual(inspected["transparency_log_anchors"], manifest["transparency_log_anchors"])
                self.assertNotIn(manifest["signature"]["value"], inspect_stdout)
                self.assertNotIn(raw_prompt, inspect_stdout)

    def test_build_is_reproducible_and_dependency_changes_are_detectable(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                Path("requirements.txt").write_text("agent-capsule==0.1.0\n", encoding="utf-8")
                base_args = [
                    "build",
                    "--policy",
                    str(ROOT / "fixtures" / "policies" / "crm-policy.json"),
                    "--signing-key",
                    "test-signing-key",
                    "--key-id",
                    "test-key",
                    "--json",
                ]
                code, stdout, stderr = self.run_cli(base_args + ["--output", "manifest-a.json", "--build-report", "report-a.json"])
                self.assertEqual(code, 0, stderr)
                code, stdout, stderr = self.run_cli(base_args + ["--output", "manifest-b.json", "--build-report", "report-b.json"])
                self.assertEqual(code, 0, stderr)
                manifest_a = json.loads(Path("manifest-a.json").read_text(encoding="utf-8"))
                manifest_b = json.loads(Path("manifest-b.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest_a, manifest_b)

                Path("requirements.txt").write_text("agent-capsule==0.2.0\n", encoding="utf-8")
                code, stdout, stderr = self.run_cli(base_args + ["--output", "manifest-c.json", "--build-report", "report-c.json"])
                self.assertEqual(code, 0, stderr)
                manifest_c = json.loads(Path("manifest-c.json").read_text(encoding="utf-8"))
                self.assertNotEqual(
                    manifest_a["dependency_hashes"]["requirements.txt"],
                    manifest_c["dependency_hashes"]["requirements.txt"],
                )
                self.assertNotEqual(manifest_a["signature"]["value"], manifest_c["signature"]["value"])

    def test_manifest_inspect_rejects_missing_signature_and_malformed_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
                manifest.pop("signature")
                Path("missing-signature.json").write_text(json.dumps(manifest), encoding="utf-8")
                code, stdout, stderr = self.run_cli(["manifest", "inspect", "missing-signature.json", "--json"])
                self.assertEqual(code, 1)
                self.assertFalse(json.loads(stdout)["ok"])
                self.assertIn("signature", stdout)
                self.assertNotIn(SYNTHETIC_SIGNATURE, stdout + stderr)

                Path("malformed.json").write_text("{not json", encoding="utf-8")
                code, stdout, stderr = self.run_cli(["manifest", "inspect", "malformed.json", "--json"])
                self.assertEqual(code, 1)
                self.assertFalse(json.loads(stdout)["ok"])
                self.assertNotIn(SYNTHETIC_SIGNATURE, stdout + stderr)

    def test_view_returns_local_console_url_with_jwt_evaluation_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code, stdout, stderr = self.run_cli([
                    "view",
                    "--console-url",
                    "http://127.0.0.1:3022",
                    "--evaluation-company",
                    "FounderCo",
                    "--evaluation-ttl-minutes",
                    "99999",
                    "--no-open",
                    "--json",
                ])
                self.assertEqual(code, 0, stdout + stderr)
                output = json.loads(stdout)
                self.assertTrue(output["ok"])
                self.assertFalse(output["opened"])
                self.assertTrue(output["bridge_started"])
                self.assertIn("127.0.0.1", output["url"])
                self.assertEqual(output["auth_scheme"], "jwt-hs256")
                self.assertTrue(output["evaluation_token_present"])
                self.assertIn("jwt=", output["url"])
                self.assertNotIn("token=", output["url"])
                self.assertNotIn("session=", output["url"])
                parsed = urllib.parse.urlparse(output["url"])
                query = urllib.parse.parse_qs(parsed.query)
                evaluation_token = query["jwt"][0]
                _header, payload_segment, _signature = evaluation_token.split(".")
                payload = json.loads(base64.urlsafe_b64decode(payload_segment + "=" * (-len(payload_segment) % 4)).decode("utf-8"))
                self.assertRegex(payload.get("sid", ""), r"^sha256:[0-9a-f]{64}$")
                self.assertLessEqual(
                    payload["exp"] - payload["iat"],
                    cli_main_module.MAX_EVALUATION_JWT_TTL_SECONDS,
                )
                self.assertEqual(
                    output["evaluation_token_expires_at"],
                    datetime.fromtimestamp(payload["exp"], tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                )
                self.assertNotIn("session_token", payload)
                bridge_url = query["bridge"][0]

                request = urllib.request.Request(
                    "%s/health" % bridge_url,
                    headers={"Authorization": "Bearer %s" % evaluation_token},
                    method="GET",
                )
                with urllib.request.urlopen(request, timeout=5) as response:
                    health = json.loads(response.read().decode("utf-8"))
                self.assertTrue(health["ok"])
                self.assertFalse(health["source_checkout_examples_allowed"])

                blocked_demo = urllib.request.Request(
                    "%s/live-agents/claims-triage/run" % bridge_url,
                    data=json.dumps({"scenario_id": "sensitive-crm-egress"}).encode("utf-8"),
                    headers={
                        "Authorization": "Bearer %s" % evaluation_token,
                        "Content-Type": "application/json",
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as blocked_error:
                    urllib.request.urlopen(blocked_demo, timeout=5)
                self.assertEqual(blocked_error.exception.code, 403)
                blocked_payload = json.loads(blocked_error.exception.read().decode("utf-8"))
                self.assertIn("source-checkout examples are disabled", blocked_payload["error"])

                shutdown = urllib.request.Request(
                    "%s/session/end" % bridge_url,
                    data=b"{}",
                    headers={
                        "Authorization": "Bearer %s" % evaluation_token,
                        "Content-Type": "application/json",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(shutdown, timeout=5) as response:
                    self.assertEqual(response.status, 200)

    def test_json_policy_check_supports_phase1_fixtures(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code, stdout, stderr = self.run_cli([
                    "policy",
                    "check",
                    "--policy",
                    str(ROOT / "fixtures" / "policies" / "crm-policy.json"),
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                self.assertTrue(json.loads(stdout)["ok"])

    def test_policy_check_fails_on_undeclared_high_risk_egress(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code, stdout, stderr = self.run_cli([
                    "policy",
                    "check",
                    "--policy",
                    str(RESTRICTIVE_POLICY),
                    "--trace",
                    str(CRM_REVIEW_TRACE),
                    "--fail-on",
                    "high-risk-egress",
                    "--json",
                ])
                self.assertEqual(code, 1, stderr)
                output = json.loads(stdout)
                self.assertFalse(output["ok"])
                self.assertEqual(output["findings"][1]["kind"], "undeclared_high_risk_egress")
                self.assertIn("redact", {item["action"] for item in output["policy_suggestions"]})
                self.assertNotIn("@".join(["claimant", "example.com"]), stdout)

    def test_policy_check_can_emit_privacy_map_without_failing(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code, stdout, stderr = self.run_cli([
                    "policy",
                    "check",
                    "--policy",
                    str(RESTRICTIVE_POLICY),
                    "--trace",
                    str(CRM_REVIEW_TRACE),
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                output = json.loads(stdout)
                self.assertTrue(output["ok"])
                self.assertEqual(output["privacy_maps"][0]["destinations"][0]["id"], "crm")
                self.assertIn("email", output["privacy_maps"][0]["destinations"][0]["observed_data_classes"])

    def test_ci_check_passes_with_declared_policy_trace_and_release_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code, stdout, stderr = self.run_cli([
                    "ci",
                    "check",
                    "--policy",
                    str(CRM_POLICY),
                    "--trace",
                    str(FAILED_MODEL_TRACE),
                    "--trace",
                    str(TOOL_SENSITIVE_TRACE),
                    "--manifest",
                    str(MANIFEST),
                    "--release",
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                output = json.loads(stdout)
                self.assertTrue(output["ok"])
                self.assertEqual(output["summary"]["error_count"], 0)
                self.assertEqual(output["summary"]["trace_count"], 2)
                self.assertNotIn(SYNTHETIC_SIGNATURE, stdout)
                self.assertNotIn("@".join(["claimant", "example.com"]), stdout)

    def test_ci_check_fails_on_privacy_drift_and_missing_release_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                code, stdout, stderr = self.run_cli([
                    "ci",
                    "check",
                    "--policy",
                    str(RESTRICTIVE_POLICY),
                    "--trace",
                    str(CRM_REVIEW_TRACE),
                    "--release",
                    "--json",
                ])
                self.assertEqual(code, 1, stderr)
                output = json.loads(stdout)
                codes = {finding["code"] for finding in output["findings"]}
                self.assertFalse(output["ok"])
                self.assertIn("undeclared_destination", codes)
                self.assertIn("undeclared_high_risk_egress", codes)
                self.assertIn("high_risk_unapproved_destination", codes)
                self.assertIn("manifest_required", codes)
                self.assertTrue(output["annotations"])
                self.assertNotIn("@".join(["claimant", "example.com"]), stdout)

    def test_ci_check_rejects_malformed_and_old_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                Path("bad-policy.json").write_text("{bad", encoding="utf-8")
                code, stdout, stderr = self.run_cli([
                    "ci",
                    "check",
                    "--policy",
                    "bad-policy.json",
                    "--json",
                ])
                self.assertEqual(code, 1, stderr)
                self.assertIn("policy_malformed", {finding["code"] for finding in json.loads(stdout)["findings"]})

                code, stdout, stderr = self.run_cli([
                    "ci",
                    "check",
                    "--policy",
                    str(CRM_POLICY),
                    "--min-policy-version",
                    "2",
                    "--json",
                ])
                self.assertEqual(code, 1, stderr)
                self.assertIn("policy_version_too_old", {finding["code"] for finding in json.loads(stdout)["findings"]})

    def test_ci_check_rejects_release_manifest_without_signature_or_supported_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
                manifest["runtime_version"] = "3.9.18"
                manifest["signature"]["value"] = ""
                Path("bad-release-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                code, stdout, stderr = self.run_cli([
                    "ci",
                    "check",
                    "--policy",
                    str(CRM_POLICY),
                    "--manifest",
                    "bad-release-manifest.json",
                    "--release",
                    "--json",
                ])
                self.assertEqual(code, 1, stderr)
                output = json.loads(stdout)
                codes = {finding["code"] for finding in output["findings"]}
                self.assertIn("manifest_invalid", codes)
                self.assertIn("manifest_signature_missing", codes)
                self.assertIn("runtime_unsupported", codes)
                self.assertNotIn(SYNTHETIC_SIGNATURE, stdout)

    def test_proof_create_success_writes_safe_customer_and_vendor_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = self.build_proof_manifest(
                    policy=CRM_POLICY,
                    required_secrets=["MODEL_PROVIDER_API_KEY", "CRM_API_KEY"],
                )
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                signature_value = manifest["signature"]["value"]

                code, stdout, stderr = self.run_cli([
                    "proof",
                    "create",
                    "--customer",
                    "acme-insurance",
                    "--mode",
                    "confidential",
                    "--manifest",
                    str(manifest_path),
                    "--policy",
                    str(CRM_POLICY),
                    "--trace",
                    str(TOOL_SENSITIVE_TRACE),
                    "--secret",
                    "MODEL_PROVIDER_API_KEY",
                    "--secret",
                    "CRM_API_KEY",
                    "--output-dir",
                    "proofs",
                    "--json",
                ])
                self.assertEqual(code, 0, stderr)
                output = json.loads(stdout)
                self.assertTrue(output["ok"])
                self.assertTrue(output["attestation"]["verified"])
                self.assertTrue(output["secret_release"]["released"])
                verification = Path(output["verification_page"]).read_text(encoding="utf-8")
                telemetry = json.loads(Path(output["vendor_telemetry"]).read_text(encoding="utf-8"))
                self.assertIn("Agent Capsule Verification", verification)
                self.assertIn("api.crm.example", verification)
                self.assertEqual(telemetry["health"], "ready")
                self.assertEqual(telemetry["trace_summaries"][0]["spans"][0]["policy_decision"]["action"], "redact")
                serialized = stdout + verification + json.dumps(telemetry, sort_keys=True)
                self.assertNotIn(signature_value, serialized)
                self.assertNotIn("@".join(["claimant", "example.com"]), serialized)
                self.assertNotIn("Sensitive account note", serialized)

    def test_proof_create_fails_closed_on_attestation_failure_and_writes_support_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = self.build_proof_manifest(policy=CRM_POLICY, required_secrets=["MODEL_PROVIDER_API_KEY"])
                Path("failed-attestation.json").write_text(
                    json.dumps({
                        "provider": "local-confidential-like",
                        "status": "failed",
                        "reason": "measurement mismatch",
                    }),
                    encoding="utf-8",
                )
                code, stdout, stderr = self.run_cli([
                    "proof",
                    "create",
                    "--customer",
                    "acme-insurance",
                    "--manifest",
                    str(manifest_path),
                    "--policy",
                    str(CRM_POLICY),
                    "--secret",
                    "MODEL_PROVIDER_API_KEY",
                    "--attestation-evidence",
                    "failed-attestation.json",
                    "--output-dir",
                    "proofs",
                    "--json",
                ])
                self.assertEqual(code, 1, stderr)
                output = json.loads(stdout)
                codes = {finding["code"] for finding in output["findings"]}
                self.assertIn("attestation_failed", codes)
                self.assertFalse(output["secret_release"]["released"])
                support_bundle = json.loads(Path(output["support_bundle"]).read_text(encoding="utf-8"))
                self.assertFalse(support_bundle["privacy"]["raw_payloads_included"])
                self.assertFalse(support_bundle["privacy"]["secret_values_included"])

    def test_proof_create_fails_when_required_secrets_are_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = self.build_proof_manifest(policy=CRM_POLICY, required_secrets=["CRM_API_KEY"])
                code, stdout, stderr = self.run_cli([
                    "proof",
                    "create",
                    "--customer",
                    "acme-insurance",
                    "--manifest",
                    str(manifest_path),
                    "--policy",
                    str(CRM_POLICY),
                    "--output-dir",
                    "proofs",
                    "--json",
                ])
                self.assertEqual(code, 1, stderr)
                output = json.loads(stdout)
                self.assertIn("missing_required_secrets", {finding["code"] for finding in output["findings"]})
                self.assertFalse(output["secret_release"]["released"])
                self.assertEqual(output["secret_release"]["missing_secret_names"], ["CRM_API_KEY"])

    def test_proof_create_fails_when_policy_has_undeclared_high_risk_egress(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                manifest_path = self.build_proof_manifest(policy=RESTRICTIVE_POLICY, required_secrets=[])
                code, stdout, stderr = self.run_cli([
                    "proof",
                    "create",
                    "--customer",
                    "acme-insurance",
                    "--manifest",
                    str(manifest_path),
                    "--policy",
                    str(RESTRICTIVE_POLICY),
                    "--trace",
                    str(CRM_REVIEW_TRACE),
                    "--output-dir",
                    "proofs",
                    "--json",
                ])
                self.assertEqual(code, 1, stderr)
                output = json.loads(stdout)
                codes = {finding["code"] for finding in output["findings"]}
                self.assertIn("undeclared_high_risk_egress", codes)
                self.assertIsNotNone(output["support_bundle"])
                serialized = stdout + Path(output["support_bundle"]).read_text(encoding="utf-8")
                self.assertNotIn("@".join(["claimant", "example.com"]), serialized)

    def test_malformed_config_returns_error_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            with change_dir(tmp):
                Path(".agent-capsule").mkdir()
                Path(".agent-capsule/config.json").write_text("{bad", encoding="utf-8")
                code, stdout, _stderr = self.run_cli(["trace", "list", "--json"])
                self.assertEqual(code, 1)
                output = json.loads(stdout)
                self.assertFalse(output["ok"])
                self.assertIn("malformed Agent Capsule config", output["error"])

    def test_local_api_bridge_passes_hyphen_prefixed_tokens_with_equals_form(self):
        captured = {}

        class FakeProcess:
            pid = 12345
            stdout = io.StringIO("")
            stderr = io.StringIO("")

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return FakeProcess()

        with mock.patch.object(cli_main_module.subprocess, "Popen", side_effect=fake_popen):
            with mock.patch.object(
                cli_main_module,
                "read_process_line",
                return_value='{"ok": true, "host": "127.0.0.1", "port": 3999}',
            ):
                info = cli_main_module.start_local_api_bridge(
                    trace_dir=".agent-capsule/traces",
                    policy_path="agent-capsule.policy.yaml",
                    manifest_path=None,
                    port=0,
                    session_token="-starts-with-dash",
                    jwt_secret="-secret-starts-with-dash",
                    console_url="http://127.0.0.1:3022",
                    enable_payload_reveal=False,
                    allow_source_checkout_examples=True,
                    keep_alive=False,
                )

        self.assertEqual(info["port"], 3999)
        self.assertIn("--session-token=-starts-with-dash", captured["cmd"])
        self.assertIn("--jwt-secret=-secret-starts-with-dash", captured["cmd"])
        self.assertIn("--allow-source-checkout-examples", captured["cmd"])
        self.assertNotIn("--session-token", captured["cmd"])
        self.assertNotIn("--jwt-secret", captured["cmd"])

    def test_source_checkout_pythonpath_entries_are_absolute_for_agent_subprocesses(self):
        pythonpath = cli_main_module.local_api_pythonpath("existing-path")
        entries = pythonpath.split(os.pathsep)
        self.assertIn(str(ROOT / "sdk-python" / "src"), entries)
        self.assertIn(str(ROOT / "policy-engine" / "src"), entries)
        self.assertTrue(all(Path(entry).is_absolute() for entry in entries[:-1]))
        self.assertEqual(entries[-1], "existing-path")

    def build_proof_manifest(self, policy, required_secrets):
        Path("requirements.txt").write_text("agent-capsule==0.1.0\n", encoding="utf-8")
        args = [
            "build",
            "--policy",
            str(policy),
            "--output",
            "capsule-manifest.json",
            "--build-report",
            "build-report.json",
            "--model-provider",
            "Example Model",
            "--model",
            "example-large",
            "--runtime-version",
            "3.10.14",
            "--signing-key",
            "proof-test-signing-key",
            "--key-id",
            "proof-test-key",
            "--json",
        ]
        for secret in required_secrets:
            args.extend(["--required-secret", secret])
        code, stdout, stderr = self.run_cli(args)
        self.assertEqual(code, 0, stderr)
        self.assertTrue(json.loads(stdout)["ok"])
        return Path("capsule-manifest.json")


@contextlib.contextmanager
def change_dir(path):
    previous = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
