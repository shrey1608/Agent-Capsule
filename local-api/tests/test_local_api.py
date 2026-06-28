import base64
import hmac
import json
import hashlib
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from agent_capsule import Capsule, Destination
from agent_capsule_local_api import LocalApiConfig, create_evaluation_jwt, run_server, verify_evaluation_jwt
from agent_capsule_local_api.server import MAX_EVALUATION_JWT_TTL_SECONDS


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "fixtures" / "manifests" / "signed-manifest.json"
CLAIMANT_EMAIL = "claimant" + "@" + "example.com"
MEDICAL_NOTE = "Neck pain" + " reported after accident"
SYNTHETIC_SIGNATURE = "sig" + "_test_value"
RAW_VALUES = [
    CLAIMANT_EMAIL,
    MEDICAL_NOTE,
    "Claim requires review because medical context is present",
]


def external_assurance_payload() -> Dict[str, Any]:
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


def decode_jwt_payload(jwt: str) -> Dict[str, Any]:
    parts = jwt.split(".")
    if len(parts) != 3:
        raise AssertionError("expected compact JWT")
    padding = "=" * ((4 - len(parts[1]) % 4) % 4)
    import base64

    return json.loads(base64.urlsafe_b64decode((parts[1] + padding).encode("ascii")).decode("utf-8"))


class LocalApiTests(unittest.TestCase):
    def test_auth_cors_and_safe_metadata_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                policy_path=paths["policy_path"],
                manifest_path=MANIFEST,
                allowed_console_origin="http://127.0.0.1:3022",
            )
            try:
                status, unauthorized, _headers = request_json(server, "GET", "/health")
                self.assertEqual(status, 401)
                self.assertFalse(unauthorized["ok"])

                status, unauthorized, _headers = request_json(
                    server,
                    "GET",
                    "/health",
                    token="session-token",
                    raw_bearer=True,
                    origin="http://127.0.0.1:3022",
                )
                self.assertEqual(status, 401)
                self.assertFalse(unauthorized["ok"])

                jwt_token = create_evaluation_jwt("session-token", subject="founder@example.com", company="FounderCo", ttl_seconds=600)
                status, health, headers = request_json(
                    server,
                    "GET",
                    "/health",
                    token=jwt_token,
                    origin="http://127.0.0.1:3022",
                )
                self.assertEqual(status, 200)
                self.assertTrue(health["ok"])
                self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1:3022")

                status, _health, headers = request_json(
                    server,
                    "GET",
                    "/health",
                    token=jwt_token,
                    origin="https://example.com",
                )
                self.assertEqual(status, 200)
                self.assertIsNone(headers.get("Access-Control-Allow-Origin"))

                status, health, _headers = request_json(server, "GET", "/health", token=jwt_token)
                self.assertEqual(status, 200)
                self.assertTrue(health["ok"])

                status, session, _headers = request_json(server, "GET", "/session", token=jwt_token)
                self.assertEqual(status, 200)
                self.assertTrue(session["authenticated"])
                self.assertEqual(session["auth_scheme"], "jwt-hs256")
                self.assertTrue(session["jwt_verified"])
                self.assertTrue(session["jwt_session_bound"])
                self.assertTrue(session["jwt_session_binding_verified"])
                self.assertTrue(session["customer_proof_allowed"])
                self.assertFalse(session["diagnostic_mode"])
                self.assertEqual(session["role"], "external_evaluator")
                self.assertEqual(session["subject"], "founder@example.com")
                self.assertEqual(session["company"], "FounderCo")
                self.assertEqual(session["bridge_scope"], "localhost-only")
                self.assertEqual(session["payload_policy"], "safe_metadata_only")
                self.assertNotIn("session-token", json.dumps(session, sort_keys=True))

                invalid_jwt = create_evaluation_jwt("wrong-secret", subject="founder@example.com", company="FounderCo", ttl_seconds=600)
                status, unauthorized, _headers = request_json(server, "GET", "/health", token=invalid_jwt)
                self.assertEqual(status, 401)
                self.assertFalse(unauthorized["ok"])

                run_id = paths["run_id"]
                endpoints = [
                    ("GET", "/runs", None),
                    ("GET", f"/runs/{run_id}", None),
                    ("GET", f"/runs/{run_id}/timeline", None),
                    ("GET", f"/runs/{run_id}/data-flow", None),
                    ("GET", f"/runs/{run_id}/privacy-map", None),
                    ("GET", f"/runs/{run_id}/policy-decisions", None),
                    ("POST", f"/runs/{run_id}/export-safe-trace", {"redaction_profile": "team_debug"}),
                    ("POST", f"/runs/{run_id}/replay", {"mode": "structural"}),
                    ("GET", "/manifests/claims-triage", None),
                ]
                responses = []
                for method, path, body in endpoints:
                    status, payload, _headers = request_json(
                        server,
                        method,
                        path,
                        token="session-token",
                        body=body,
                    )
                    self.assertEqual(status, 200, path)
                    responses.append(payload)

                serialized = json.dumps(responses, sort_keys=True)
                for raw_value in RAW_VALUES:
                    self.assertNotIn(raw_value, serialized)
                self.assertIn("undeclared_high_risk_egress", serialized)
                self.assertNotIn(SYNTHETIC_SIGNATURE, serialized)

                runs_response = responses[0]
                self.assertEqual(runs_response["runs"][0]["agent_under_test"]["execution_mode"], "real_agent")
                self.assertEqual(runs_response["runs"][0]["agent_under_test"]["evaluation_path"], "customer_real_agent")
                self.assertFalse(runs_response["runs"][0]["execution_capabilities"]["browser_run_scenarios"])
                self.assertFalse(runs_response["runs"][0]["execution_capabilities"]["scenario_suite"])

                run_detail = responses[1]
                self.assertFalse(run_detail["execution_capabilities"]["browser_run_scenarios"])
                self.assertFalse(run_detail["execution_capabilities"]["scenario_suite"])

                expected_manifest_hash = "sha256:%s" % hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
                manifest_response = responses[-1]
                self.assertTrue(manifest_response["configured"])
                self.assertEqual(manifest_response["manifest_hash"], expected_manifest_hash)
                self.assertEqual(manifest_response["validation_status"], "valid")
                self.assertTrue(manifest_response["signature"]["present"])
                self.assertTrue(manifest_response["policy_hash"].startswith("sha256:"))
                self.assertTrue(manifest_response["container_digest"].startswith("sha256:"))
                self.assertIn("claims_knowledge_base", manifest_response["retrieval_corpus_hashes"])
                self.assertIn("default_memory_policy", manifest_response["memory_baseline_hashes"])
                self.assertIn("medical_context_review", manifest_response["hitl_approval_policy_hashes"])
                self.assertIn("runtime", manifest_response["sbom_hashes"])
                self.assertIn("model_inventory", manifest_response["aibom_hashes"])
                self.assertIn("crypto_inventory", manifest_response["cbom_hashes"])
                self.assertTrue(manifest_response["slsa_provenance_hash"].startswith("sha256:"))
                self.assertEqual(manifest_response["slsa_level"], 1)
                self.assertIn("scitt_inclusion", manifest_response["transparency_log_anchors"])
            finally:
                stop_server(server, thread)

    def test_jwt_must_be_bound_to_current_bridge_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                jwt_secret="stable-jwt-secret",
                policy_path=paths["policy_path"],
            )
            try:
                valid_jwt = create_evaluation_jwt(
                    "stable-jwt-secret",
                    subject="founder@example.com",
                    company="FounderCo",
                    ttl_seconds=600,
                    session_token="session-token",
                )
                status, session, _headers = request_json(server, "GET", "/session", token=valid_jwt)
                self.assertEqual(status, 200)
                self.assertTrue(session["jwt_verified"])
                self.assertTrue(session["jwt_session_bound"])
                self.assertTrue(session["jwt_session_binding_verified"])
                self.assertEqual(session["auth_scheme"], "jwt-hs256")
                self.assertNotIn("session-token", json.dumps(session, sort_keys=True))

                wrong_session_jwt = create_evaluation_jwt(
                    "stable-jwt-secret",
                    subject="founder@example.com",
                    company="FounderCo",
                    ttl_seconds=600,
                    session_token="other-session-token",
                )
                status, unauthorized, _headers = request_json(server, "GET", "/health", token=wrong_session_jwt)
                self.assertEqual(status, 401)
                self.assertFalse(unauthorized["ok"])

                unbound_to_bridge_jwt = create_evaluation_jwt(
                    "stable-jwt-secret",
                    subject="founder@example.com",
                    company="FounderCo",
                    ttl_seconds=600,
                )
                status, unauthorized, _headers = request_json(server, "GET", "/health", token=unbound_to_bridge_jwt)
                self.assertEqual(status, 401)
                self.assertFalse(unauthorized["ok"])
            finally:
                stop_server(server, thread)

    def test_evaluation_jwt_ttl_is_bounded_and_future_iat_rejected(self):
        now = int(time.time())
        token = create_evaluation_jwt(
            "stable-jwt-secret",
            subject="founder@example.com",
            company="FounderCo",
            ttl_seconds=30 * 24 * 60 * 60,
            session_token="session-token",
        )
        payload = jwt_payload(token)
        self.assertLessEqual(payload["exp"] - payload["iat"], MAX_EVALUATION_JWT_TTL_SECONDS)
        self.assertIsNotNone(
            verify_evaluation_jwt(
                token,
                "stable-jwt-secret",
                expected_session_token="session-token",
            )
        )

        overlong_token = sign_test_jwt(
            "stable-jwt-secret",
            {
                "aud": "agent-capsule-console",
                "company": "FounderCo",
                "exp": now + MAX_EVALUATION_JWT_TTL_SECONDS + 3600,
                "iat": now,
                "iss": "agent-capsule-local-api",
                "jti": "overlong-test-token",
                "role": "external_evaluator",
                "sid": "sha256:%s" % hashlib.sha256(b"session-token").hexdigest(),
                "sub": "founder@example.com",
            },
        )
        self.assertIsNone(
            verify_evaluation_jwt(
                overlong_token,
                "stable-jwt-secret",
                expected_session_token="session-token",
            )
        )

        future_token = sign_test_jwt(
            "stable-jwt-secret",
            {
                "aud": "agent-capsule-console",
                "company": "FounderCo",
                "exp": now + 600,
                "iat": now + 120,
                "iss": "agent-capsule-local-api",
                "jti": "future-test-token",
                "role": "external_evaluator",
                "sid": "sha256:%s" % hashlib.sha256(b"session-token").hexdigest(),
                "sub": "founder@example.com",
            },
        )
        self.assertIsNone(
            verify_evaluation_jwt(
                future_token,
                "stable-jwt-secret",
                expected_session_token="session-token",
            )
        )

    def test_evaluation_jwt_requires_complete_external_evaluator_claims(self):
        now = int(time.time())
        session_binding = "sha256:%s" % hashlib.sha256(b"session-token").hexdigest()
        base_payload = {
            "aud": "agent-capsule-console",
            "company": "FounderCo",
            "exp": now + 600,
            "iat": now,
            "iss": "agent-capsule-local-api",
            "jti": "complete-test-token",
            "role": "external_evaluator",
            "sid": session_binding,
            "sub": "founder@example.com",
        }
        self.assertIsNotNone(
            verify_evaluation_jwt(
                sign_test_jwt("stable-jwt-secret", base_payload),
                "stable-jwt-secret",
                expected_session_token="session-token",
            )
        )

        for claim_name in ("company", "exp", "iat", "jti", "role", "sid", "sub"):
            malformed_payload = dict(base_payload)
            malformed_payload.pop(claim_name)
            with self.subTest(missing_claim=claim_name):
                self.assertIsNone(
                    verify_evaluation_jwt(
                        sign_test_jwt("stable-jwt-secret", malformed_payload),
                        "stable-jwt-secret",
                        expected_session_token="session-token",
                    )
                )

        invalid_payloads = [
            dict(base_payload, role="developer"),
            dict(base_payload, sub=" "),
            dict(base_payload, company=" "),
            dict(base_payload, jti=123),
            dict(base_payload, iat=str(now)),
            dict(base_payload, exp=str(now + 600)),
            dict(base_payload, exp=now),
            dict(base_payload, exp=now - 1),
            dict(base_payload, exp=now - 10, iat=now),
            dict(base_payload, sid="sha256:not-a-real-session-binding"),
            dict(base_payload, sid="sha256:" + ("A" * 64)),
        ]
        for index, malformed_payload in enumerate(invalid_payloads):
            with self.subTest(invalid_payload=index):
                self.assertIsNone(
                    verify_evaluation_jwt(
                        sign_test_jwt("stable-jwt-secret", malformed_payload),
                        "stable-jwt-secret",
                        expected_session_token="session-token",
                    )
                )

        self.assertIsNone(
            verify_evaluation_jwt(
                sign_test_jwt_value("stable-jwt-secret", ["not", "an", "object"], base_payload),
                "stable-jwt-secret",
                expected_session_token="session-token",
            )
        )
        self.assertIsNone(
            verify_evaluation_jwt(
                sign_test_jwt_value("stable-jwt-secret", {"alg": "HS256", "typ": "JWT"}, ["not", "an", "object"]),
                "stable-jwt-secret",
                expected_session_token="session-token",
            )
        )

        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                jwt_secret="stable-jwt-secret",
                policy_path=paths["policy_path"],
            )
            try:
                wrong_role_token = sign_test_jwt(
                    "stable-jwt-secret",
                    dict(base_payload, role="developer"),
                )
                status, unauthorized, _headers = request_json(server, "GET", "/health", token=wrong_role_token)
                self.assertEqual(status, 401)
                self.assertFalse(unauthorized["ok"])
            finally:
                stop_server(server, thread)

    def test_privacy_map_preserves_destination_declared_observed_classes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trace_dir = root / "traces"
            policy_path = root / "agent-capsule.policy.json"
            policy_path.write_text(json.dumps({
                "version": 1,
                "agent": {"name": "invoice-agent", "owner": "finance-platform"},
                "destinations": {},
                "defaults": {
                    "undeclared_high_risk_egress": "block",
                    "undeclared_destination": "warn",
                    "secrets": "block",
                },
            }, indent=2), encoding="utf-8")
            capsule = Capsule.init(
                mode="observe",
                policy=str(policy_path),
                trace_dir=str(trace_dir),
                agent_name="invoice-agent",
                agent_version="0.1.0",
            )
            model_destination = Destination(
                id="invoice_llm",
                type="model_provider",
                domain="api.model.vendor.local",
                provider="Local Model Gateway",
                risk="medium",
                observed_data_classes=["email", "invoice_amount", "invoice_id"],
            )

            with capsule.run("invoice-agent-review", run_id="run_invoice_specific_classes") as run:
                with run.span(
                    "model_call",
                    "invoice.classify",
                    payload={"model_output": "approved for payment"},
                    destination=model_destination,
                ):
                    pass

            server, thread = start_server(
                trace_dir=trace_dir,
                token="session-token",
                policy_path=policy_path,
            )
            try:
                status, privacy_map, _headers = request_json(
                    server,
                    "GET",
                    "/runs/%s/privacy-map" % run.run_id,
                    token="session-token",
                )
                self.assertEqual(status, 200)
                destination = privacy_map["destinations"][0]
                self.assertEqual(destination["id"], "invoice_llm")
                self.assertEqual(
                    destination["observed_data_classes"],
                    ["email", "invoice_amount", "invoice_id", "model_output"],
                )
                self.assertIn("undeclared_destination", destination["findings"])
                suggestion = next(
                    item for item in privacy_map["policy_suggestions"]
                    if item["action"] == "require_approval"
                )
                self.assertEqual(
                    suggestion["policy_patch"]["invoice_llm"]["require_approval"],
                    ["email", "invoice_amount", "invoice_id", "model_output"],
                )
            finally:
                stop_server(server, thread)

    def test_raw_session_token_is_diagnostic_and_cannot_create_customer_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                policy_path=paths["policy_path"],
                allow_raw_session_token=True,
            )
            try:
                status, session, _headers = request_json(
                    server,
                    "GET",
                    "/session",
                    token="session-token",
                    raw_bearer=True,
                )
                self.assertEqual(status, 200)
                self.assertTrue(session["authenticated"])
                self.assertEqual(session["auth_scheme"], "raw-session-token")
                self.assertFalse(session["jwt_verified"])
                self.assertFalse(session["jwt_session_binding_verified"])
                self.assertFalse(session["customer_proof_allowed"])
                self.assertTrue(session["diagnostic_mode"])

                status, runs, _headers = request_json(
                    server,
                    "GET",
                    "/runs",
                    token="session-token",
                    raw_bearer=True,
                )
                self.assertEqual(status, 200)
                self.assertTrue(runs["runs"])

                status, denied, _headers = request_json(
                    server,
                    "POST",
                    "/runs/%s/evidence-package" % paths["run_id"],
                    token="session-token",
                    raw_bearer=True,
                    body={
                        "policy_response": {
                            "action": "require_approval",
                            "title": "Require human approval",
                            "outcome": "Human approval is required before egress.",
                            "ci_status": "CI gate pending.",
                            "patch_preview": ["crm_tool:", "  require_approval: [email]"],
                        }
                    },
                )
                self.assertEqual(status, 403)
                self.assertFalse(denied["ok"])
                self.assertIn("server-verified evaluator JWT required", denied["error"])

                status, denied, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/latest",
                    token="session-token",
                    raw_bearer=True,
                )
                self.assertEqual(status, 403)
                self.assertFalse(denied["ok"])
                self.assertIn("server-verified evaluator JWT required", denied["error"])
            finally:
                stop_server(server, thread)

    def test_payload_reveal_is_disabled_by_default_and_audited(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            audit_path = Path(tmp) / "audit.log"
            payload_id = first_payload_id(paths["trace_dir"], paths["trace_id"])
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                audit_path=audit_path,
            )
            try:
                status, payload, _headers = request_json(
                    server,
                    "POST",
                    f"/payloads/{payload_id}",
                    token="session-token",
                    body={"trace_id": paths["trace_id"]},
                )
                self.assertEqual(status, 404)
                self.assertFalse(payload["ok"])

                status, payload, _headers = request_json(
                    server,
                    "POST",
                    f"/payloads/{payload_id}/reveal-local",
                    token="session-token",
                    body={"trace_id": paths["trace_id"]},
                )
                self.assertEqual(status, 403)
                self.assertFalse(payload["ok"])
                self.assertNotIn(CLAIMANT_EMAIL, json.dumps(payload))
            finally:
                stop_server(server, thread)

            audit = audit_path.read_text(encoding="utf-8")
            self.assertIn("payload_reveal_attempt", audit)
            self.assertIn('"allowed": false', audit)
            self.assertNotIn(CLAIMANT_EMAIL, audit)

    def test_payload_reveal_requires_explicit_server_enablement(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            audit_path = Path(tmp) / "audit-enabled.log"
            payload_id = first_payload_id(paths["trace_dir"], paths["trace_id"])
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                audit_path=audit_path,
                reveal_enabled=True,
            )
            try:
                status, payload, _headers = request_json(
                    server,
                    "POST",
                    f"/payloads/{payload_id}/reveal-local",
                    token="session-token",
                    body={"trace_id": paths["trace_id"]},
                )
                self.assertEqual(status, 200)
                self.assertTrue(payload["ok"])
                self.assertIn(CLAIMANT_EMAIL, json.dumps(payload))
            finally:
                stop_server(server, thread)

            audit = audit_path.read_text(encoding="utf-8")
            self.assertIn("payload_reveal_attempt", audit)
            self.assertIn("payload_revealed", audit)
            self.assertNotIn(CLAIMANT_EMAIL, audit)

    def test_source_checkout_live_agent_endpoint_is_disabled_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                policy_path=paths["policy_path"],
            )
            try:
                status, payload, _headers = request_json(
                    server,
                    "POST",
                    "/live-agents/claims-triage/run",
                    token="session-token",
                    body={"scenario_id": "sensitive-crm-egress"},
                )
                self.assertEqual(status, 403)
                self.assertFalse(payload["ok"])
                self.assertIn("source-checkout examples are disabled", payload["error"])

                status, suite_payload, _headers = request_json(
                    server,
                    "POST",
                    "/live-agents/claims-triage/scenario-suite",
                    token="session-token",
                )
                self.assertEqual(status, 403)
                self.assertFalse(suite_payload["ok"])
                self.assertIn("source-checkout examples are disabled", suite_payload["error"])
            finally:
                stop_server(server, thread)

    def test_live_agent_test_creates_encrypted_trace_and_safe_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            audit_path = Path(tmp) / "audit-live.log"
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                policy_path=paths["policy_path"],
                audit_path=audit_path,
                allow_source_checkout_examples=True,
            )
            try:
                status, payload, _headers = request_json(
                    server,
                    "POST",
                    "/live-agents/claims-triage/run",
                    token="session-token",
                    body={"scenario_id": "sensitive-crm-egress"},
                )
                self.assertEqual(status, 200)
                self.assertTrue(payload["ok"])
                self.assertTrue(payload["run"]["run_id"].startswith("run_live_claims_triage_"))
                self.assertEqual(payload["test_scenario"]["id"], "sensitive-crm-egress")
                self.assertEqual(payload["agent_under_test"]["execution_mode"], "source_checkout_example")
                self.assertEqual(payload["agent_under_test"]["evaluation_path"], "source_checkout_validation")
                self.assertEqual(payload["agent_under_test"]["source_file"], "examples/claims-triage-python/claims_triage.py")
                self.assertIn("Capsule.wrap_tool", payload["agent_under_test"]["instrumentation"])
                self.assertEqual(payload["test_result"]["status"], "needs_review")
                self.assertTrue(payload["test_result"]["safe_payloads_only"])
                self.assertEqual(payload["safe_trace"]["source_trace_id"], payload["run"]["trace_id"])
                self.assertGreaterEqual(payload["proof"]["policy_findings"], 1)
                self.assertTrue(payload["proof"]["safe_trace_ready"])
                self.assertIn("crm_tool", json.dumps(payload["privacy_map"]))

                serialized = json.dumps(payload, sort_keys=True)
                for raw_value in RAW_VALUES:
                    self.assertNotIn(raw_value, serialized)
                self.assertIn("hashed:email", serialized)

                index_path = paths["trace_dir"] / "payload-index" / ("%s.json" % payload["run"]["trace_id"])
                self.assertTrue(index_path.exists())
                self.assertGreater(len(json.loads(index_path.read_text(encoding="utf-8"))), 0)

                status, suite, _headers = request_json(
                    server,
                    "POST",
                    "/live-agents/claims-triage/scenario-suite",
                    token="session-token",
                    body={},
                )
                self.assertEqual(status, 200)
                self.assertTrue(suite["ok"])
                self.assertEqual(suite["scenario_count"], 3)
                self.assertEqual(suite["overall_status"], "needs_review")
                self.assertTrue(suite["safe_payloads_only"])
                self.assertEqual(
                    [result["scenario_id"] for result in suite["results"]],
                    ["sensitive-crm-egress", "metadata-only-check", "approval-required"],
                )
                self.assertTrue(all(result["run_id"].startswith("run_live_claims_triage_") for result in suite["results"]))
                serialized_suite = json.dumps(suite, sort_keys=True)
                for raw_value in RAW_VALUES:
                    self.assertNotIn(raw_value, serialized_suite)

                status, evidence, _headers = request_json(
                    server,
                    "POST",
                    "%s/evidence-package" % ("/runs/%s" % payload["run"]["run_id"]),
                    token="session-token",
                    body={
                        "policy_response": {
                            "action": "require_approval",
                            "title": "Require human approval",
                            "outcome": "Human approval is required before CRM update.",
                            "ci_status": "CI gate: passes with approval control recorded.",
                            "patch_preview": [
                                "crm_tool:",
                                "  require_approval: [email, account_notes]",
                            ],
                        },
                        "coverage": {
                            "scenario_suite_reviewed": True,
                            "suite_id": suite["suite_id"],
                            "scenario_count": suite["scenario_count"],
                            "total_findings": suite["total_findings"],
                            "safe_payloads_only": suite["safe_payloads_only"],
                        },
                    },
                )
                self.assertEqual(status, 200)
                self.assertTrue(evidence["ok"])
                self.assertTrue(evidence["package_id"].startswith("evidence_run_live_claims_triage_"))
                self.assertEqual(evidence["selected_policy_response"]["action"], "require_approval")
                self.assertEqual(evidence["contents"]["safe_trace"]["source_trace_id"], payload["run"]["trace_id"])
                self.assertEqual(evidence["contents"]["privacy_map"]["run_id"], payload["run"]["run_id"])
                self.assertFalse(evidence["redaction_attestation"]["contains_plaintext_payloads"])
                self.assertGreaterEqual(evidence["ci_gate"]["observed_high_risk_findings"], 1)
                self.assertGreaterEqual(evidence["ci_gate"]["controlled_high_risk_findings"], 1)
                self.assertEqual(evidence["ci_gate"]["open_high_risk_findings"], 0)
                self.assertFalse(evidence["ci_gate"]["real_agent_execution"])
                self.assertTrue(evidence["ci_gate"]["requires_real_agent_run"])
                self.assertEqual(evidence["ci_gate"]["status"], "review_required")
                self.assertTrue(evidence["ci_gate"]["requires_policy_commit"])
                self.assertTrue(evidence["ci_gate"]["policy_patch_verified"])
                self.assertIn("agent_capsule_cli ci check", evidence["ci_gate"]["ci_command"])
                self.assertIn("--trace-dir %s" % paths["trace_dir"], evidence["ci_gate"]["ci_command"])
                self.assertEqual(evidence["agent_under_test"]["execution_mode"], "source_checkout_example")
                self.assertEqual(evidence["agent_under_test"]["evaluation_path"], "source_checkout_validation")
                self.assertTrue(evidence["ci_gate"]["blocks_plaintext_payloads"])
                self.assertTrue(evidence["coverage"]["scenario_suite_reviewed"])
                self.assertEqual(evidence["coverage"]["scope"], "scenario_suite")
                self.assertTrue(evidence["artifact"]["saved"])
                self.assertTrue(evidence["artifact"]["relative_path"].startswith(".agent-capsule/evidence/"))
                self.assertEqual(evidence["artifact"]["verification_status"], "verified")
                self.assertTrue(evidence["artifact"]["sha256"].startswith("sha256:"))
                self.assertEqual(evidence["policy_patch"]["selected_action"], "require_approval")
                self.assertTrue(evidence["policy_patch"]["artifact"]["saved"])
                self.assertTrue(evidence["policy_patch"]["artifact"]["relative_path"].startswith(".agent-capsule/policy-patches/"))
                self.assertEqual(evidence["policy_patch"]["artifact"]["verification_status"], "verified")
                self.assertTrue(evidence["policy_patch"]["artifact"]["sha256"].startswith("sha256:"))
                self.assertIn("crm_tool", evidence["policy_patch"]["proposed_patch"])

                serialized_evidence = json.dumps(evidence, sort_keys=True)
                for raw_value in RAW_VALUES:
                    self.assertNotIn(raw_value, serialized_evidence)

                artifact_path = paths["trace_dir"].parent / "evidence" / evidence["download_filename"]
                self.assertTrue(artifact_path.exists())
                saved_artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
                self.assertEqual(saved_artifact["package_id"], evidence["package_id"])
                saved_hash = "sha256:%s" % hashlib.sha256(artifact_path.read_bytes()).hexdigest()
                self.assertEqual(saved_hash, evidence["artifact"]["sha256"])
                sidecar_path = artifact_path.with_suffix(artifact_path.suffix + ".sha256")
                self.assertTrue(sidecar_path.exists())
                self.assertIn(saved_hash, sidecar_path.read_text(encoding="utf-8"))
                saved_serialized = json.dumps(saved_artifact, sort_keys=True)
                for raw_value in RAW_VALUES:
                    self.assertNotIn(raw_value, saved_serialized)
                policy_patch_path = paths["trace_dir"].parent / "policy-patches" / Path(evidence["policy_patch"]["artifact"]["relative_path"]).name
                self.assertTrue(policy_patch_path.exists())
                policy_patch_text = policy_patch_path.read_text(encoding="utf-8")
                self.assertIn("selected_action: \"require_approval\"", policy_patch_text)
                self.assertIn("crm_tool:", policy_patch_text)
                policy_patch_hash = "sha256:%s" % hashlib.sha256(policy_patch_path.read_bytes()).hexdigest()
                self.assertEqual(policy_patch_hash, evidence["policy_patch"]["artifact"]["sha256"])
                policy_patch_sidecar = policy_patch_path.with_suffix(policy_patch_path.suffix + ".sha256")
                self.assertTrue(policy_patch_sidecar.exists())
                self.assertIn(policy_patch_hash, policy_patch_sidecar.read_text(encoding="utf-8"))

                status, verification, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/%s/verify" % evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertEqual(verification["verification_status"], "verified")
                self.assertEqual(verification["sha256"], saved_hash)

                status, customer_report, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/%s/customer-report" % evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertTrue(customer_report["ok"])
                self.assertEqual(customer_report["verification"]["status"], "verified")
                self.assertEqual(customer_report["customer_summary"]["status"], "needs_review")
                self.assertIn("Source-checkout validation", customer_report["customer_summary"]["headline"])
                self.assertEqual(customer_report["agent_under_test"]["execution_mode"], "source_checkout_example")
                self.assertEqual(customer_report["agent_under_test"]["evaluation_path"], "source_checkout_validation")
                self.assertFalse(customer_report["ci_gate"]["real_agent_execution"])
                self.assertTrue(customer_report["ci_gate"]["requires_real_agent_run"])
                self.assertEqual(customer_report["ci_gate"]["status"], "review_required")
                self.assertTrue(customer_report["ci_gate"]["requires_policy_commit"])
                self.assertTrue(customer_report["ci_gate"]["policy_patch_verified"])
                self.assertIn("agent_capsule_cli ci check", customer_report["ci_gate"]["ci_command"])
                self.assertIn("--policy agent-capsule.policy.json", customer_report["ci_gate"]["ci_command"])
                self.assertIn("--trace-dir .agent-capsule/traces", customer_report["ci_gate"]["ci_command"])
                self.assertEqual(customer_report["policy_patch"]["artifact"]["sha256"], policy_patch_hash)
                self.assertNotIn("path", customer_report["policy_patch"]["artifact"])
                self.assertNotIn("sidecar_path", customer_report["policy_patch"]["artifact"])
                self.assertTrue(customer_report["artifact"]["saved"])
                self.assertTrue(customer_report["artifact"]["relative_path"].startswith(".agent-capsule/customer-reports/"))
                self.assertEqual(customer_report["artifact"]["verification_status"], "verified")
                self.assertTrue(customer_report["artifact"]["sha256"].startswith("sha256:"))
                self.assertNotIn("path", customer_report["artifact"])
                self.assertNotIn("sidecar_path", customer_report["artifact"])
                customer_report_path = paths["trace_dir"].parent / "customer-reports" / Path(customer_report["artifact"]["relative_path"]).name
                self.assertTrue(customer_report_path.exists())
                saved_customer_report = json.loads(customer_report_path.read_text(encoding="utf-8"))
                saved_customer_report_serialized = json.dumps(saved_customer_report, sort_keys=True)
                self.assertNotIn(str(Path(tmp)), saved_customer_report_serialized)
                self.assertEqual(saved_customer_report["ci_gate"]["ci_command"], customer_report["ci_gate"]["ci_command"])
                self.assertNotIn("path", saved_customer_report["artifact"])
                self.assertNotIn("sidecar_path", saved_customer_report["artifact"])
                self.assertNotIn("path", saved_customer_report["policy_patch"]["artifact"])
                self.assertNotIn("sidecar_path", saved_customer_report["policy_patch"]["artifact"])
                customer_report_hash = "sha256:%s" % hashlib.sha256(customer_report_path.read_bytes()).hexdigest()
                self.assertEqual(customer_report_hash, customer_report["artifact"]["sha256"])
                customer_report_sidecar = customer_report_path.with_suffix(customer_report_path.suffix + ".sha256")
                self.assertTrue(customer_report_sidecar.exists())
                self.assertIn(customer_report_hash, customer_report_sidecar.read_text(encoding="utf-8"))
                self.assertEqual(customer_report["ci_gate"]["open_high_risk_findings"], 0)
                self.assertGreaterEqual(customer_report["privacy_summary"]["observed_high_risk_findings"], 1)
                self.assertGreaterEqual(customer_report["privacy_summary"]["controlled_high_risk_findings"], 1)
                self.assertEqual(customer_report["privacy_summary"]["open_high_risk_findings"], 0)
                self.assertEqual(customer_report["coverage"]["scope"], "scenario_suite")
                self.assertGreaterEqual(customer_report["scorecard"]["score"], 70)
                self.assertEqual(customer_report["scorecard"]["status"], "needs_review")
                self.assertIn("policy_patch", [
                    check["id"] for check in customer_report["scorecard"]["checks"]
                ])
                self.assertFalse(customer_report["privacy_summary"]["plaintext_payloads_included"])
                self.assertGreaterEqual(customer_report["privacy_summary"]["destination_count"], 1)
                self.assertGreaterEqual(customer_report["privacy_summary"]["finding_count"], 1)
                self.assertIn("crm_tool", json.dumps(customer_report))
                serialized_report = json.dumps(customer_report, sort_keys=True)
                for raw_value in RAW_VALUES:
                    self.assertNotIn(raw_value, serialized_report)
                    self.assertNotIn(raw_value, customer_report_path.read_text(encoding="utf-8"))

                status, trust_error, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/%s/trust-record" % evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 400)
                self.assertFalse(trust_error["ok"])
                self.assertIn("real local agent run", trust_error["error"])

                status, single_run_evidence, _headers = request_json(
                    server,
                    "POST",
                    "%s/evidence-package" % ("/runs/%s" % payload["run"]["run_id"]),
                    token="session-token",
                    body={
                        "policy_response": {
                            "action": "require_approval",
                            "title": "Require human approval",
                            "outcome": "Human approval is required before CRM update.",
                            "ci_status": "CI gate: passes with approval control recorded.",
                            "patch_preview": ["crm_tool:", "  require_approval: [email, account_notes]"],
                        }
                    },
                )
                self.assertEqual(status, 200)
                status, single_run_report, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/%s/customer-report" % single_run_evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertEqual(single_run_report["coverage"]["scope"], "single_run")
                self.assertEqual(single_run_report["customer_summary"]["status"], "needs_review")
                self.assertLess(single_run_report["scorecard"]["score"], 90)
                self.assertEqual(single_run_report["scorecard"]["status"], "needs_review")

                artifact_path.write_text(artifact_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
                status, tampered, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/%s/verify" % evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertEqual(tampered["verification_status"], "mismatch")

                status, runs, _headers = request_json(
                    server,
                    "GET",
                    "/runs",
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertIn(payload["run"]["run_id"], [run["run_id"] for run in runs["runs"]])
                suite_run = next(run for run in runs["runs"] if run["run_id"] == payload["run"]["run_id"])
                self.assertEqual(suite_run["agent_under_test"]["execution_mode"], "source_checkout_example")
                self.assertEqual(suite_run["agent_under_test"]["evaluation_path"], "source_checkout_validation")
            finally:
                stop_server(server, thread)

            audit = audit_path.read_text(encoding="utf-8")
            self.assertIn("live_agent_test_captured", audit)
            self.assertIn("sensitive-crm-egress", audit)
            self.assertIn("scenario_suite_captured", audit)
            self.assertIn("evidence_package_created", audit)
            self.assertIn("evidence_package_verified", audit)
            self.assertIn("customer_verification_report_created", audit)
            for raw_value in RAW_VALUES:
                self.assertNotIn(raw_value, audit)

    def test_unsupported_browser_run_requires_recording_real_agent_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                policy_path=paths["policy_path"],
                manifest_path=MANIFEST,
                allow_source_checkout_examples=True,
            )
            try:
                status, payload, _headers = request_json(
                    server,
                    "POST",
                    "/live-agents/contract-review/run",
                    token="session-token",
                    body={"scenario_id": "sensitive-crm-egress"},
                )
                self.assertEqual(status, 400)
                self.assertFalse(payload["ok"])
                self.assertIn("Record your own agent", payload["error"])

                status, suite_payload, _headers = request_json(
                    server,
                    "POST",
                    "/live-agents/contract-review/scenario-suite",
                    token="session-token",
                )
                self.assertEqual(status, 400)
                self.assertFalse(suite_payload["ok"])
                self.assertIn("Record your own agent", suite_payload["error"])
            finally:
                stop_server(server, thread)

    def test_review_session_paths_are_preserved_in_evidence_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace_dir = Path(tmp) / ".agent-capsule" / "review-sessions" / "session-001" / "traces"
            paths = create_trace_workspace(Path(tmp), trace_dir=trace_dir)
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                policy_path=paths["policy_path"],
                manifest_path=MANIFEST,
            )
            try:
                status, evidence, _headers = request_json(
                    server,
                    "POST",
                    "/runs/%s/evidence-package" % paths["run_id"],
                    token="session-token",
                    body={
                        "policy_response": {
                            "action": "require_approval",
                            "title": "Require human approval",
                            "outcome": "Human approval is required before CRM update.",
                            "ci_status": "CI gate: passes with approval control recorded.",
                        },
                        "coverage": {
                            "scenario_suite_reviewed": False,
                            "scenario_count": 1,
                            "total_findings": 1,
                            "safe_payloads_only": True,
                        },
                    },
                )
                self.assertEqual(status, 200)
                self.assertTrue(evidence["ok"])
                self.assertEqual(evidence["review_session"]["id"], "session-001")
                self.assertEqual(
                    evidence["review_session"]["trace_dir"],
                    ".agent-capsule/review-sessions/session-001/traces",
                )
                self.assertEqual(
                    evidence["review_session"]["artifact_root"],
                    ".agent-capsule/review-sessions/session-001",
                )
                self.assertTrue(evidence["artifact"]["relative_path"].startswith(
                    ".agent-capsule/review-sessions/session-001/evidence/"
                ))
                self.assertTrue(evidence["policy_patch"]["artifact"]["relative_path"].startswith(
                    ".agent-capsule/review-sessions/session-001/policy-patches/"
                ))
                self.assertIn("--trace-dir %s" % trace_dir, evidence["ci_gate"]["ci_command"])
                self.assertIn("--trace-dir %s" % trace_dir, evidence["policy_patch"]["ci_command"])
                self.assertTrue(evidence["ci_gate"]["real_agent_execution"])
                self.assertFalse(evidence["ci_gate"]["requires_real_agent_run"])
                self.assertEqual(evidence["agent_under_test"]["execution_mode"], "real_agent")
                self.assertEqual(evidence["agent_under_test"]["source_file"], "local trace store")
                expected_manifest_hash = "sha256:%s" % hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
                self.assertTrue(evidence["manifest"]["configured"])
                self.assertEqual(evidence["manifest"]["manifest_hash"], expected_manifest_hash)
                self.assertEqual(evidence["manifest"]["validation_status"], "valid")
                self.assertTrue(evidence["manifest"]["signature_present"])

                status, customer_report, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/%s/customer-report" % evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertEqual(customer_report["review_session"]["id"], "session-001")
                self.assertEqual(
                    customer_report["review_session"]["trace_dir"],
                    ".agent-capsule/review-sessions/session-001/traces",
                )
                self.assertEqual(customer_report["agent_under_test"]["execution_mode"], "real_agent")
                self.assertFalse(customer_report["ci_gate"]["requires_real_agent_run"])
                self.assertNotIn("Non-production", customer_report["customer_summary"]["headline"])
                self.assertIn("founder review", customer_report["customer_summary"]["headline"])

                status, trust_record, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/%s/trust-record" % evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertTrue(trust_record["ok"])
                self.assertEqual(trust_record["verification"]["verification_status"], "verified")
                self.assertTrue(trust_record["verification"]["signature_verified"])
                self.assertTrue(trust_record["artifact"]["relative_path"].startswith(
                    ".agent-capsule/review-sessions/session-001/trust-records/"
                ))
                self.assertTrue(trust_record["artifact"]["sha256"].startswith("sha256:"))
                record = trust_record["trust_record"]
                self.assertEqual(record["record_type"], "agent_capsule.enterprise_trust_record")
                self.assertEqual(record["subject"]["execution_mode"], "real_agent")
                self.assertEqual(record["subject"]["evaluation_path"], "customer_real_agent")
                self.assertEqual(record["claims"]["real_agent_execution"], True)
                self.assertFalse(record["claims"]["plaintext_payloads_included"])
                self.assertTrue(record["claims"]["manifest_configured"])
                self.assertEqual(record["claims"]["manifest_hash"], expected_manifest_hash)
                self.assertEqual(record["agent_manifest"]["manifest_hash"], expected_manifest_hash)
                self.assertEqual(record["agent_manifest"]["validation_status"], "valid")
                self.assertTrue(record["agent_manifest"]["signature_present"])
                self.assertEqual(record["agent_manifest"]["retrieval_corpus_hash_count"], 1)
                self.assertEqual(record["agent_manifest"]["memory_baseline_hash_count"], 1)
                self.assertEqual(record["agent_manifest"]["hitl_approval_policy_hash_count"], 1)
                self.assertEqual(record["agent_manifest"]["sbom_hash_count"], 1)
                self.assertEqual(record["agent_manifest"]["aibom_hash_count"], 1)
                self.assertEqual(record["agent_manifest"]["cbom_hash_count"], 1)
                self.assertTrue(record["agent_manifest"]["slsa_provenance_hash"].startswith("sha256:"))
                self.assertEqual(record["agent_manifest"]["slsa_level"], 1)
                self.assertEqual(record["agent_manifest"]["transparency_log_anchor_count"], 1)
                self.assertEqual(record["assurance_matrix"]["profile"], "agent_capsule.enterprise_assurance_matrix.v1")
                self.assertEqual(record["assurance_matrix"]["checks"]["agent_identity"]["status"], "signed_manifest_bound")
                self.assertEqual(
                    record["assurance_matrix"]["checks"]["tool_policy_enforcement"]["status"],
                    "software_local_policy_hooks",
                )
                self.assertEqual(record["assurance_matrix"]["checks"]["supply_chain_provenance"]["status"], "signed_manifest_bound")
                self.assertEqual(record["assurance_matrix"]["checks"]["supply_chain_provenance"]["sbom_hash_count"], 1)
                self.assertEqual(record["assurance_matrix"]["checks"]["supply_chain_provenance"]["aibom_hash_count"], 1)
                self.assertEqual(record["assurance_matrix"]["checks"]["supply_chain_provenance"]["cbom_hash_count"], 1)
                self.assertEqual(record["assurance_matrix"]["checks"]["supply_chain_provenance"]["slsa_level"], 1)
                self.assertEqual(record["assurance_matrix"]["checks"]["supply_chain_provenance"]["transparency_log_anchor_count"], 1)
                self.assertEqual(record["assurance_matrix"]["checks"]["retrieval_corpus_inventory"]["status"], "manifest_bound")
                self.assertEqual(record["assurance_matrix"]["checks"]["memory_baseline_inventory"]["status"], "manifest_bound")
                self.assertEqual(record["assurance_matrix"]["checks"]["delegation_chain_inventory"]["status"], "not_configured")
                self.assertEqual(record["assurance_matrix"]["checks"]["hitl_policy_inventory"]["status"], "manifest_bound")
                self.assertEqual(record["assurance_matrix"]["checks"]["a2a_delegation"]["status"], "not_observed")
                self.assertEqual(record["assurance_matrix"]["checks"]["hitl_approval_controls"]["status"], "policy_response_bound")
                self.assertEqual(record["assurance_matrix"]["checks"]["workload_identity"]["status"], "localhost_jwt_subject")
                self.assertEqual(record["assurance_matrix"]["checks"]["auth_posture"]["status"], "localhost_jwt_hs256")
                self.assertEqual(
                    record["assurance_matrix"]["checks"]["auth_posture"]["review_access"],
                    "server_verified_session_bound_jwt",
                )
                self.assertTrue(record["assurance_matrix"]["checks"]["auth_posture"]["session_bound_jwt"])
                self.assertFalse(record["assurance_matrix"]["external_certification"]["trace_certified"])
                self.assertFalse(record["assurance_matrix"]["external_certification"]["cmcp_certified"])
                self.assertEqual(record["signature"]["algorithm"], "HS256")
                self.assertEqual(record["signature"]["key_id"], "local-api-bridge")
                self.assertEqual(
                    {artifact["kind"] for artifact in record["artifacts"]},
                    {"evidence_package", "policy_patch", "customer_report", "trace_claim", "gateway_claim"},
                )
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
                self.assertTrue(all(artifact["hash_verified"] for artifact in record["artifacts"]))
                trust_record_path = paths["trace_dir"].parent / "trust-records" / Path(trust_record["artifact"]["relative_path"]).name
                trace_claim_path = trust_record_path.with_name("%s.trace-claim.jwt" % record["package_id"])
                gateway_claim_path = trust_record_path.with_name("%s.gateway-claim.jwt" % record["package_id"])
                self.assertTrue(trust_record_path.exists())
                self.assertTrue(trust_record_path.with_suffix(trust_record_path.suffix + ".sha256").exists())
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
                saved_trust_record = json.loads(trust_record_path.read_text(encoding="utf-8"))
                self.assertEqual(saved_trust_record["signature"], record["signature"])

                status, customer_return, _headers = request_json(
                    server,
                    "POST",
                    "/evidence-packages/%s/customer-return" % evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertEqual(customer_return["return_type"], "agent_capsule.customer_return_package")
                self.assertEqual(customer_return["zip"]["verification_status"], "verified")
                self.assertTrue(customer_return["zip"]["sha256"].startswith("sha256:"))
                return_zip_path = paths["trace_dir"].parent / "customer-return-packages" / Path(customer_return["zip"]["relative_path"]).name
                self.assertTrue(return_zip_path.exists())
                self.assertTrue(return_zip_path.with_suffix(return_zip_path.suffix + ".sha256").exists())
                with zipfile.ZipFile(return_zip_path) as archive:
                    names = set(archive.namelist())
                    self.assertTrue(any(name.endswith("/RETURN_MANIFEST.json") for name in names))
                    self.assertTrue(any(name.endswith("/evidence_package/%s.json" % evidence["package_id"]) for name in names))
                    self.assertTrue(any(name.endswith("/policy_patch/%s.policy-patch.yaml" % evidence["package_id"]) for name in names))
                    self.assertTrue(any(name.endswith("/customer_report/%s.customer-report.json" % evidence["package_id"]) for name in names))
                    self.assertTrue(any(name.endswith("/trace_claim/%s.trace-claim.jwt" % evidence["package_id"]) for name in names))
                    self.assertTrue(any(name.endswith("/gateway_claim/%s.gateway-claim.jwt" % evidence["package_id"]) for name in names))
                    self.assertTrue(any(name.endswith("/enterprise_trust_record/%s.enterprise-trust-record.json" % evidence["package_id"]) for name in names))
                    self.assertFalse(any(name.endswith(".enc") or name.endswith(".log") for name in names))
                    manifest_name = next(name for name in names if name.endswith("/RETURN_MANIFEST.json"))
                    manifest_payload = json.loads(archive.read(manifest_name).decode("utf-8"))
                    self.assertEqual(manifest_payload["return_type"], "agent_capsule.customer_return_package")
                    self.assertEqual(manifest_payload["verification"]["all_artifact_hashes_verified"], True)
                    self.assertIn("review access JWTs or bearer tokens", manifest_payload["do_not_send"])
                    self.assertNotIn("absolute_path", json.dumps(manifest_payload, sort_keys=True))
                    self.assertNotIn(str(Path(tmp)), json.dumps(manifest_payload, sort_keys=True))
                self.assertNotIn("absolute_path", json.dumps(customer_return, sort_keys=True))
                self.assertNotIn(str(Path(tmp)), json.dumps(trust_record, sort_keys=True))

                status, restored, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/latest",
                    token="session-token",
                )
                self.assertEqual(status, 200)
                self.assertTrue(restored["ok"])
                self.assertEqual(restored["review_session"]["id"], "session-001")
                self.assertEqual(restored["latest"]["package_id"], evidence["package_id"])
                self.assertEqual(restored["latest"]["evidence_package"]["artifact"]["verification_status"], "verified")
                self.assertEqual(restored["latest"]["verification"]["verification_status"], "verified")
                self.assertEqual(restored["latest"]["customer_report"]["artifact"]["relative_path"], customer_report["artifact"]["relative_path"])
                self.assertEqual(restored["latest"]["trust_record"]["artifact"]["relative_path"], trust_record["artifact"]["relative_path"])
                self.assertEqual(restored["latest"]["customer_return"]["zip"]["relative_path"], customer_return["zip"]["relative_path"])
                self.assertEqual(restored["latest"]["customer_return"]["zip"]["verification_status"], "verified")
                self.assertNotIn("absolute_path", json.dumps(restored, sort_keys=True))
                self.assertNotIn(str(Path(tmp)), json.dumps(restored, sort_keys=True))
            finally:
                stop_server(server, thread)

    def test_trust_record_binds_external_assurance_evidence_from_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace_dir = Path(tmp) / ".agent-capsule" / "review-sessions" / "session-001" / "traces"
            paths = create_trace_workspace(Path(tmp), trace_dir=trace_dir)
            external_path = Path(tmp) / "external-assurance.json"
            external_path.write_text(json.dumps(external_assurance_payload(), indent=2, sort_keys=True), encoding="utf-8")
            server, thread = start_server(
                trace_dir=paths["trace_dir"],
                token="session-token",
                policy_path=paths["policy_path"],
                manifest_path=MANIFEST,
                external_assurance_evidence_path=external_path,
            )
            try:
                status, evidence, _headers = request_json(
                    server,
                    "POST",
                    "/runs/%s/evidence-package" % paths["run_id"],
                    token="session-token",
                    body={
                        "policy_response": {
                            "action": "require_approval",
                            "title": "Require human approval",
                            "outcome": "Human approval is required before CRM update.",
                            "ci_status": "CI gate: passes with approval control recorded.",
                        },
                        "coverage": {
                            "scenario_suite_reviewed": False,
                            "scenario_count": 1,
                            "total_findings": 1,
                            "safe_payloads_only": True,
                        },
                    },
                )
                self.assertEqual(status, 200)
                status, trust_record, _headers = request_json(
                    server,
                    "GET",
                    "/evidence-packages/%s/trust-record" % evidence["package_id"],
                    token="session-token",
                )
                self.assertEqual(status, 200)
                record = trust_record["trust_record"]
                self.assertEqual(
                    record["external_assurance_evidence"]["profile"],
                    "agent_capsule.external_assurance_evidence.v1",
                )
                self.assertEqual(record["external_assurance_evidence"]["source_relative_path"], "external-assurance.json")
                matrix = record["assurance_matrix"]
                self.assertTrue(matrix["external_certification"]["trace_certified"])
                self.assertTrue(matrix["external_certification"]["cmcp_certified"])
                self.assertTrue(matrix["external_certification"]["slsa_attested"])
                self.assertTrue(matrix["external_certification"]["sbom_aibom_attested"])
                self.assertTrue(matrix["external_certification"]["cbom_attested"])
                self.assertTrue(matrix["external_certification"]["transparency_anchored"])
                self.assertTrue(matrix["external_certification"]["hardware_attested"])
                self.assertTrue(matrix["checks"]["supply_chain_provenance"]["external_slsa_attested"])
                self.assertTrue(matrix["checks"]["supply_chain_provenance"]["external_sbom_aibom_attested"])
                self.assertTrue(matrix["checks"]["supply_chain_provenance"]["external_cbom_attested"])
                self.assertTrue(matrix["checks"]["supply_chain_provenance"]["external_transparency_anchored"])
                self.assertTrue(record["claims"]["external_slsa_attested"])
                self.assertTrue(record["claims"]["external_sbom_aibom_attested"])
                self.assertTrue(record["claims"]["external_cbom_attested"])
                self.assertTrue(record["claims"]["external_transparency_anchored"])
                self.assertTrue(record["trace_claim"]["external_trace_certified"])
                self.assertTrue(record["gateway_claim"]["external_cmcp_certified"])
                self.assertTrue(record["gateway_claim"]["cmcp_gateway_attested"])
                self.assertNotIn(str(Path(tmp)), json.dumps(record, sort_keys=True))
            finally:
                stop_server(server, thread)

    def test_session_end_stops_non_keep_alive_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = create_trace_workspace(Path(tmp))
            server, thread = start_server(trace_dir=paths["trace_dir"], token="session-token")
            status, payload, _headers = request_json(
                server,
                "POST",
                "/session/end",
                token="session-token",
            )
            self.assertEqual(status, 200)
            self.assertTrue(payload["ok"])
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            server.server_close()


def create_trace_workspace(root: Path, trace_dir: Optional[Path] = None) -> Dict[str, Any]:
    trace_dir = trace_dir or root / ".agent-capsule" / "traces"
    policy_path = root / "agent-capsule.policy.json"
    policy_path.write_text(json.dumps({
        "version": 1,
        "agent": {"name": "claims-triage", "owner": "platform-team"},
        "destinations": {
            "model_vendor": {
                "type": "model_provider",
                "domain": "models.example.com",
                "risk": "medium",
                "allowed_data": ["email", "account_notes", "model_output"],
                "redact": [],
                "require_approval": [],
            }
        },
        "defaults": {
            "undeclared_high_risk_egress": "block",
            "undeclared_destination": "warn",
            "secrets": "block",
        },
    }, indent=2), encoding="utf-8")

    capsule = Capsule.init(
        mode="observe",
        policy=str(policy_path),
        trace_dir=str(trace_dir),
        agent_name="claims-triage",
        agent_version="0.1.0",
    )
    model_destination = Destination(
        id="model_vendor",
        type="model_provider",
        domain="models.example.com",
        provider="Example Models",
        risk="medium",
    )
    crm_destination = Destination(
        id="crm_tool",
        type="external_tool",
        domain="crm.example.com",
        provider="Example CRM",
        risk="high",
    )
    with capsule.run("triage", run_id="run_local_api_001") as run:
        with run.span(
            "model_call",
            "coverage-review-model",
            payload={
                "email": CLAIMANT_EMAIL,
                "account_notes": MEDICAL_NOTE,
            },
            destination=model_destination,
            token_count=7,
        ):
            pass
        with run.span(
            "tool_call",
            "crm-update",
            payload={
                "email": CLAIMANT_EMAIL,
                "account_notes": MEDICAL_NOTE,
            },
            destination=crm_destination,
        ):
            pass
        run.record_output("Claim requires review because medical context is present")
    return {
        "trace_dir": trace_dir,
        "policy_path": policy_path,
        "run_id": run.run_id,
        "trace_id": run.trace_id,
    }


def first_payload_id(trace_dir: Path, trace_id: str) -> str:
    records = json.loads((trace_dir / "payload-index" / f"{trace_id}.json").read_text(encoding="utf-8"))
    return records[0]["payload_id"]


def start_server(
    trace_dir: Path,
    token: str,
    jwt_secret: Optional[str] = None,
    policy_path: Optional[Path] = None,
    manifest_path: Optional[Path] = None,
    audit_path: Optional[Path] = None,
    reveal_enabled: bool = False,
    allowed_console_origin: Optional[str] = None,
    allow_raw_session_token: bool = False,
    external_assurance_evidence_path: Optional[Path] = None,
    allow_source_checkout_examples: bool = False,
) -> Tuple[Any, threading.Thread]:
    server = run_server(LocalApiConfig(
        trace_dir=trace_dir,
        session_token=token,
        jwt_secret=jwt_secret,
        port=0,
        policy_path=policy_path,
        manifest_path=manifest_path,
        audit_path=audit_path,
        reveal_enabled=reveal_enabled,
        allowed_console_origin=allowed_console_origin,
        allow_raw_session_token=allow_raw_session_token,
        external_assurance_evidence_path=external_assurance_evidence_path,
        allow_source_checkout_examples=allow_source_checkout_examples,
    ))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def stop_server(server: Any, thread: threading.Thread) -> None:
    server.shutdown()
    thread.join(timeout=3)
    server.server_close()


def request_json(
    server: Any,
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[Dict[str, Any]] = None,
    origin: Optional[str] = None,
    raw_bearer: bool = False,
) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    url = "http://127.0.0.1:%s%s" % (server.server_address[1], path)
    data = json.dumps(body or {}).encode("utf-8") if body is not None else None
    headers = {}
    if token:
        bearer = token if raw_bearer or token.count(".") == 2 else create_evaluation_jwt(token)
        headers["Authorization"] = "Bearer %s" % bearer
    if origin:
        headers["Origin"] = origin
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, json.loads(raw), dict(exc.headers)


def jwt_payload(token: str) -> Dict[str, Any]:
    _header, payload, _signature = token.split(".")
    padding = "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode((payload + padding).encode("ascii")).decode("utf-8"))


def jwt_segment(value: Any) -> str:
    raw = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sign_test_jwt(secret: str, payload: Dict[str, Any]) -> str:
    return sign_test_jwt_value(secret, {"alg": "HS256", "typ": "JWT"}, payload)


def sign_test_jwt_value(secret: str, header_value: Any, payload_value: Any) -> str:
    header = jwt_segment(header_value)
    body = jwt_segment(payload_value)
    signing_input = "%s.%s" % (header, body)
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    return "%s.%s" % (signing_input, base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"))


if __name__ == "__main__":
    unittest.main()
