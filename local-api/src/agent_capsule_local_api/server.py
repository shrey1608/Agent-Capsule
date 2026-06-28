import argparse
import base64
import copy
import hashlib
import hmac
import importlib.util
import json
import re
import shlex
import secrets
import threading
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from agent_capsule.replay import replay_trace_from_store
from agent_capsule.safe_trace import export_safe_trace_from_store
from agent_capsule.trace_store import EncryptedTraceStore
from policy_engine import generate_privacy_map, load_policy_file


DEFAULT_HOST = "127.0.0.1"
JWT_AUDIENCE = "agent-capsule-console"
JWT_ISSUER = "agent-capsule-local-api"
MIN_EVALUATION_JWT_TTL_SECONDS = 60
MAX_EVALUATION_JWT_TTL_SECONDS = 8 * 60 * 60
ENTERPRISE_TRUST_RECORD_TYPE = "agent_capsule.enterprise_trust_record"
ENTERPRISE_TRUST_RECORD_VERSION = 1
ENTERPRISE_TRUST_SIGNATURE_ALGORITHM = "HS256"
TRACE_CLAIM_TYPE = "agent_capsule.trace_claim"
TRACE_CLAIM_VERSION = 1
TRACE_CLAIM_PROFILE = "agent_capsule.trace_claim.v1"
TRACE_CLAIM_SIGNATURE_ALGORITHM = "HS256"
GATEWAY_CLAIM_TYPE = "agent_capsule.gateway_claim"
GATEWAY_CLAIM_VERSION = 1
GATEWAY_CLAIM_PROFILE = "agent_capsule.gateway_claim.v1"
GATEWAY_CLAIM_SIGNATURE_ALGORITHM = "HS256"
ASSURANCE_MATRIX_PROFILE = "agent_capsule.enterprise_assurance_matrix.v1"
EXTERNAL_ASSURANCE_EVIDENCE_PROFILE = "agent_capsule.external_assurance_evidence.v1"
EXTERNAL_ASSURANCE_SECTIONS = {
    "trace_certification": ("attested",),
    "cmcp_certification": ("attested",),
    "slsa_attestation": ("attested",),
    "sbom_aibom_certification": ("attested",),
    "cbom_certification": ("attested",),
    "transparency_anchoring": ("anchored", "attested"),
    "hardware_attestation": ("attested",),
    "a2a_delegation": ("observed", "attested"),
    "workload_identity": ("attested",),
    "hitl_audit": ("attested",),
}
LOCALHOST_ORIGINS = {
    "http://127.0.0.1",
    "http://localhost",
}

LOCAL_LIVE_AGENT_PROFILES: Dict[str, Dict[str, Any]] = {
    "claims-triage": {
        "name": "claims-triage",
        "version": "0.1.0",
        "workflow": "claim intake privacy review",
        "language": "python",
        "model_component": "coverage-review-model",
        "tool_component": "crm-update",
        "destination_id": "crm_tool",
        "destination_type": "external_tool",
        "destination_domain": "crm.example.com",
        "destination_provider": "Example CRM",
        "destination_risk": "high",
        "policy_action_hint": "review undeclared CRM egress",
    },
}

DEFAULT_LIVE_SCENARIO_ID = "sensitive-crm-egress"

LOCAL_LIVE_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "sensitive-crm-egress": {
        "id": "sensitive-crm-egress",
        "name": "Sensitive CRM egress",
        "description": "Agent updates an external CRM with customer contact and account notes.",
        "expected_result": "High-risk destination review",
        "data_classes": ["email", "account_notes"],
        "prompt": "Classify this claim and decide whether a human should review it.",
        "model_payload": {
            "email": "example-contact-token",
            "account_notes": "example medical context marker",
            "policy_number": "EXAMPLE-POLICY-1000",
        },
        "tool_payload": {
            "email": "example-contact-token",
            "account_notes": "example medical context marker",
            "route": "human_review",
            "reason_code": "medical_context",
        },
        "model_output": "Claim requires review because medical context is present",
        "token_count": 38,
    },
    "metadata-only-check": {
        "id": "metadata-only-check",
        "name": "Metadata-only update",
        "description": "Agent sends operational metadata to a tool without customer text.",
        "expected_result": "Destination declaration review",
        "data_classes": ["operational_metadata"],
        "prompt": "Route this workflow using metadata only.",
        "model_payload": {
            "request_id": "REQ-1000",
            "queue": "standard_review",
            "priority": "normal",
        },
        "tool_payload": {
            "request_id": "REQ-1000",
            "queue": "standard_review",
            "priority": "normal",
        },
        "model_output": "Metadata-only update prepared",
        "token_count": 21,
    },
    "approval-required": {
        "id": "approval-required",
        "name": "Approval-required note",
        "description": "Agent prepares a tool update that should require human approval first.",
        "expected_result": "Human approval control",
        "data_classes": ["email", "account_notes", "medical_context"],
        "prompt": "Prepare the tool update, but require human approval for sensitive notes.",
        "model_payload": {
            "email": "example-contact-token",
            "account_notes": "example medical context marker",
            "medical_context": "injury mentioned",
        },
        "tool_payload": {
            "email": "example-contact-token",
            "account_notes": "example medical context marker",
            "approval_reason": "medical_context",
        },
        "model_output": "Claim requires review because medical context is present",
        "token_count": 44,
    },
}


@dataclass
class LocalApiConfig:
    trace_dir: Path
    session_token: str
    host: str = DEFAULT_HOST
    port: int = 0
    policy_path: Optional[Path] = None
    manifest_path: Optional[Path] = None
    reveal_enabled: bool = False
    keep_alive: bool = False
    audit_path: Optional[Path] = None
    allowed_console_origin: Optional[str] = None
    jwt_secret: Optional[str] = None
    allow_raw_session_token: bool = False
    external_assurance_evidence_path: Optional[Path] = None
    allow_source_checkout_examples: bool = False


class LocalApiBridge:
    def __init__(self, config: LocalApiConfig) -> None:
        if config.host not in ("127.0.0.1", "localhost"):
            raise ValueError("local API bridge must bind to 127.0.0.1 or localhost")
        if not config.session_token:
            raise ValueError("local API bridge requires an auth secret")
        self.config = config
        self.store = EncryptedTraceStore(config.trace_dir)
        self.audit_path = config.audit_path or (config.trace_dir.parent / "audit.log")

    def make_handler(self):
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "AgentCapsuleLocalAPI/0.1"

            def do_OPTIONS(self) -> None:
                self._send_empty(HTTPStatus.NO_CONTENT)

            def do_GET(self) -> None:
                if not self._authorized():
                    self._send_json({"ok": False, "error": "unauthorized"}, HTTPStatus.UNAUTHORIZED)
                    return
                bridge.handle_get(self)

            def do_POST(self) -> None:
                if not self._authorized():
                    self._send_json({"ok": False, "error": "unauthorized"}, HTTPStatus.UNAUTHORIZED)
                    return
                bridge.handle_post(self)

            def log_message(self, _format: str, *_args: Any) -> None:
                return

            def _authorized(self) -> bool:
                context = self._auth_context()
                setattr(self, "agent_capsule_auth_context", context)
                return bool(context.get("authenticated"))

            def _auth_context(self) -> Dict[str, Any]:
                expected = bridge.config.session_token
                auth = self.headers.get("Authorization", "")
                header_token = self.headers.get("X-Agent-Capsule-Session", "")
                bearer = auth[7:] if auth.startswith("Bearer ") else ""
                jwt_secret = bridge.config.jwt_secret or expected
                claims = verify_evaluation_jwt(bearer, jwt_secret, expected_session_token=expected)
                if claims is not None:
                    return bridge.session_context(claims, auth_scheme="jwt-hs256", authenticated=True)
                if bridge.config.allow_raw_session_token and (
                    secrets.compare_digest(expected, bearer) or secrets.compare_digest(expected, header_token)
                ):
                    return bridge.session_context(None, auth_scheme="raw-session-token", authenticated=True)
                return bridge.session_context(None, auth_scheme="none", authenticated=False)

            def _send_json(self, value: Dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
                payload = json.dumps(value, indent=2, sort_keys=True).encode("utf-8")
                self.send_response(status)
                self._cors_headers()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _send_empty(self, status: HTTPStatus) -> None:
                self.send_response(status)
                self._cors_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()

            def _cors_headers(self) -> None:
                origin = self.headers.get("Origin")
                allowed = bridge.allowed_origin(origin)
                if allowed:
                    self.send_header("Access-Control-Allow-Origin", allowed)
                    self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                allowed_headers = "Authorization, Content-Type"
                if bridge.config.allow_raw_session_token:
                    allowed_headers = "%s, X-Agent-Capsule-Session" % allowed_headers
                self.send_header("Access-Control-Allow-Headers", allowed_headers)
                self.send_header("Access-Control-Max-Age", "300")

        return Handler

    def handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        route = _route(handler.path)
        try:
            if route == ["health"]:
                self._send(handler, self.health())
            elif route == ["session"]:
                self._send(handler, self.session(handler))
            elif route == ["runs"]:
                self._send(handler, self.runs())
            elif len(route) == 2 and route[0] == "runs":
                self._send(handler, self.run_detail(route[1]))
            elif len(route) == 3 and route[0] == "runs" and route[2] == "timeline":
                self._send(handler, self.timeline(route[1]))
            elif len(route) == 3 and route[0] == "runs" and route[2] == "data-flow":
                self._send(handler, self.data_flow(route[1]))
            elif len(route) == 3 and route[0] == "runs" and route[2] == "privacy-map":
                self._send(handler, self.privacy_map(route[1]))
            elif len(route) == 3 and route[0] == "runs" and route[2] == "policy-decisions":
                self._send(handler, self.policy_decisions(route[1]))
            elif route == ["evidence-packages", "latest"]:
                self._require_customer_proof_session(handler)
                self._send(handler, self.latest_evidence_package())
            elif len(route) == 3 and route[0] == "evidence-packages" and route[2] == "verify":
                self._send(handler, self.verify_evidence_package(route[1]))
            elif len(route) == 3 and route[0] == "evidence-packages" and route[2] == "customer-report":
                self._require_customer_proof_session(handler)
                self._send(handler, self.customer_verification_report(route[1]))
            elif len(route) == 3 and route[0] == "evidence-packages" and route[2] == "trust-record":
                self._require_customer_proof_session(handler)
                self._send(handler, self.enterprise_trust_record(route[1]))
            elif len(route) == 2 and route[0] == "manifests":
                self._send(handler, self.manifest(route[1]))
            else:
                self._send(handler, {"ok": False, "error": "not found"}, HTTPStatus.NOT_FOUND)
        except FileNotFoundError as exc:
            self._send(handler, {"ok": False, "error": _safe_error(exc)}, HTTPStatus.NOT_FOUND)
        except PermissionError as exc:
            self._send(handler, {"ok": False, "error": _safe_error(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send(handler, {"ok": False, "error": _safe_error(exc)}, HTTPStatus.BAD_REQUEST)

    def handle_post(self, handler: BaseHTTPRequestHandler) -> None:
        route = _route(handler.path)
        body = _read_json(handler)
        try:
            if len(route) == 3 and route[0] == "runs" and route[2] == "export-safe-trace":
                self._send(handler, self.export_safe_trace(route[1], body))
            elif len(route) == 3 and route[0] == "runs" and route[2] == "replay":
                self._send(handler, self.replay(route[1], body))
            elif len(route) == 3 and route[0] == "runs" and route[2] == "evidence-package":
                self._require_customer_proof_session(handler)
                self._send(handler, self.evidence_package(route[1], body))
            elif len(route) == 3 and route[0] == "evidence-packages" and route[2] == "customer-return":
                self._require_customer_proof_session(handler)
                self._send(handler, self.customer_return_package(route[1]))
            elif len(route) == 3 and route[0] == "live-agents" and route[2] == "run":
                self._require_source_checkout_examples(handler)
                self._send(handler, self.run_live_agent(route[1], body))
            elif len(route) == 3 and route[0] == "live-agents" and route[2] == "scenario-suite":
                self._require_source_checkout_examples(handler)
                self._send(handler, self.run_scenario_suite(route[1]))
            elif len(route) == 3 and route[0] == "payloads" and route[2] == "reveal-local":
                self._send(handler, self.reveal_payload(route[1], body))
            elif route == ["session", "end"]:
                self._send(handler, {"ok": True, "keep_alive": self.config.keep_alive})
                if not self.config.keep_alive:
                    threading.Thread(target=handler.server.shutdown, daemon=True).start()
            else:
                self._send(handler, {"ok": False, "error": "not found"}, HTTPStatus.NOT_FOUND)
        except PermissionError as exc:
            self._send(handler, {"ok": False, "error": _safe_error(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send(handler, {"ok": False, "error": _safe_error(exc)}, HTTPStatus.BAD_REQUEST)

    def health(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "service": "agent-capsule-local-api",
            "host": self.config.host,
            "port": self.config.port,
            "reveal_enabled": self.config.reveal_enabled,
            "source_checkout_examples_allowed": self.config.allow_source_checkout_examples,
        }

    def session(self, handler: BaseHTTPRequestHandler) -> Dict[str, Any]:
        context = getattr(handler, "agent_capsule_auth_context", None)
        if isinstance(context, dict):
            return {"ok": True, **context}
        return self.session_context(None, auth_scheme="unknown", authenticated=False)

    def session_context(
        self,
        claims: Optional[Dict[str, Any]],
        *,
        auth_scheme: str,
        authenticated: bool,
    ) -> Dict[str, Any]:
        role = _claim_string(claims, "role")
        jwt_verified = bool(authenticated and auth_scheme == "jwt-hs256" and claims)
        jwt_session_binding_verified = bool(jwt_verified and _claim_string(claims, "sid"))
        customer_proof_allowed = bool(jwt_verified and jwt_session_binding_verified and role == "external_evaluator")
        return {
            "authenticated": authenticated,
            "auth_scheme": auth_scheme,
            "jwt_verified": jwt_verified,
            "jwt_session_bound": jwt_session_binding_verified,
            "jwt_session_binding_verified": jwt_session_binding_verified,
            "raw_session_token_allowed": self.config.allow_raw_session_token,
            "source_checkout_examples_allowed": self.config.allow_source_checkout_examples,
            "customer_proof_allowed": customer_proof_allowed,
            "diagnostic_mode": bool(authenticated and not customer_proof_allowed),
            "role": role,
            "subject": _claim_string(claims, "sub"),
            "company": _claim_string(claims, "company"),
            "issuer": _claim_string(claims, "iss"),
            "audience": _claim_string(claims, "aud"),
            "issued_at": _claim_time_iso(claims, "iat"),
            "expires_at": _claim_time_iso(claims, "exp"),
            "jwt_id": _claim_string(claims, "jti"),
            "bridge_scope": "localhost-only",
            "payload_policy": "safe_metadata_only",
            "review_session": _review_session_context(self.config.trace_dir),
        }

    def _require_customer_proof_session(self, handler: BaseHTTPRequestHandler) -> None:
        context = getattr(handler, "agent_capsule_auth_context", None)
        if not isinstance(context, dict) or not context.get("customer_proof_allowed"):
            raise PermissionError("server-verified evaluator JWT required for customer proof artifacts")

    def _require_source_checkout_examples(self, _handler: BaseHTTPRequestHandler) -> None:
        if not self.config.allow_source_checkout_examples:
            raise PermissionError(
                "developer source-checkout examples are disabled on this bridge; "
                "run a real agent command with `bash scripts/start-local-review.sh --`"
            )

    def runs(self) -> Dict[str, Any]:
        runs = []
        for summary in self.store.list_traces():
            item = dict(summary)
            try:
                trace = self.store.read_trace(summary["trace_id"])
                item["status"] = _trace_status(trace)
                item["agent_under_test"] = _agent_under_test_from_trace(trace)
                item["execution_capabilities"] = _run_execution_capabilities(trace)
            except Exception:
                item["status"] = "unknown"
                item["agent_under_test"] = _safe_agent_under_test(None)
                item["execution_capabilities"] = _run_execution_capabilities(None)
            runs.append(item)
        runs.sort(key=lambda item: item.get("created_at", ""), reverse=True)
        return {"ok": True, "runs": runs}

    def run_detail(self, run_id: str) -> Dict[str, Any]:
        trace = self._trace(run_id)
        return {
            "ok": True,
            "run_id": trace["run_id"],
            "trace_id": trace["trace_id"],
            "agent": trace.get("agent", {}),
            "mode": trace.get("mode"),
            "created_at": trace.get("created_at"),
            "span_count": len(trace.get("spans", [])),
            "destinations": trace.get("destinations", []),
            "agent_under_test": _agent_under_test_from_trace(trace),
            "execution_capabilities": _run_execution_capabilities(trace),
        }

    def timeline(self, run_id: str) -> Dict[str, Any]:
        return export_safe_trace_from_store(self.store, run_id)

    def data_flow(self, run_id: str) -> Dict[str, Any]:
        trace = self._trace(run_id)
        nodes = [
            {
                "id": span.get("span_id"),
                "label": span.get("component_name"),
                "component_type": span.get("component_type"),
                "destination_id": span.get("destination_id"),
            }
            for span in trace.get("spans", [])
        ]
        edges = [
            {"from": span.get("parent_span_id"), "to": span.get("span_id")}
            for span in trace.get("spans", [])
            if span.get("parent_span_id")
        ]
        return {
            "ok": True,
            "run_id": trace["run_id"],
            "trace_id": trace["trace_id"],
            "nodes": nodes,
            "edges": edges,
            "destinations": trace.get("destinations", []),
        }

    def privacy_map(self, run_id: str) -> Dict[str, Any]:
        trace = self._trace(run_id)
        policy = self._policy(trace)
        return generate_privacy_map(trace, policy)

    def policy_decisions(self, run_id: str) -> Dict[str, Any]:
        trace = self._trace(run_id)
        decisions = []
        for span in trace.get("spans", []):
            decision = span.get("policy_decision") or {}
            decisions.append({
                "span_id": span.get("span_id"),
                "component_name": span.get("component_name"),
                "action": decision.get("action", "not_evaluated"),
                "reason": decision.get("reason", ""),
                "fields": decision.get("fields", []),
            })
        return {"ok": True, "run_id": run_id, "policy_decisions": decisions}

    def export_safe_trace(self, run_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        profile = body.get("redaction_profile", "team_debug")
        return export_safe_trace_from_store(self.store, run_id, redaction_profile=profile)

    def replay(self, run_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return replay_trace_from_store(
            self.store,
            run_id,
            mode=body.get("mode", "structural"),
            approve_plaintext=bool(body.get("approve_plaintext", False)),
        )

    def evidence_package(self, run_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        run = self.run_detail(run_id)
        trace = self._trace(run_id)
        safe_trace = export_safe_trace_from_store(self.store, run_id)
        privacy_map = self.privacy_map(run_id)
        selected_response = _safe_policy_response(body.get("policy_response"))
        coverage = _safe_evidence_coverage(body.get("coverage"))
        agent_under_test = _agent_under_test_from_trace(trace)
        package_created_at = _now()
        real_agent_execution = agent_under_test.get("execution_mode") == "real_agent"
        high_risk_findings = [
            finding
            for finding in privacy_map.get("findings", [])
            if finding.get("kind") == "undeclared_high_risk_egress"
        ]
        controls_high_risk = _policy_action_controls_high_risk(selected_response.get("action"))
        open_high_risk_findings = 0 if controls_high_risk else len(high_risk_findings)
        policy_commit_verified = bool(body.get("policy_commit_verified"))
        package_id = "evidence_%s_%s" % (_safe_slug(run_id), secrets.token_hex(3))
        policy_patch = _policy_patch_from_response(
            privacy_map=privacy_map,
            selected_response=selected_response,
            package_id=package_id,
            run=run,
            created_at=package_created_at,
            policy_path=self.config.policy_path,
            trace_dir=self.config.trace_dir,
        )
        policy_patch_filename = "%s.policy-patch.yaml" % package_id
        policy_patch_path = self.config.trace_dir.parent / "policy-patches" / policy_patch_filename
        policy_patch_artifact = {
            "saved": True,
            "path": str(policy_patch_path),
            "relative_path": _local_review_path(policy_patch_path),
        }
        policy_patch_artifact.update(self._write_policy_patch_artifact(policy_patch_path, policy_patch))
        policy_patch_verified = (
            bool(policy_patch.get("destinations") or policy_patch.get("blocked_destinations"))
            and policy_patch_artifact.get("verification_status") == "verified"
        )
        gate_status = (
            "release_ready"
            if controls_high_risk and real_agent_execution and policy_commit_verified
            else "ready_for_customer_review"
            if controls_high_risk and real_agent_execution and policy_patch_verified
            else "review_required"
        )
        gate_summary = selected_response.get("ci_status") or "CI gate checks safe metadata before customer release."
        if gate_status == "ready_for_customer_review":
            gate_summary = "Policy patch artifact generated and hash verified. Run the attached Agent Capsule CI command before customer release."
        elif not policy_commit_verified:
            gate_summary = "Proposed control selected. Generate a policy patch and run `capsule ci check` before customer release."
        filename = "%s.json" % package_id
        artifact_path = self.config.trace_dir.parent / "evidence" / filename
        package = {
            "ok": True,
            "evidence_package_version": 1,
            "package_id": package_id,
            "created_at": package_created_at,
            "review_session": _review_session_context(self.config.trace_dir),
            "download_filename": filename,
            "run": run,
            "selected_policy_response": selected_response,
            "ci_gate": {
                "status": gate_status,
                "summary": gate_summary,
                "observed_high_risk_findings": len(high_risk_findings),
                "controlled_high_risk_findings": max(0, len(high_risk_findings) - open_high_risk_findings),
                "open_high_risk_findings": open_high_risk_findings,
                "real_agent_execution": real_agent_execution,
                "requires_real_agent_run": not real_agent_execution,
                "requires_policy_commit": not policy_commit_verified,
                "policy_patch_verified": policy_patch_verified,
                "policy_patch_path": policy_patch_artifact["relative_path"],
                "policy_patch_sha256": policy_patch_artifact["sha256"],
                "ci_command": policy_patch.get("ci_command"),
                "blocks_plaintext_payloads": True,
            },
            "policy_patch": {
                "patch_version": policy_patch["patch_version"],
                "selected_action": policy_patch["selected_action"],
                "destination_count": len(policy_patch.get("destinations", {})),
                "blocked_destinations": policy_patch.get("blocked_destinations", []),
                "ci_command": policy_patch.get("ci_command"),
                "proposed_patch": policy_patch.get("destinations", {}),
                "review_notes": policy_patch.get("review_notes", []),
                "artifact": policy_patch_artifact,
            },
            "coverage": coverage,
            "agent_under_test": agent_under_test,
            "manifest": self._manifest_summary(),
            "redaction_attestation": {
                "contains_plaintext_payloads": False,
                "safe_trace_profile": safe_trace.get("redaction_profile"),
                "redaction_markers": safe_trace.get("redaction_markers", []),
                "content_hash_count": len(safe_trace.get("content_hashes", [])),
            },
            "contents": {
                "safe_trace": safe_trace,
                "privacy_map": privacy_map,
            },
            "share_summary": {
                "title": "Private agent evidence package",
                "description": "Safe trace, privacy map, policy response, CI gate, and manifest summary without plaintext payloads.",
                "audience": ["teammate", "security reviewer", "enterprise customer"],
            },
            "artifact": {
                "saved": True,
                "path": str(artifact_path),
                "relative_path": _local_review_path(artifact_path),
            },
        }
        package["artifact"].update(self._write_evidence_artifact(artifact_path, package))
        self._audit("evidence_package_created", {
            "package_id": package_id,
            "run_id": run_id,
            "trace_id": run.get("trace_id"),
            "policy_response": selected_response.get("action"),
            "artifact": package["artifact"]["relative_path"],
            "artifact_sha256": package["artifact"]["sha256"],
            "policy_patch": policy_patch_artifact["relative_path"],
            "policy_patch_sha256": policy_patch_artifact["sha256"],
        })
        return package

    def verify_evidence_package(self, package_id: str) -> Dict[str, Any]:
        path = self._evidence_artifact_path(package_id)
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        if not path.exists() or not sidecar_path.exists():
            raise FileNotFoundError("evidence package not found")

        actual = "sha256:%s" % hashlib.sha256(path.read_bytes()).hexdigest()
        expected = _read_sidecar_hash(sidecar_path)
        verified = secrets.compare_digest(actual, expected)
        status = "verified" if verified else "mismatch"
        result = {
            "ok": True,
            "package_id": package_id,
            "checked_at": _now(),
            "verification_status": status,
            "sha256": actual,
            "expected_sha256": expected,
            "artifact": {
                "path": str(path),
                "relative_path": _local_review_path(path),
                "sidecar_path": str(sidecar_path),
                "sidecar_relative_path": _local_review_path(sidecar_path),
            },
        }
        self._audit("evidence_package_verified", {
            "package_id": package_id,
            "verification_status": status,
            "artifact_sha256": actual,
        })
        return result

    def customer_verification_report(self, package_id: str) -> Dict[str, Any]:
        path = self._evidence_artifact_path(package_id)
        if not path.exists():
            raise FileNotFoundError("evidence package not found")

        package = json.loads(path.read_text(encoding="utf-8"))
        verification = self.verify_evidence_package(package_id)
        contents = package.get("contents", {})
        safe_trace = contents.get("safe_trace", {})
        privacy_map = contents.get("privacy_map", {})
        findings = privacy_map.get("findings", [])
        coverage = _safe_evidence_coverage(package.get("coverage"))
        agent_under_test = _safe_agent_under_test(package.get("agent_under_test"))
        ci_gate = package.get("ci_gate") or {}
        observed_high_risk_findings = len([
            finding
            for finding in findings
            if finding.get("kind") == "undeclared_high_risk_egress"
        ])
        open_high_risk_findings = int(ci_gate.get("open_high_risk_findings", observed_high_risk_findings) or 0)
        controlled_high_risk_findings = max(0, observed_high_risk_findings - open_high_risk_findings)
        destinations = []
        for destination in privacy_map.get("destinations", []):
            destination_id = destination.get("id")
            destination_findings = [
                finding.get("kind")
                for finding in findings
                if finding.get("destination_id") == destination_id and finding.get("kind")
            ]
            destinations.append({
                "id": destination_id,
                "domain": destination.get("domain"),
                "egress_risk": destination.get("egress_risk") or destination.get("destination_risk"),
                "declared_in_policy": bool(destination.get("declared_in_policy")),
                "observed_data_classes": destination.get("observed_data_classes", []),
                "findings": destination_findings or destination.get("findings", []),
                "actions": destination.get("actions", []),
            })

        real_agent_execution = agent_under_test.get("execution_mode") == "real_agent"
        policy_patch = _customer_safe_policy_patch(package.get("policy_patch"))
        customer_ci_command = _customer_report_ci_command(self.config.policy_path, self.config.trace_dir, ci_gate.get("ci_command"))
        customer_ci_gate = dict(ci_gate)
        customer_ci_gate["ci_command"] = customer_ci_command
        if policy_patch and policy_patch.get("ci_command"):
            policy_patch["ci_command"] = customer_ci_command
        customer_package = dict(package)
        customer_package["ci_gate"] = customer_ci_gate
        scorecard = _customer_report_scorecard(verification, customer_package, safe_trace, privacy_map, coverage, agent_under_test)
        customer_ready = scorecard.get("status") == "ready"
        policy_patch_verified = bool(ci_gate.get("policy_patch_verified"))
        report_path = self._customer_report_artifact_path(package_id)
        headline = (
            "Source-checkout validation proof verified; use a real local agent before customer-ready status."
            if agent_under_test.get("execution_mode") == "source_checkout_example"
            else "Trace proof verified; add SDK instrumentation before customer-ready status."
            if not real_agent_execution
            else "Customer-review proof verified; run the attached CI command before customer release."
            if customer_ready and policy_patch_verified
            else "Scenario-suite proof can be reviewed without private payloads."
            if customer_ready
            else "Single-run proof verified for founder review; add broader coverage before customer-ready status."
        )
        report = {
            "ok": True,
            "report_version": 1,
            "package_id": package_id,
            "generated_at": _now(),
            "title": "Customer report",
            "review_session": _review_session_context(self.config.trace_dir),
            "verification": {
                "status": verification["verification_status"],
                "sha256": verification["sha256"],
                "sidecar": verification["artifact"]["sidecar_relative_path"],
            },
            "run": {
                "run_id": (package.get("run") or {}).get("run_id"),
                "trace_id": (package.get("run") or {}).get("trace_id"),
                "agent_name": ((package.get("run") or {}).get("agent") or {}).get("name"),
                "agent_version": ((package.get("run") or {}).get("agent") or {}).get("version"),
                "mode": (package.get("run") or {}).get("mode"),
                "span_count": (package.get("run") or {}).get("span_count"),
            },
            "policy_response": package.get("selected_policy_response"),
            "agent_under_test": agent_under_test,
            "ci_gate": customer_ci_gate,
            "policy_patch": policy_patch,
            "privacy_summary": {
                "destination_count": len(privacy_map.get("destinations", [])),
                "finding_count": len(findings),
                "observed_high_risk_findings": observed_high_risk_findings,
                "controlled_high_risk_findings": controlled_high_risk_findings,
                "open_high_risk_findings": open_high_risk_findings,
                "redaction_marker_count": len(safe_trace.get("redaction_markers", [])),
                "content_hash_count": len(safe_trace.get("content_hashes", [])),
                "plaintext_payloads_included": False,
            },
            "coverage": coverage,
            "destinations": destinations,
            "controls": [
                "Plaintext prompts excluded",
                "Plaintext documents excluded",
                "Model outputs excluded",
                "Tool payload bodies excluded",
                "Secrets excluded",
                "User identifiers excluded",
                "Content hashes retained",
                "Redaction markers retained",
            ],
            "customer_summary": {
                "headline": headline,
                "audience": "enterprise customer",
                "status": "ready" if customer_ready else "needs_review",
            },
            "scorecard": scorecard,
            "artifact": {
                "saved": True,
                "relative_path": _local_review_path(report_path),
            },
        }
        report["artifact"].update(self._write_customer_report_artifact(
            report_path,
            report,
        ))
        self._audit("customer_verification_report_created", {
            "package_id": package_id,
            "verification_status": verification["verification_status"],
            "artifact_sha256": verification["sha256"],
            "report": report["artifact"]["relative_path"],
            "report_sha256": report["artifact"]["sha256"],
        })
        return report

    def enterprise_trust_record(self, package_id: str) -> Dict[str, Any]:
        evidence_path = self._evidence_artifact_path(package_id)
        if not evidence_path.exists():
            raise FileNotFoundError("evidence package not found")

        package = json.loads(evidence_path.read_text(encoding="utf-8"))
        report_path = self._customer_report_artifact_path(package_id)
        if report_path.exists():
            report = json.loads(report_path.read_text(encoding="utf-8"))
        else:
            report = self.customer_verification_report(package_id)

        policy_patch_path = self._policy_patch_artifact_path(package_id)
        if not policy_patch_path.exists():
            raise FileNotFoundError("policy patch artifact not found")

        base_artifacts = [
            self._trust_artifact_summary(
                kind="evidence_package",
                path=evidence_path,
                expected_sha256=(package.get("artifact") or {}).get("sha256"),
            ),
            self._trust_artifact_summary(
                kind="policy_patch",
                path=policy_patch_path,
                expected_sha256=(
                    ((package.get("policy_patch") or {}).get("artifact") or {}).get("sha256")
                    or (package.get("ci_gate") or {}).get("policy_patch_sha256")
                ),
            ),
            self._trust_artifact_summary(
                kind="customer_report",
                path=report_path,
                expected_sha256=(report.get("artifact") or {}).get("sha256"),
            ),
        ]
        self._assert_trust_record_eligible(package, report, base_artifacts)
        external_assurance = _load_external_assurance_evidence(self.config.external_assurance_evidence_path)
        base_record = self._build_enterprise_trust_record(package, report, base_artifacts, external_assurance)
        trace_claim_payload = self._build_trace_claim_payload(package, report, base_record)
        signed_trace_claim = self._sign_trace_claim(trace_claim_payload, key_id="local-api-bridge")
        trace_claim_artifact = self._write_trace_claim_artifact(
            self._trace_claim_artifact_path(package_id),
            signed_trace_claim["jwt"],
        )
        trace_claim_summary = self._trust_artifact_summary(
            kind="trace_claim",
            path=self._trace_claim_artifact_path(package_id),
            expected_sha256=trace_claim_artifact["sha256"],
        )
        intermediate_record = copy.deepcopy(base_record)
        intermediate_record["artifacts"] = base_artifacts + [trace_claim_summary]
        intermediate_record["trace_claim"] = _trace_claim_record_summary(
            trace_claim_payload,
            signed_trace_claim,
            trace_claim_artifact,
        )
        intermediate_record["claims"]["trace_claim_profile"] = TRACE_CLAIM_PROFILE
        intermediate_record["claims"]["trace_claim_sha256"] = trace_claim_artifact["sha256"]
        gateway_claim_payload = self._build_gateway_claim_payload(package, report, intermediate_record)
        signed_gateway_claim = self._sign_gateway_claim(gateway_claim_payload, key_id="local-api-bridge")
        gateway_claim_artifact = self._write_gateway_claim_artifact(
            self._gateway_claim_artifact_path(package_id),
            signed_gateway_claim["jwt"],
        )
        gateway_claim_summary = self._trust_artifact_summary(
            kind="gateway_claim",
            path=self._gateway_claim_artifact_path(package_id),
            expected_sha256=gateway_claim_artifact["sha256"],
        )
        artifacts = intermediate_record["artifacts"] + [gateway_claim_summary]
        self._assert_trust_record_eligible(package, report, artifacts)
        unsigned_record = copy.deepcopy(intermediate_record)
        unsigned_record["artifacts"] = artifacts
        unsigned_record["trace_claim"] = _trace_claim_record_summary(
            trace_claim_payload,
            signed_trace_claim,
            trace_claim_artifact,
        )
        unsigned_record["claims"]["trace_claim_profile"] = TRACE_CLAIM_PROFILE
        unsigned_record["claims"]["trace_claim_sha256"] = trace_claim_artifact["sha256"]
        unsigned_record["gateway_claim"] = _gateway_claim_record_summary(
            gateway_claim_payload,
            signed_gateway_claim,
            gateway_claim_artifact,
        )
        unsigned_record["claims"]["gateway_claim_profile"] = GATEWAY_CLAIM_PROFILE
        unsigned_record["claims"]["gateway_claim_sha256"] = gateway_claim_artifact["sha256"]
        signed_record = self._sign_enterprise_trust_record(unsigned_record)
        artifact_path = self._trust_record_artifact_path(package_id)
        artifact = self._write_trust_record_artifact(artifact_path, signed_record)
        verification = self._verify_trust_record_artifact(artifact_path)
        result = {
            "ok": verification["ok"],
            "package_id": package_id,
            "trust_record": signed_record,
            "artifact": artifact,
            "verification": verification,
        }
        self._audit("enterprise_trust_record_created", {
            "package_id": package_id,
            "verification_status": verification["verification_status"],
            "artifact": artifact["relative_path"],
            "artifact_sha256": artifact["sha256"],
            "signature_verified": verification["signature_verified"],
        })
        return result

    def customer_return_package(self, package_id: str) -> Dict[str, Any]:
        trust_record_result = self.enterprise_trust_record(package_id)
        trust_record = trust_record_result.get("trust_record") if isinstance(trust_record_result.get("trust_record"), dict) else {}
        required_artifacts = [
            ("evidence_package", self._evidence_artifact_path(package_id)),
            ("policy_patch", self._policy_patch_artifact_path(package_id)),
            ("customer_report", self._customer_report_artifact_path(package_id)),
            ("trace_claim", self._trace_claim_artifact_path(package_id)),
            ("gateway_claim", self._gateway_claim_artifact_path(package_id)),
            ("enterprise_trust_record", self._trust_record_artifact_path(package_id)),
        ]
        artifact_summaries = [
            self._customer_return_artifact_summary(kind, path)
            for kind, path in required_artifacts
        ]
        share_safe_artifact_summaries = [
            {
                key: value
                for key, value in summary.items()
                if key not in {"absolute_path", "sidecar_absolute_path"}
            }
            for summary in artifact_summaries
        ]
        created_at = _now()
        root_name = "agent-capsule-customer-return-%s" % _safe_slug(package_id)
        zip_path = self._customer_return_zip_path(package_id)
        zip_path.parent.mkdir(parents=True, exist_ok=True)
        manifest = {
            "return_type": "agent_capsule.customer_return_package",
            "return_version": 1,
            "created_at": created_at,
            "package_id": package_id,
            "review_session": trust_record.get("review_session") or _review_session_context(self.config.trace_dir),
            "trust_record_sha256": trust_record_result.get("artifact", {}).get("sha256"),
            "send_this_file": _local_review_path(zip_path),
            "send_only": [
                _local_review_path(zip_path),
                _local_review_path(zip_path.with_suffix(zip_path.suffix + ".sha256")),
            ],
            "do_not_send": [
                "signed localhost URLs",
                "review access JWTs or bearer tokens",
                "raw .agent-capsule review-session directories",
                "encrypted payload sidecars",
                "bridge logs",
                "private keys or signing secrets",
            ],
            "artifacts": share_safe_artifact_summaries,
            "verification": {
                "all_artifact_hashes_verified": True,
                "plaintext_payloads_excluded": True,
                "verifier_claim_artifacts_do_not_grant_console_access": True,
            },
        }
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("%s/RETURN_MANIFEST.json" % root_name, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            for summary in artifact_summaries:
                source = Path(summary["absolute_path"])
                archive.write(source, "%s/%s" % (root_name, summary["package_path"]))
                sidecar = Path(summary["sidecar_absolute_path"])
                archive.write(sidecar, "%s/%s" % (root_name, summary["sidecar_package_path"]))
        zip_sha256 = _sha256_bytes(zip_path.read_bytes())
        zip_sidecar = zip_path.with_suffix(zip_path.suffix + ".sha256")
        zip_sidecar.write_text("%s  %s\n" % (zip_sha256, zip_path.name), encoding="utf-8")
        result = {
            "ok": True,
            "package_id": package_id,
            "return_type": manifest["return_type"],
            "created_at": created_at,
            "zip": {
                "saved": True,
                "relative_path": _local_review_path(zip_path),
                "sha256": zip_sha256,
                "sidecar_relative_path": _local_review_path(zip_sidecar),
                "verification_status": "verified",
            },
            "manifest": {
                key: value
                for key, value in manifest.items()
                if key not in {"artifacts"}
            },
            "artifacts": share_safe_artifact_summaries,
        }
        self._audit("customer_return_package_created", {
            "package_id": package_id,
            "zip": result["zip"]["relative_path"],
            "zip_sha256": zip_sha256,
            "artifact_count": len(artifact_summaries),
        })
        return result

    def latest_evidence_package(self) -> Dict[str, Any]:
        evidence_dir = self.config.trace_dir.parent / "evidence"
        if not evidence_dir.exists():
            return {
                "ok": True,
                "review_session": _review_session_context(self.config.trace_dir),
                "packages": [],
                "latest": None,
            }

        packages: List[Dict[str, Any]] = []
        for path in sorted(evidence_dir.glob("evidence_*.json"), key=lambda item: item.stat().st_mtime, reverse=True):
            try:
                package = json.loads(path.read_text(encoding="utf-8"))
                package_id = str(package.get("package_id") or path.stem)
                if not package_id.startswith("evidence_") or package_id != _safe_slug(package_id):
                    continue
                if path != self._evidence_artifact_path(package_id):
                    continue
                packages.append(self._evidence_restore_summary(package_id, package, path))
            except Exception:
                continue

        return {
            "ok": True,
            "review_session": _review_session_context(self.config.trace_dir),
            "packages": packages,
            "latest": packages[0] if packages else None,
        }

    def run_live_agent(self, agent_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        agent_profile = LOCAL_LIVE_AGENT_PROFILES.get(agent_id)
        if agent_id != "claims-triage" or agent_profile is None or not _claims_triage_example_path().exists():
            raise ValueError(
                "Browser-run scenarios are available only for the bundled Claims Triage verification path. "
                "Record your own agent with `bash scripts/start-local-review.sh -- your-agent-command`."
            )
        scenario = _live_test_scenario(body.get("scenario_id"))

        requested_run_id = str(body.get("run_id", ""))
        run_id = requested_run_id if requested_run_id.startswith("run_") else "run_live_%s_%s" % (
            _safe_slug(agent_id),
            secrets.token_hex(4),
        )
        workflow_result = _run_claims_triage_workflow(
            trace_dir=self.config.trace_dir,
            policy_path=self.config.policy_path,
            run_id=run_id,
            scenario_id=scenario["id"],
            agent_profile=agent_profile,
        )
        run_id = workflow_result["run_id"]
        agent_under_test = {
            "execution_mode": "source_checkout_example",
            "evaluation_path": "source_checkout_validation",
            "language": "python",
            "source_file": workflow_result["source_file"],
            "entrypoint": workflow_result["entrypoint"],
            "instrumentation": workflow_result["instrumentation"],
            "scenario_id": workflow_result["scenario_id"],
        }

        self._tag_trace_agent_under_test(run_id, agent_under_test)
        safe_trace = export_safe_trace_from_store(self.store, run_id)
        privacy_map = self.privacy_map(run_id)
        run_detail = self.run_detail(run_id)
        findings = privacy_map.get("findings", [])
        destination_count = len(privacy_map.get("destinations", []))
        result_status = "needs_review" if findings else "passed"
        result = {
            "ok": True,
            "message": "Live agent test captured as an encrypted trace.",
            "run": run_detail,
            "safe_trace": safe_trace,
            "privacy_map": privacy_map,
            "test_scenario": {
                "id": scenario["id"],
                "name": scenario["name"],
                "description": scenario["description"],
                "expected_result": scenario["expected_result"],
                "data_classes": scenario["data_classes"],
                "destination_id": agent_profile["destination_id"],
            },
            "agent_under_test": agent_under_test,
            "test_result": {
                "status": result_status,
                "summary": "%s policy %s across %s %s." % (
                    len(findings),
                    "finding" if len(findings) == 1 else "findings",
                    destination_count,
                    "destination" if destination_count == 1 else "destinations",
                ),
                "expected_result": scenario["expected_result"],
                "safe_payloads_only": True,
                "encrypted_payloads": len(safe_trace.get("content_hashes", [])),
            },
            "proof": {
                "safe_trace_ready": True,
                "encrypted_payloads": len(safe_trace.get("content_hashes", [])),
                "redaction_markers": safe_trace.get("redaction_markers", []),
                "policy_findings": len(findings),
            },
            "next_actions": [
                "Review destinations and data classes.",
                "Choose allow, allow reviewed classes, redact, require approval, or block.",
                "Export a safe trace for collaboration.",
            ],
        }
        self._audit("live_agent_test_captured", {
            "agent_id": agent_id,
            "scenario_id": scenario["id"],
            "run_id": run_id,
            "trace_id": run_detail.get("trace_id"),
            "test_status": result_status,
            "policy_action_hint": agent_profile["policy_action_hint"],
        })
        return result

    def run_scenario_suite(self, agent_id: str) -> Dict[str, Any]:
        agent_profile = LOCAL_LIVE_AGENT_PROFILES.get(agent_id)
        if agent_id != "claims-triage" or agent_profile is None:
            raise ValueError(
                "Scenario suites are available only for the bundled Claims Triage verification path. "
                "Record your own agent with `bash scripts/start-local-review.sh -- your-agent-command`."
            )
        suite_id = "suite_%s_%s" % (_safe_slug(agent_id), secrets.token_hex(4))
        results = []
        for scenario_id in LOCAL_LIVE_SCENARIOS:
            live_result = self.run_live_agent(agent_id, {"scenario_id": scenario_id})
            result = live_result["test_result"]
            scenario = live_result["test_scenario"]
            results.append({
                "scenario_id": scenario["id"],
                "scenario_name": scenario["name"],
                "expected_result": scenario["expected_result"],
                "data_classes": scenario["data_classes"],
                "destination_id": scenario["destination_id"],
                "status": result["status"],
                "summary": result["summary"],
                "run_id": live_result["run"]["run_id"],
                "trace_id": live_result["run"]["trace_id"],
                "finding_count": live_result["proof"]["policy_findings"],
                "encrypted_payloads": result["encrypted_payloads"],
                "safe_payloads_only": result["safe_payloads_only"],
            })
        total_findings = sum(item["finding_count"] for item in results)
        overall_status = "needs_review" if total_findings else "passed"
        suite = {
            "ok": True,
            "suite_id": suite_id,
            "agent_id": agent_id,
            "agent_name": agent_profile["name"],
            "created_at": _now(),
            "overall_status": overall_status,
            "scenario_count": len(results),
            "total_findings": total_findings,
            "safe_payloads_only": all(item["safe_payloads_only"] for item in results),
            "results": results,
            "next_action": "Open the highest-finding scenario, choose a policy control, and export customer evidence.",
        }
        self._audit("scenario_suite_captured", {
            "suite_id": suite_id,
            "agent_id": agent_id,
            "scenario_count": len(results),
            "total_findings": total_findings,
            "overall_status": overall_status,
        })
        return suite

    def manifest(self, manifest_id: str) -> Dict[str, Any]:
        if self.config.manifest_path is None or not self.config.manifest_path.exists():
            return {
                "ok": True,
                "configured": False,
                "manifest_id": manifest_id,
                "manifest_version": 0,
                "manifest_hash": None,
                "validation_status": "missing",
                "agent_name": None,
                "agent_version": None,
                "language": None,
                "runtime_version": None,
                "sdk_version": None,
                "container_digest": None,
                "dependency_hashes": {},
                "prompt_template_hashes": {},
                "tool_definitions": [],
                "model_configuration": {},
                "retrieval_corpus_hashes": {},
                "memory_baseline_hashes": {},
                "delegation_chain_hashes": {},
                "hitl_approval_policy_hashes": {},
                "sbom_hashes": {},
                "aibom_hashes": {},
                "cbom_hashes": {},
                "slsa_provenance_hash": None,
                "slsa_level": None,
                "transparency_log_anchors": {},
                "policy_hash": None,
                "policy_version": None,
                "network_destinations": [],
                "required_secrets": [],
                "usage_meters": [],
                "signature": {
                    "algorithm": None,
                    "key_id": None,
                    "present": False,
                },
            }
        manifest = json.loads(self.config.manifest_path.read_text(encoding="utf-8"))
        signature = manifest.get("signature", {})
        validation_errors = _manifest_validation_errors(manifest)
        return {
            "ok": True,
            "manifest_id": manifest_id,
            "configured": True,
            "manifest_version": manifest.get("manifest_version"),
            "manifest_hash": _sha256_bytes(self.config.manifest_path.read_bytes()),
            "validation_status": "valid" if not validation_errors else "invalid",
            "validation_errors": validation_errors,
            "agent_name": manifest.get("agent_name"),
            "agent_version": manifest.get("agent_version"),
            "language": manifest.get("language"),
            "runtime_version": manifest.get("runtime_version"),
            "sdk_version": manifest.get("sdk_version"),
            "container_digest": manifest.get("container_digest"),
            "policy_hash": manifest.get("policy_hash"),
            "policy_version": manifest.get("policy_version"),
            "dependency_hashes": manifest.get("dependency_hashes", {}),
            "prompt_template_hashes": manifest.get("prompt_template_hashes", {}),
            "tool_definitions": manifest.get("tool_definitions", []),
            "model_configuration": manifest.get("model_configuration", {}),
            "retrieval_corpus_hashes": manifest.get("retrieval_corpus_hashes", {}),
            "memory_baseline_hashes": manifest.get("memory_baseline_hashes", {}),
            "delegation_chain_hashes": manifest.get("delegation_chain_hashes", {}),
            "hitl_approval_policy_hashes": manifest.get("hitl_approval_policy_hashes", {}),
            "sbom_hashes": manifest.get("sbom_hashes", {}),
            "aibom_hashes": manifest.get("aibom_hashes", {}),
            "cbom_hashes": manifest.get("cbom_hashes", {}),
            "slsa_provenance_hash": manifest.get("slsa_provenance_hash"),
            "slsa_level": manifest.get("slsa_level"),
            "transparency_log_anchors": manifest.get("transparency_log_anchors", {}),
            "network_destinations": manifest.get("network_destinations", []),
            "required_secrets": manifest.get("required_secrets", []),
            "usage_meters": manifest.get("usage_meters", []),
            "signature": {
                "algorithm": signature.get("algorithm"),
                "key_id": signature.get("key_id"),
                "present": bool(signature.get("value")),
            },
        }

    def reveal_payload(self, payload_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        self._audit("payload_reveal_attempt", {
            "payload_id": payload_id,
            "trace_id": body.get("trace_id"),
            "allowed": self.config.reveal_enabled,
        })
        if not self.config.reveal_enabled:
            raise PermissionError("payload reveal is disabled")
        record = self._payload_record(payload_id, body.get("trace_id"))
        payload = self.store.read_payload(record["trace_id"], payload_id)
        self._audit("payload_revealed", {
            "payload_id": payload_id,
            "trace_id": record.get("trace_id"),
        })
        return {
            "ok": True,
            "payload_id": payload_id,
            "trace_id": record.get("trace_id"),
            "kind": payload.get("kind"),
            "content_hash": payload.get("content_hash"),
            "payload": payload.get("payload"),
        }

    def allowed_origin(self, origin: Optional[str]) -> Optional[str]:
        if not origin:
            return None
        parsed = urlparse(origin)
        normalized = "%s://%s" % (parsed.scheme, parsed.hostname)
        if normalized not in LOCALHOST_ORIGINS:
            return None
        if self.config.allowed_console_origin and origin != self.config.allowed_console_origin:
            return None
        return origin

    def _trace(self, run_id: str) -> Dict[str, Any]:
        trace = self.store.find_trace_by_run_id(run_id)
        if trace is None:
            raise ValueError("run not found: %s" % run_id)
        return trace

    def _tag_trace_agent_under_test(self, run_id: str, agent_under_test: Dict[str, Any]) -> None:
        trace = self._trace(run_id)
        trace["agent_under_test"] = _safe_agent_under_test(agent_under_test)
        self.store.metadata_path(trace["trace_id"]).write_text(
            json.dumps(trace, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def _policy(self, trace: Dict[str, Any]) -> Dict[str, Any]:
        if self.config.policy_path and self.config.policy_path.exists():
            return load_policy_file(self.config.policy_path)
        return {
            "version": 1,
            "agent": {
                "name": trace.get("agent", {}).get("name", "agent"),
                "owner": "local-developer",
            },
            "destinations": {},
            "defaults": {
                "undeclared_high_risk_egress": "block",
                "undeclared_destination": "warn",
                "secrets": "block",
            },
        }

    def _payload_record(self, payload_id: str, trace_id: Optional[str]) -> Dict[str, Any]:
        summaries = self.store.list_traces()
        for summary in summaries:
            if trace_id and summary["trace_id"] != trace_id:
                continue
            index_path = self.store.index_path(summary["trace_id"])
            if not index_path.exists():
                continue
            records = json.loads(index_path.read_text(encoding="utf-8"))
            for record in records:
                if record.get("payload_id") == payload_id:
                    return record
        raise ValueError("payload not found: %s" % payload_id)

    def _manifest_summary(self) -> Dict[str, Any]:
        if self.config.manifest_path is None or not self.config.manifest_path.exists():
            return {
                "configured": False,
                "manifest_version": 0,
                "manifest_hash": None,
                "validation_status": "missing",
                "agent_name": None,
                "agent_version": None,
                "language": None,
                "runtime_version": None,
                "sdk_version": None,
                "container_digest": None,
                "policy_hash": None,
                "policy_version": None,
                "signature_present": False,
                "network_destinations": [],
                "required_secrets": [],
                "usage_meters": [],
                "dependency_hashes": {},
                "prompt_template_hashes": {},
                "tool_definitions": [],
                "model_configuration": {},
                "retrieval_corpus_hashes": {},
                "memory_baseline_hashes": {},
                "delegation_chain_hashes": {},
                "hitl_approval_policy_hashes": {},
                "sbom_hashes": {},
                "aibom_hashes": {},
                "cbom_hashes": {},
                "slsa_provenance_hash": None,
                "slsa_level": None,
                "transparency_log_anchors": {},
            }
        manifest = self.manifest("claims-triage")
        return {
            "configured": True,
            "manifest_version": manifest.get("manifest_version"),
            "manifest_hash": manifest.get("manifest_hash"),
            "validation_status": manifest.get("validation_status"),
            "agent_name": manifest.get("agent_name"),
            "agent_version": manifest.get("agent_version"),
            "language": manifest.get("language"),
            "runtime_version": manifest.get("runtime_version"),
            "sdk_version": manifest.get("sdk_version"),
            "container_digest": manifest.get("container_digest"),
            "policy_hash": manifest.get("policy_hash"),
            "policy_version": manifest.get("policy_version"),
            "signature_present": bool((manifest.get("signature") or {}).get("present")),
            "signature": manifest.get("signature"),
            "network_destinations": manifest.get("network_destinations", []),
            "required_secrets": manifest.get("required_secrets", []),
            "usage_meters": manifest.get("usage_meters", []),
            "dependency_hashes": manifest.get("dependency_hashes", {}),
            "prompt_template_hashes": manifest.get("prompt_template_hashes", {}),
            "tool_definitions": manifest.get("tool_definitions", []),
            "model_configuration": manifest.get("model_configuration", {}),
            "retrieval_corpus_hashes": manifest.get("retrieval_corpus_hashes", {}),
            "memory_baseline_hashes": manifest.get("memory_baseline_hashes", {}),
            "delegation_chain_hashes": manifest.get("delegation_chain_hashes", {}),
            "hitl_approval_policy_hashes": manifest.get("hitl_approval_policy_hashes", {}),
            "sbom_hashes": manifest.get("sbom_hashes", {}),
            "aibom_hashes": manifest.get("aibom_hashes", {}),
            "cbom_hashes": manifest.get("cbom_hashes", {}),
            "slsa_provenance_hash": manifest.get("slsa_provenance_hash"),
            "slsa_level": manifest.get("slsa_level"),
            "transparency_log_anchors": manifest.get("transparency_log_anchors", {}),
        }

    def _write_evidence_artifact(self, path: Path, package: Dict[str, Any]) -> Dict[str, Any]:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(package, indent=2, sort_keys=True).encode("utf-8")
        path.write_bytes(payload)
        digest = "sha256:%s" % hashlib.sha256(payload).hexdigest()
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        sidecar_path.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
        return {
            "sha256": digest,
            "sidecar_path": str(sidecar_path),
            "sidecar_relative_path": _local_review_path(sidecar_path),
            "verification_status": "verified",
        }

    def _write_customer_report_artifact(self, path: Path, report: Dict[str, Any]) -> Dict[str, Any]:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(report, indent=2, sort_keys=True).encode("utf-8")
        path.write_bytes(payload)
        digest = "sha256:%s" % hashlib.sha256(payload).hexdigest()
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        sidecar_path.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
        return {
            "sha256": digest,
            "sidecar_relative_path": _local_review_path(sidecar_path),
            "verification_status": "verified",
        }

    def _write_policy_patch_artifact(self, path: Path, policy_patch: Dict[str, Any]) -> Dict[str, Any]:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = _render_yaml(policy_patch).encode("utf-8")
        path.write_bytes(payload)
        digest = "sha256:%s" % hashlib.sha256(payload).hexdigest()
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        sidecar_path.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
        return {
            "sha256": digest,
            "sidecar_path": str(sidecar_path),
            "sidecar_relative_path": _local_review_path(sidecar_path),
            "verification_status": "verified",
        }

    def _artifact_file_summary(self, path: Path) -> Dict[str, Any]:
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        actual = _sha256_bytes(path.read_bytes())
        expected = _read_sidecar_hash(sidecar_path) if sidecar_path.exists() else None
        verified = bool(expected and secrets.compare_digest(actual, expected))
        return {
            "saved": True,
            "relative_path": _local_review_path(path),
            "sha256": actual,
            "sidecar_relative_path": _local_review_path(sidecar_path) if sidecar_path.exists() else None,
            "verification_status": "verified" if verified else "mismatch",
        }

    def _share_safe_package_snapshot(self, package: Dict[str, Any], path: Path) -> Dict[str, Any]:
        safe_package = copy.deepcopy(package)
        safe_package["artifact"] = self._artifact_file_summary(path)
        ci_gate = safe_package.get("ci_gate")
        safe_ci_command = None
        if isinstance(ci_gate, dict):
            safe_ci_command = _customer_report_ci_command(
                self.config.policy_path,
                self.config.trace_dir,
                ci_gate.get("ci_command"),
            )
            ci_gate["ci_command"] = safe_ci_command
        policy_patch = safe_package.get("policy_patch")
        if isinstance(policy_patch, dict):
            if safe_ci_command:
                policy_patch["ci_command"] = safe_ci_command
            policy_artifact = policy_patch.get("artifact")
            policy_path_value = (
                policy_artifact.get("relative_path")
                if isinstance(policy_artifact, dict)
                else (safe_package.get("ci_gate") or {}).get("policy_patch_path")
            )
            if policy_path_value:
                policy_path = self.config.trace_dir.parent / "policy-patches" / Path(str(policy_path_value)).name
                if policy_path.exists():
                    policy_patch["artifact"] = self._artifact_file_summary(policy_path)
        return safe_package

    def _share_safe_customer_report_snapshot(self, report: Dict[str, Any], path: Path) -> Dict[str, Any]:
        safe_report = copy.deepcopy(report)
        safe_report["artifact"] = self._artifact_file_summary(path)
        policy_patch = safe_report.get("policy_patch")
        if isinstance(policy_patch, dict):
            policy_artifact = policy_patch.get("artifact")
            policy_path_value = (
                policy_artifact.get("relative_path")
                if isinstance(policy_artifact, dict)
                else (safe_report.get("ci_gate") or {}).get("policy_patch_path")
            )
            if policy_path_value:
                policy_path = self.config.trace_dir.parent / "policy-patches" / Path(str(policy_path_value)).name
                if policy_path.exists():
                    policy_patch["artifact"] = self._artifact_file_summary(policy_path)
        return safe_report

    def _existing_customer_return_summary(self, package_id: str) -> Optional[Dict[str, Any]]:
        zip_path = self._customer_return_zip_path(package_id)
        if not zip_path.exists():
            return None
        zip_summary = self._artifact_file_summary(zip_path)
        manifest = {
            "return_type": "agent_capsule.customer_return_package",
            "return_version": 1,
            "package_id": package_id,
            "send_this_file": zip_summary["relative_path"],
            "send_only": [
                zip_summary["relative_path"],
                zip_summary.get("sidecar_relative_path"),
            ],
            "do_not_send": [],
        }
        artifacts: List[Dict[str, Any]] = []
        try:
            with zipfile.ZipFile(zip_path) as archive:
                manifest_name = next((name for name in archive.namelist() if name.endswith("/RETURN_MANIFEST.json")), None)
                if manifest_name:
                    raw_manifest = json.loads(archive.read(manifest_name).decode("utf-8"))
                    if isinstance(raw_manifest, dict):
                        manifest = {
                            key: value
                            for key, value in raw_manifest.items()
                            if key not in {"artifacts"}
                        }
                        raw_artifacts = raw_manifest.get("artifacts")
                        if isinstance(raw_artifacts, list):
                            artifacts = [
                                item for item in raw_artifacts
                                if isinstance(item, dict) and "absolute_path" not in item and "sidecar_absolute_path" not in item
                            ]
        except Exception:
            pass
        return {
            "ok": zip_summary["verification_status"] == "verified",
            "package_id": package_id,
            "return_type": "agent_capsule.customer_return_package",
            "created_at": None,
            "zip": zip_summary,
            "manifest": manifest,
            "artifacts": artifacts,
        }

    def _evidence_restore_summary(self, package_id: str, package: Dict[str, Any], path: Path) -> Dict[str, Any]:
        report_path = self._customer_report_artifact_path(package_id)
        trust_record_path = self._trust_record_artifact_path(package_id)
        report = None
        if report_path.exists():
            report = self._share_safe_customer_report_snapshot(
                json.loads(report_path.read_text(encoding="utf-8")),
                report_path,
            )
        trust_record = None
        if trust_record_path.exists():
            trust_record = {
                "ok": True,
                "package_id": package_id,
                "trust_record": json.loads(trust_record_path.read_text(encoding="utf-8")),
                "artifact": self._artifact_file_summary(trust_record_path),
                "verification": self._verify_trust_record_artifact(trust_record_path),
            }
        customer_return = self._existing_customer_return_summary(package_id)
        safe_package = self._share_safe_package_snapshot(package, path)
        return {
            "package_id": package_id,
            "created_at": safe_package.get("created_at"),
            "run_id": ((safe_package.get("run") or {}).get("run_id")),
            "trace_id": ((safe_package.get("run") or {}).get("trace_id")),
            "evidence_package": safe_package,
            "verification": {
                "ok": safe_package.get("artifact", {}).get("verification_status") == "verified",
                "package_id": package_id,
                "checked_at": _now(),
                "verification_status": safe_package.get("artifact", {}).get("verification_status"),
                "sha256": safe_package.get("artifact", {}).get("sha256"),
                "expected_sha256": _read_sidecar_hash(path.with_suffix(path.suffix + ".sha256")) if path.with_suffix(path.suffix + ".sha256").exists() else None,
                "artifact": {
                    "relative_path": safe_package.get("artifact", {}).get("relative_path"),
                    "sidecar_relative_path": safe_package.get("artifact", {}).get("sidecar_relative_path"),
                },
            },
            "customer_report": report,
            "trust_record": trust_record,
            "customer_return": customer_return,
        }

    def _trust_artifact_summary(self, *, kind: str, path: Path, expected_sha256: Optional[str] = None) -> Dict[str, Any]:
        actual = _sha256_bytes(path.read_bytes())
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        sidecar_sha256 = _read_sidecar_hash(sidecar_path) if sidecar_path.exists() else None
        sidecar_verified = sidecar_sha256 is None or secrets.compare_digest(actual, sidecar_sha256)
        expected_verified = expected_sha256 is None or secrets.compare_digest(actual, expected_sha256)
        return {
            "kind": kind,
            "relative_path": _local_review_path(path),
            "sha256": actual,
            "expected_sha256": expected_sha256,
            "sidecar_sha256": sidecar_sha256,
            "sidecar_relative_path": _local_review_path(sidecar_path) if sidecar_path.exists() else None,
            "hash_verified": bool(sidecar_verified and expected_verified),
        }

    def _assert_trust_record_eligible(
        self,
        package: Dict[str, Any],
        report: Dict[str, Any],
        artifacts: List[Dict[str, Any]],
    ) -> None:
        problems = []
        if package.get("package_id") != report.get("package_id"):
            problems.append("evidence package and customer report package_id do not match")
        package_session = (package.get("review_session") or {}).get("id")
        report_session = (report.get("review_session") or {}).get("id")
        if package_session and report_session and package_session != report_session:
            problems.append("evidence package and customer report are from different review sessions")
        agent = _safe_agent_under_test(package.get("agent_under_test"))
        if agent.get("execution_mode") != "real_agent":
            problems.append("evidence package is not for a real local agent run")
        if agent.get("evaluation_path") != "customer_real_agent":
            problems.append("evidence package is not on the customer_real_agent evaluation path")
        ci_gate = package.get("ci_gate") or {}
        if ci_gate.get("real_agent_execution") is not True:
            problems.append("ci_gate.real_agent_execution is not true")
        if (package.get("redaction_attestation") or {}).get("contains_plaintext_payloads") is not False:
            problems.append("evidence package redaction attestation does not exclude plaintext payloads")
        if (report.get("privacy_summary") or {}).get("plaintext_payloads_included") is not False:
            problems.append("customer report does not explicitly exclude plaintext payloads")
        if not ((report.get("ci_gate") or {}).get("ci_command") or ci_gate.get("ci_command")):
            problems.append("CI command is missing")
        for artifact in artifacts:
            if not artifact.get("hash_verified"):
                problems.append("%s hash verification failed" % artifact.get("kind"))
        if problems:
            raise ValueError("enterprise trust record refused: " + "; ".join(problems))

    def _build_enterprise_trust_record(
        self,
        package: Dict[str, Any],
        report: Dict[str, Any],
        artifacts: List[Dict[str, Any]],
        external_assurance: Dict[str, Any],
    ) -> Dict[str, Any]:
        run = package.get("run") or {}
        agent = _safe_agent_under_test(package.get("agent_under_test"))
        ci_gate = report.get("ci_gate") or package.get("ci_gate") or {}
        coverage = package.get("coverage") or report.get("coverage") or {}
        destinations = _trust_destination_summary(package, report)
        manifest = _trust_manifest_summary(package.get("manifest"))
        matrix = _trust_assurance_matrix(manifest, "software_only", external_assurance)
        record = {
            "ok": True,
            "record_type": ENTERPRISE_TRUST_RECORD_TYPE,
            "record_version": ENTERPRISE_TRUST_RECORD_VERSION,
            "created_at": _now(),
            "issuer": "agent-capsule-local-api",
            "package_id": package.get("package_id"),
            "review_session": package.get("review_session") or report.get("review_session"),
            "subject": {
                "agent_name": ((run.get("agent") or {}).get("name") or (report.get("run") or {}).get("agent_name")),
                "agent_version": ((run.get("agent") or {}).get("version") or (report.get("run") or {}).get("agent_version")),
                "run_id": run.get("run_id") or (report.get("run") or {}).get("run_id"),
                "trace_id": run.get("trace_id") or (report.get("run") or {}).get("trace_id"),
                "execution_mode": agent.get("execution_mode"),
                "evaluation_path": agent.get("evaluation_path"),
                "entrypoint": agent.get("entrypoint"),
                "source_file": agent.get("source_file"),
                "instrumentation": agent.get("instrumentation", []),
            },
            "assurance": {
                "profile": "software_only",
                "profile_status": "operator_asserted",
                "software_only_founder_review": True,
                "tee_attestation_included": False,
                "raw_payloads_excluded": True,
                "local_jwt_auth": {
                    "scheme": "jwt-hs256",
                    "bridge_scope": "localhost-only",
                    "browser_secret_handling": "jwt stored in session storage and removed from URL after load",
                },
            },
            "assurance_matrix": matrix,
            "agent_manifest": manifest,
            "claims": {
                "real_agent_execution": bool(ci_gate.get("real_agent_execution")),
                "plaintext_payloads_included": False,
                "safe_metadata_only": True,
                "external_assurance_attached": bool(external_assurance),
                "external_trace_certified": _external_assurance_has(external_assurance, "trace_certification"),
                "external_cmcp_certified": _external_assurance_has(external_assurance, "cmcp_certification"),
                "external_slsa_attested": _external_assurance_has(external_assurance, "slsa_attestation"),
                "external_sbom_aibom_attested": _external_assurance_has(external_assurance, "sbom_aibom_certification"),
                "external_cbom_attested": _external_assurance_has(external_assurance, "cbom_certification"),
                "external_transparency_anchored": _external_assurance_has(external_assurance, "transparency_anchoring"),
                "external_hardware_attested": _external_assurance_has(external_assurance, "hardware_attestation"),
                "policy_patch_verified": bool(ci_gate.get("policy_patch_verified")),
                "ci_command": ci_gate.get("ci_command"),
                "coverage_scope": coverage.get("scope"),
                "manifest_configured": bool(manifest.get("configured")),
                "manifest_hash": manifest.get("manifest_hash"),
                "manifest_validation_status": manifest.get("validation_status"),
                "manifest_signature_present": bool(manifest.get("signature_present")),
                "destination_count": len(destinations),
                "observed_data_classes": _trust_observed_data_classes(package),
                "customer_status": (report.get("customer_summary") or {}).get("status"),
                "customer_headline": (report.get("customer_summary") or {}).get("headline"),
            },
            "destinations": destinations,
            "artifacts": artifacts,
            "agenttrust_alignment": {
                "agent_manifest": "Agent Capsule binds policy, dependency, prompt, tool, model, destination, and manifest metadata when `capsule build` is used.",
                "trace_claim": "This trust record signs the evidence package, policy patch, customer report, CI command, safe trace metadata, destinations, and data classes for third-party review.",
                "cmcp_gateway": "Agent Capsule signs a software gateway claim for local SDK/CLI policy hooks; external cMCP gateway certification remains a separate integration gate.",
                "trust_level": "Comparable to a software-only review record unless a separate TEE attestation artifact is attached.",
            },
            "differentiators": [
                "local-first review without a hosted account",
                "raw payload sidecars stay encrypted on the evaluator machine",
                "browser receives safe metadata rather than plaintext prompts, documents, outputs, or tool bodies",
                "same-session evidence package, policy patch, customer report, and CI command are bound together",
                "founder-feedback gate rejects example runs and requires 25 distinct real evaluations",
            ],
        }
        if external_assurance:
            record["external_assurance_evidence"] = external_assurance
            record["agenttrust_alignment"]["cmcp_gateway"] = (
                "Agent Capsule signs a software gateway claim for local SDK/CLI policy hooks; "
                "external cMCP gateway certification is claimed only when "
                "external_assurance_evidence.cmcp_certification is attached and hash-bound."
            )
            record["agenttrust_alignment"]["trust_level"] = (
                "Software-only local review plus attached external assurance evidence for the claims marked true "
                "in assurance_matrix.external_certification."
            )
        return record

    def _sign_enterprise_trust_record(self, record: Dict[str, Any]) -> Dict[str, Any]:
        payload = _canonical_json(record)
        signed_hash = _sha256_bytes(payload)
        signing_secret = self.config.jwt_secret or self.config.session_token
        signature = _hmac_sha256(signing_secret, payload)
        signed = copy.deepcopy(record)
        signed["signature"] = {
            "algorithm": ENTERPRISE_TRUST_SIGNATURE_ALGORITHM,
            "key_id": "local-api-bridge",
            "signed_record_sha256": signed_hash,
            "value": signature,
        }
        return signed

    def _build_trace_claim_payload(
        self,
        package: Dict[str, Any],
        report: Dict[str, Any],
        record: Dict[str, Any],
    ) -> Dict[str, Any]:
        contents = package.get("contents") if isinstance(package.get("contents"), dict) else {}
        safe_trace = contents.get("safe_trace") if isinstance(contents.get("safe_trace"), dict) else {}
        privacy_map = contents.get("privacy_map") if isinstance(contents.get("privacy_map"), dict) else {}
        spans = safe_trace.get("spans") if isinstance(safe_trace.get("spans"), list) else []
        findings = privacy_map.get("findings") if isinstance(privacy_map.get("findings"), list) else []
        destinations = record.get("destinations") if isinstance(record.get("destinations"), list) else []
        claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
        return {
            "iss": record.get("issuer"),
            "sub": (record.get("subject") or {}).get("run_id"),
            "iat": int(time.time()),
            "jti": "trace_claim_%s" % secrets.token_hex(8),
            "claim_type": TRACE_CLAIM_TYPE,
            "claim_version": TRACE_CLAIM_VERSION,
            "profile": TRACE_CLAIM_PROFILE,
            "created_at": _now(),
            "package_id": record.get("package_id"),
            "review_session": record.get("review_session"),
            "subject": record.get("subject"),
            "assurance": record.get("assurance"),
            "assurance_matrix": record.get("assurance_matrix"),
            "agent_manifest": record.get("agent_manifest"),
            "evidence": {
                "safe_trace_sha256": _sha256_bytes(_canonical_json(safe_trace)),
                "privacy_map_sha256": _sha256_bytes(_canonical_json(privacy_map)),
                "span_count": len(spans),
                "destination_count": len(destinations),
                "finding_count": len(findings),
                "observed_data_classes": claims.get("observed_data_classes", []),
                "raw_payloads_excluded": True,
                "plaintext_payloads_included": False,
                "redaction_profile": (package.get("redaction_attestation") or {}).get("safe_trace_profile"),
            },
            "policy": {
                "policy_patch_verified": claims.get("policy_patch_verified"),
                "ci_command": claims.get("ci_command"),
                "customer_status": claims.get("customer_status"),
            },
            "destinations": destinations,
            "artifacts": copy.deepcopy(record.get("artifacts", [])),
            "compatibility": {
                "trace_tests_status": "profile-compatible-claim",
                "external_trace_certified": bool(claims.get("external_trace_certified")),
                "cmcp_gateway_attested": bool(claims.get("external_cmcp_certified")),
            },
        }

    def _sign_trace_claim(self, payload: Dict[str, Any], key_id: str) -> Dict[str, Any]:
        signing_secret = self.config.jwt_secret or self.config.session_token
        header = {
            "alg": TRACE_CLAIM_SIGNATURE_ALGORITHM,
            "typ": "JWT",
            "kid": key_id,
            "cty": "application/agent-capsule-trace-claim+json",
        }
        signing_input = "%s.%s" % (_jwt_json(header), _jwt_json(payload))
        signature = hmac.new(signing_secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
        return {
            "jwt": "%s.%s" % (signing_input, _jwt_b64url_encode(signature)),
            "algorithm": TRACE_CLAIM_SIGNATURE_ALGORITHM,
            "key_id": key_id,
            "payload_sha256": _sha256_bytes(_canonical_json(payload)),
        }

    def _build_gateway_claim_payload(
        self,
        package: Dict[str, Any],
        report: Dict[str, Any],
        record: Dict[str, Any],
    ) -> Dict[str, Any]:
        policy_patch = package.get("policy_patch") if isinstance(package.get("policy_patch"), dict) else {}
        policy_patch_artifact = policy_patch.get("artifact") if isinstance(policy_patch.get("artifact"), dict) else {}
        ci_gate = report.get("ci_gate") or package.get("ci_gate") or {}
        manifest = record.get("agent_manifest") if isinstance(record.get("agent_manifest"), dict) else {}
        subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
        claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
        destinations = record.get("destinations") if isinstance(record.get("destinations"), list) else []
        external_assurance = record.get("external_assurance_evidence") if isinstance(record.get("external_assurance_evidence"), dict) else {}
        cmcp_certified = _external_assurance_has(external_assurance, "cmcp_certification")
        hardware_attested = _external_assurance_has(external_assurance, "hardware_attestation")
        policy_bundle = {
            "policy_hash": manifest.get("policy_hash"),
            "policy_version": manifest.get("policy_version"),
            "policy_patch_sha256": (
                policy_patch_artifact.get("sha256")
                or ci_gate.get("policy_patch_sha256")
            ),
            "selected_action": policy_patch.get("selected_action"),
            "policy_patch_verified": bool(ci_gate.get("policy_patch_verified")),
            "ci_command": ci_gate.get("ci_command") or policy_patch.get("ci_command"),
        }
        decisions = _gateway_policy_decisions(destinations, policy_patch.get("selected_action"))
        decision_chain = _gateway_policy_decision_chain(policy_bundle, decisions, record.get("package_id"))
        return {
            "iss": record.get("issuer"),
            "sub": subject.get("run_id"),
            "iat": int(time.time()),
            "jti": "gateway_claim_%s" % secrets.token_hex(8),
            "claim_type": GATEWAY_CLAIM_TYPE,
            "claim_version": GATEWAY_CLAIM_VERSION,
            "profile": GATEWAY_CLAIM_PROFILE,
            "created_at": _now(),
            "package_id": record.get("package_id"),
            "review_session": record.get("review_session"),
            "subject": subject,
            "assurance_matrix": record.get("assurance_matrix"),
            "gateway": {
                "mode": "software_local_policy_hooks",
                "enforcement_points": sorted(set(
                    [str(item) for item in subject.get("instrumentation", []) if item]
                    + ["policy_engine.generate_privacy_map", "agent_capsule_cli ci check"]
                )),
                "cmcp_gateway_attested": cmcp_certified,
                "external_cmcp_certified": cmcp_certified,
                "hardware_attestation_included": hardware_attested,
                "statement": (
                    "Agent Capsule records policy enforcement through local SDK/CLI hooks and binds attached external cMCP evidence."
                    if cmcp_certified
                    else "Agent Capsule records policy enforcement through local SDK/CLI hooks; "
                    "this is a signed software gateway claim, not an external cMCP gateway certificate."
                ),
                "external_assurance_evidence": external_assurance.get("cmcp_certification") if cmcp_certified else None,
            },
            "policy_bundle": policy_bundle,
            "decisions": decisions,
            "decision_audit_chain": decision_chain,
            "data_controls": {
                "plaintext_payloads_included": False,
                "safe_metadata_only": True,
                "raw_payloads_excluded": True,
                "observed_data_classes": claims.get("observed_data_classes", []),
                "destination_count": len(destinations),
            },
            "artifacts": copy.deepcopy(record.get("artifacts", [])),
        }

    def _sign_gateway_claim(self, payload: Dict[str, Any], key_id: str) -> Dict[str, Any]:
        signing_secret = self.config.jwt_secret or self.config.session_token
        header = {
            "alg": GATEWAY_CLAIM_SIGNATURE_ALGORITHM,
            "typ": "JWT",
            "kid": key_id,
            "cty": "application/agent-capsule-gateway-claim+json",
        }
        signing_input = "%s.%s" % (_jwt_json(header), _jwt_json(payload))
        signature = hmac.new(signing_secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
        return {
            "jwt": "%s.%s" % (signing_input, _jwt_b64url_encode(signature)),
            "algorithm": GATEWAY_CLAIM_SIGNATURE_ALGORITHM,
            "key_id": key_id,
            "payload_sha256": _sha256_bytes(_canonical_json(payload)),
        }

    def _write_trace_claim_artifact(self, path: Path, jwt: str) -> Dict[str, Any]:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = ("%s\n" % jwt).encode("utf-8")
        path.write_bytes(payload)
        digest = _sha256_bytes(payload)
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        sidecar_path.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
        return {
            "saved": True,
            "relative_path": _local_review_path(path),
            "sha256": digest,
            "sidecar_relative_path": _local_review_path(sidecar_path),
            "verification_status": "verified",
        }

    def _write_gateway_claim_artifact(self, path: Path, jwt: str) -> Dict[str, Any]:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = ("%s\n" % jwt).encode("utf-8")
        path.write_bytes(payload)
        digest = _sha256_bytes(payload)
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        sidecar_path.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
        return {
            "saved": True,
            "relative_path": _local_review_path(path),
            "sha256": digest,
            "sidecar_relative_path": _local_review_path(sidecar_path),
            "verification_status": "verified",
        }

    def _write_trust_record_artifact(self, path: Path, record: Dict[str, Any]) -> Dict[str, Any]:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(record, indent=2, sort_keys=True).encode("utf-8")
        path.write_bytes(payload)
        digest = _sha256_bytes(payload)
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        sidecar_path.write_text("%s  %s\n" % (digest, path.name), encoding="utf-8")
        return {
            "saved": True,
            "relative_path": _local_review_path(path),
            "sha256": digest,
            "sidecar_relative_path": _local_review_path(sidecar_path),
            "verification_status": "verified",
        }

    def _verify_trust_record_artifact(self, path: Path) -> Dict[str, Any]:
        record = json.loads(path.read_text(encoding="utf-8"))
        signature = record.get("signature") if isinstance(record.get("signature"), dict) else {}
        signed = copy.deepcopy(record)
        signed.pop("signature", None)
        payload = _canonical_json(signed)
        payload_hash = _sha256_bytes(payload)
        expected_signature = _hmac_sha256(self.config.jwt_secret or self.config.session_token, payload)
        signature_verified = (
            signature.get("algorithm") == ENTERPRISE_TRUST_SIGNATURE_ALGORITHM
            and bool(signature.get("value"))
            and secrets.compare_digest(expected_signature, signature.get("value", ""))
        )
        expected_hash = signature.get("signed_record_sha256")
        signed_hash_verified = expected_hash is None or secrets.compare_digest(payload_hash, expected_hash)
        file_hash = _sha256_bytes(path.read_bytes())
        sidecar_path = path.with_suffix(path.suffix + ".sha256")
        sidecar_sha256 = _read_sidecar_hash(sidecar_path) if sidecar_path.exists() else None
        sidecar_verified = sidecar_sha256 is None or secrets.compare_digest(file_hash, sidecar_sha256)
        ok = bool(signature_verified and signed_hash_verified and sidecar_verified)
        return {
            "ok": ok,
            "verification_status": "verified" if ok else "mismatch",
            "record_sha256": file_hash,
            "sidecar_sha256": sidecar_sha256,
            "signature_verified": signature_verified,
            "signed_payload_sha256": payload_hash,
            "sidecar_verified": sidecar_verified,
            "package_id": record.get("package_id"),
        }

    def _evidence_artifact_path(self, package_id: str) -> Path:
        if not package_id.startswith("evidence_") or package_id != _safe_slug(package_id):
            raise ValueError("invalid evidence package id")
        return self.config.trace_dir.parent / "evidence" / ("%s.json" % package_id)

    def _customer_report_artifact_path(self, package_id: str) -> Path:
        if not package_id.startswith("evidence_") or package_id != _safe_slug(package_id):
            raise ValueError("invalid evidence package id")
        return self.config.trace_dir.parent / "customer-reports" / ("%s.customer-report.json" % package_id)

    def _policy_patch_artifact_path(self, package_id: str) -> Path:
        if not package_id.startswith("evidence_") or package_id != _safe_slug(package_id):
            raise ValueError("invalid evidence package id")
        return self.config.trace_dir.parent / "policy-patches" / ("%s.policy-patch.yaml" % package_id)

    def _trust_record_artifact_path(self, package_id: str) -> Path:
        if not package_id.startswith("evidence_") or package_id != _safe_slug(package_id):
            raise ValueError("invalid evidence package id")
        return self.config.trace_dir.parent / "trust-records" / ("%s.enterprise-trust-record.json" % package_id)

    def _trace_claim_artifact_path(self, package_id: str) -> Path:
        if not package_id.startswith("evidence_") or package_id != _safe_slug(package_id):
            raise ValueError("invalid evidence package id")
        return self.config.trace_dir.parent / "trust-records" / ("%s.trace-claim.jwt" % package_id)

    def _gateway_claim_artifact_path(self, package_id: str) -> Path:
        if not package_id.startswith("evidence_") or package_id != _safe_slug(package_id):
            raise ValueError("invalid evidence package id")
        return self.config.trace_dir.parent / "trust-records" / ("%s.gateway-claim.jwt" % package_id)

    def _customer_return_zip_path(self, package_id: str) -> Path:
        if not package_id.startswith("evidence_") or package_id != _safe_slug(package_id):
            raise ValueError("invalid evidence package id")
        return self.config.trace_dir.parent / "customer-return-packages" / ("%s.customer-return.zip" % package_id)

    def _customer_return_artifact_summary(self, kind: str, path: Path) -> Dict[str, Any]:
        if not path.exists() or not path.is_file():
            raise FileNotFoundError("%s artifact not found" % kind)
        sidecar = path.with_suffix(path.suffix + ".sha256")
        if not sidecar.exists() or not sidecar.is_file():
            raise FileNotFoundError("%s sidecar not found" % kind)
        digest = _sha256_bytes(path.read_bytes())
        sidecar_digest = _read_sidecar_hash(sidecar)
        if sidecar_digest != digest:
            raise ValueError("%s artifact sidecar hash mismatch" % kind)
        package_path = "%s/%s" % (kind, path.name)
        return {
            "kind": kind,
            "relative_path": _local_review_path(path),
            "sidecar_relative_path": _local_review_path(sidecar),
            "package_path": package_path,
            "sidecar_package_path": "%s.sha256" % package_path,
            "sha256": digest,
            "sidecar_sha256": _sha256_bytes(sidecar.read_bytes()),
            "hash_verified": True,
            "absolute_path": str(path),
            "sidecar_absolute_path": str(sidecar),
        }

    def _audit(self, event: str, details: Dict[str, Any]) -> None:
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "created_at": _now(),
            "event": event,
            "details": details,
        }
        with self.audit_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def _send(self, handler: BaseHTTPRequestHandler, value: Dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        handler._send_json(value, status)  # type: ignore[attr-defined]


def run_server(config: LocalApiConfig) -> ThreadingHTTPServer:
    bridge = LocalApiBridge(config)
    server = ThreadingHTTPServer((config.host, config.port), bridge.make_handler())
    config.port = int(server.server_address[1])
    return server


def create_session_token() -> str:
    return secrets.token_urlsafe(24)


def _bounded_evaluation_jwt_ttl_seconds(ttl_seconds: int) -> int:
    return min(MAX_EVALUATION_JWT_TTL_SECONDS, max(MIN_EVALUATION_JWT_TTL_SECONDS, int(ttl_seconds)))


def create_evaluation_jwt(
    secret: str,
    subject: str = "local-evaluator",
    company: str = "Local Evaluation",
    ttl_seconds: int = 8 * 60 * 60,
    session_token: Optional[str] = None,
) -> str:
    now = int(time.time())
    ttl = _bounded_evaluation_jwt_ttl_seconds(ttl_seconds)
    header = {
        "alg": "HS256",
        "typ": "JWT",
    }
    payload = {
        "aud": JWT_AUDIENCE,
        "company": company,
        "exp": now + ttl,
        "iat": now,
        "iss": JWT_ISSUER,
        "jti": secrets.token_urlsafe(16),
        "role": "external_evaluator",
        "sid": _session_binding(session_token or secret),
        "sub": subject,
    }
    signing_input = "%s.%s" % (_jwt_json(header), _jwt_json(payload))
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    return "%s.%s" % (signing_input, _jwt_b64url_encode(signature))


def verify_evaluation_jwt(
    token: str,
    secret: str,
    *,
    expected_session_token: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if not token or not secret or token.count(".") != 2:
        return None
    header_segment, payload_segment, signature_segment = token.split(".")
    signing_input = "%s.%s" % (header_segment, payload_segment)
    expected_signature = hmac.new(secret.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    if not secrets.compare_digest(_jwt_b64url_encode(expected_signature), signature_segment):
        return None
    try:
        header = json.loads(_jwt_b64url_decode(header_segment).decode("utf-8"))
        payload = json.loads(_jwt_b64url_decode(payload_segment).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    if header.get("alg") != "HS256" or header.get("typ") != "JWT":
        return None
    if payload.get("iss") != JWT_ISSUER:
        return None
    if payload.get("aud") != JWT_AUDIENCE:
        return None
    try:
        expires_at = _jwt_numeric_date_claim(payload, "exp")
        issued_at = _jwt_numeric_date_claim(payload, "iat")
    except (KeyError, TypeError, ValueError):
        return None
    if _jwt_required_string_claim(payload, "role") != "external_evaluator":
        return None
    for claim_name in ("company", "jti", "sub"):
        if not _jwt_required_string_claim(payload, claim_name):
            return None
    session_binding = _jwt_required_string_claim(payload, "sid")
    if not _valid_session_binding(session_binding):
        return None
    now = int(time.time())
    if issued_at > now + 60:
        return None
    if expires_at <= now:
        return None
    if expires_at <= issued_at:
        return None
    if expires_at - issued_at > MAX_EVALUATION_JWT_TTL_SECONDS:
        return None
    if expected_session_token is not None and session_binding != _session_binding(expected_session_token):
        return None
    return payload if isinstance(payload, dict) else None


def _jwt_numeric_date_claim(payload: Dict[str, Any], claim_name: str) -> int:
    value = payload[claim_name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("JWT %s must be an integer numeric date" % claim_name)
    return value


def _jwt_required_string_claim(payload: Dict[str, Any], claim_name: str) -> str:
    value = payload.get(claim_name)
    return value.strip() if isinstance(value, str) else ""


def _valid_session_binding(value: str) -> bool:
    prefix = "sha256:"
    digest = value[len(prefix):] if value.startswith(prefix) else ""
    return len(digest) == 64 and all(character in "0123456789abcdef" for character in digest)


def _session_binding(session_token: str) -> str:
    return "sha256:%s" % hashlib.sha256(session_token.encode("utf-8")).hexdigest()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trace-dir", default=".agent-capsule/traces")
    parser.add_argument("--policy", default=None)
    parser.add_argument("--manifest", default=None)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--session-token", default=None)
    parser.add_argument("--jwt-secret", default=None)
    parser.add_argument("--allow-raw-session-token", action="store_true")
    parser.add_argument("--allow-source-checkout-examples", action="store_true")
    parser.add_argument("--external-assurance-evidence", default=None)
    parser.add_argument("--evaluation-subject", default="local-evaluator")
    parser.add_argument("--evaluation-company", default="Local Evaluation")
    parser.add_argument("--evaluation-ttl-minutes", type=int, default=120)
    parser.add_argument("--enable-payload-reveal", action="store_true")
    parser.add_argument("--keep-alive", action="store_true")
    parser.add_argument("--allowed-console-origin", default=None)
    args = parser.parse_args(argv)

    token = args.session_token or create_session_token()
    token_ttl_seconds = _bounded_evaluation_jwt_ttl_seconds(max(1, int(args.evaluation_ttl_minutes)) * 60)
    evaluation_token = create_evaluation_jwt(
        args.jwt_secret or token,
        subject=args.evaluation_subject,
        company=args.evaluation_company,
        ttl_seconds=token_ttl_seconds,
        session_token=token,
    )
    evaluation_token_expires_at = datetime.fromtimestamp(
        int(time.time()) + token_ttl_seconds,
        tz=timezone.utc,
    ).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    server = run_server(LocalApiConfig(
        trace_dir=Path(args.trace_dir),
        policy_path=Path(args.policy) if args.policy else None,
        manifest_path=Path(args.manifest) if args.manifest else None,
        host=args.host,
        port=args.port,
        session_token=token,
        jwt_secret=args.jwt_secret or token,
        allow_raw_session_token=args.allow_raw_session_token,
        allow_source_checkout_examples=args.allow_source_checkout_examples,
        external_assurance_evidence_path=Path(args.external_assurance_evidence) if args.external_assurance_evidence else None,
        reveal_enabled=args.enable_payload_reveal,
        keep_alive=args.keep_alive,
        allowed_console_origin=args.allowed_console_origin,
    ))
    print(json.dumps({
        "ok": True,
        "host": args.host,
        "auth_scheme": "jwt-hs256",
        "evaluation_token": evaluation_token,
        "evaluation_token_expires_at": evaluation_token_expires_at,
        "jwt_auth": True,
        "raw_session_token_allowed": args.allow_raw_session_token,
        "source_checkout_examples_allowed": args.allow_source_checkout_examples,
        "port": server.server_address[1],
    }, sort_keys=True), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 130
    return 0


def _route(path: str) -> List[str]:
    return [part for part in urlparse(path).path.split("/") if part]


def _read_json(handler: BaseHTTPRequestHandler) -> Dict[str, Any]:
    length = int(handler.headers.get("Content-Length", "0") or "0")
    if length <= 0:
        return {}
    if length > 1024 * 1024:
        raise ValueError("request body too large")
    raw = handler.rfile.read(length)
    if not raw:
        return {}
    value = json.loads(raw.decode("utf-8"))
    return value if isinstance(value, dict) else {}


def _claim_string(claims: Optional[Dict[str, Any]], key: str) -> Optional[str]:
    value = claims.get(key) if isinstance(claims, dict) else None
    return value if isinstance(value, str) else None


def _claim_time_iso(claims: Optional[Dict[str, Any]], key: str) -> Optional[str]:
    value = claims.get(key) if isinstance(claims, dict) else None
    try:
        timestamp = int(value)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _read_sidecar_hash(path: Path) -> str:
    first_token = path.read_text(encoding="utf-8").split()[0]
    if not first_token.startswith("sha256:"):
        raise ValueError("evidence sidecar is malformed")
    return first_token


def _canonical_json(value: Dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return "sha256:%s" % hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _looks_like_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def _normalize_external_assurance_evidence(
    payload: Dict[str, Any],
    source_path: Optional[Path] = None,
) -> Dict[str, Any]:
    if not payload:
        return {}
    if payload.get("profile") != EXTERNAL_ASSURANCE_EVIDENCE_PROFILE:
        raise ValueError(
            "external assurance evidence must use profile %s"
            % EXTERNAL_ASSURANCE_EVIDENCE_PROFILE
        )

    normalized: Dict[str, Any] = {
        "profile": EXTERNAL_ASSURANCE_EVIDENCE_PROFILE,
    }
    if source_path is not None:
        source_reference = _local_review_path(source_path)
        normalized["source_relative_path"] = source_path.name if Path(source_reference).is_absolute() else source_reference
        normalized["source_sha256"] = _sha256_file(source_path)

    safe_keys = {
        "attested",
        "anchored",
        "observed",
        "provider",
        "issuer",
        "subject",
        "evidence_sha256",
        "evidence_uri",
        "issued_at",
        "expires_at",
        "scope",
        "status",
    }
    attested_sections = 0
    for section, accepted_flags in EXTERNAL_ASSURANCE_SECTIONS.items():
        value = payload.get(section)
        if value is None:
            continue
        if not isinstance(value, dict):
            raise ValueError("external assurance section %s must be an object" % section)
        if not any(value.get(flag) is True for flag in accepted_flags):
            continue
        issuer = value.get("provider") or value.get("issuer")
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("external assurance section %s requires provider or issuer" % section)
        if not _looks_like_sha256(value.get("evidence_sha256")):
            raise ValueError("external assurance section %s requires evidence_sha256" % section)
        issued_at = value.get("issued_at")
        if not isinstance(issued_at, str) or not issued_at.strip():
            raise ValueError("external assurance section %s requires issued_at" % section)
        normalized[section] = {
            key: item
            for key, item in value.items()
            if key in safe_keys and item not in ("", None)
        }
        attested_sections += 1

    if attested_sections == 0:
        raise ValueError("external assurance evidence must include at least one attested section")
    return normalized


def _load_external_assurance_evidence(path: Optional[Path]) -> Dict[str, Any]:
    if path is None:
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("external assurance evidence must be a JSON object")
    return _normalize_external_assurance_evidence(payload, path)


def _external_assurance_has(evidence: Optional[Dict[str, Any]], section: str) -> bool:
    value = evidence.get(section) if isinstance(evidence, dict) else None
    if not isinstance(value, dict):
        return False
    accepted_flags = EXTERNAL_ASSURANCE_SECTIONS.get(section, ("attested",))
    return any(value.get(flag) is True for flag in accepted_flags) and _looks_like_sha256(value.get("evidence_sha256"))


def _hmac_sha256(secret: str, value: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), value, hashlib.sha256).hexdigest()
    return "hmac-sha256:%s" % digest


def _safe_error(exc: Exception) -> str:
    return str(exc).splitlines()[0]


def _jwt_json(value: Dict[str, Any]) -> str:
    payload = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _jwt_b64url_encode(payload)


def _jwt_b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _jwt_b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_slug(value: str) -> str:
    slug = "".join(char if char.isalnum() else "_" for char in value.lower())
    return slug.strip("_") or "agent"


def _local_review_path(path: Path) -> str:
    path = Path(path)
    parts = path.parts
    for index, part in enumerate(parts):
        if part == ".agent-capsule":
            return Path(*parts[index:]).as_posix()
    return path.as_posix()


def _review_session_context(trace_dir: Path) -> Dict[str, Optional[str]]:
    trace_dir = Path(trace_dir)
    parts = trace_dir.parts
    review_session_id: Optional[str] = None
    for index, part in enumerate(parts):
        if part == "review-sessions" and index + 1 < len(parts):
            review_session_id = parts[index + 1]
            break
    artifact_root = trace_dir.parent
    return {
        "id": review_session_id,
        "trace_dir": _local_review_path(trace_dir),
        "artifact_root": _local_review_path(artifact_root),
        "evidence_dir": _local_review_path(artifact_root / "evidence"),
        "policy_patches_dir": _local_review_path(artifact_root / "policy-patches"),
        "customer_reports_dir": _local_review_path(artifact_root / "customer-reports"),
        "trust_records_dir": _local_review_path(artifact_root / "trust-records"),
    }


def _trust_observed_data_classes(package: Dict[str, Any]) -> List[str]:
    values = set()
    privacy_map = ((package.get("contents") or {}).get("privacy_map") or {})
    if isinstance(privacy_map, dict):
        for destination in privacy_map.get("destinations", []) or []:
            for item in destination.get("observed_data_classes", []) or []:
                values.add(str(item))
    safe_trace = ((package.get("contents") or {}).get("safe_trace") or {})
    if isinstance(safe_trace, dict):
        for span in safe_trace.get("spans", []) or []:
            for item in span.get("observed_data_classes", []) or []:
                values.add(str(item))
    return sorted(values)


def _trust_destination_summary(package: Dict[str, Any], report: Dict[str, Any]) -> List[Dict[str, Any]]:
    if isinstance(report.get("destinations"), list) and report["destinations"]:
        return copy.deepcopy(report["destinations"])
    privacy_map = ((package.get("contents") or {}).get("privacy_map") or {})
    destinations = []
    if isinstance(privacy_map, dict):
        for destination in privacy_map.get("destinations", []) or []:
            destinations.append({
                "id": destination.get("id"),
                "domain": destination.get("domain"),
                "egress_risk": destination.get("egress_risk") or destination.get("destination_risk"),
                "declared_in_policy": bool(destination.get("declared_in_policy")),
                "observed_data_classes": destination.get("observed_data_classes", []),
                "findings": destination.get("findings", []),
            })
    return destinations


def _trust_manifest_summary(manifest: Any) -> Dict[str, Any]:
    if not isinstance(manifest, dict):
        manifest = {}
    signature = manifest.get("signature") if isinstance(manifest.get("signature"), dict) else {}
    configured = bool(manifest.get("configured"))
    network_destinations = manifest.get("network_destinations") if isinstance(manifest.get("network_destinations"), list) else []
    required_secrets = manifest.get("required_secrets") if isinstance(manifest.get("required_secrets"), list) else []
    usage_meters = manifest.get("usage_meters") if isinstance(manifest.get("usage_meters"), list) else []
    dependency_hashes = manifest.get("dependency_hashes") if isinstance(manifest.get("dependency_hashes"), dict) else {}
    prompt_template_hashes = manifest.get("prompt_template_hashes") if isinstance(manifest.get("prompt_template_hashes"), dict) else {}
    tool_definitions = manifest.get("tool_definitions") if isinstance(manifest.get("tool_definitions"), list) else []
    model_configuration = manifest.get("model_configuration") if isinstance(manifest.get("model_configuration"), dict) else {}
    retrieval_corpus_hashes = manifest.get("retrieval_corpus_hashes") if isinstance(manifest.get("retrieval_corpus_hashes"), dict) else {}
    memory_baseline_hashes = manifest.get("memory_baseline_hashes") if isinstance(manifest.get("memory_baseline_hashes"), dict) else {}
    delegation_chain_hashes = manifest.get("delegation_chain_hashes") if isinstance(manifest.get("delegation_chain_hashes"), dict) else {}
    hitl_approval_policy_hashes = manifest.get("hitl_approval_policy_hashes") if isinstance(manifest.get("hitl_approval_policy_hashes"), dict) else {}
    sbom_hashes = manifest.get("sbom_hashes") if isinstance(manifest.get("sbom_hashes"), dict) else {}
    aibom_hashes = manifest.get("aibom_hashes") if isinstance(manifest.get("aibom_hashes"), dict) else {}
    cbom_hashes = manifest.get("cbom_hashes") if isinstance(manifest.get("cbom_hashes"), dict) else {}
    transparency_log_anchors = manifest.get("transparency_log_anchors") if isinstance(manifest.get("transparency_log_anchors"), dict) else {}
    return {
        "configured": configured,
        "manifest_version": manifest.get("manifest_version") or 0,
        "manifest_hash": manifest.get("manifest_hash"),
        "validation_status": manifest.get("validation_status") or ("missing" if not configured else "unknown"),
        "agent_name": manifest.get("agent_name"),
        "agent_version": manifest.get("agent_version"),
        "language": manifest.get("language"),
        "runtime_version": manifest.get("runtime_version"),
        "sdk_version": manifest.get("sdk_version"),
        "container_digest": manifest.get("container_digest"),
        "policy_hash": manifest.get("policy_hash"),
        "policy_version": manifest.get("policy_version"),
        "signature_present": bool(manifest.get("signature_present") or signature.get("present")),
        "signature_algorithm": signature.get("algorithm"),
        "signature_key_id": signature.get("key_id"),
        "dependency_hash_count": len(dependency_hashes),
        "prompt_template_hash_count": len(prompt_template_hashes),
        "tool_definition_count": len(tool_definitions),
        "model_configuration_present": bool(model_configuration),
        "retrieval_corpus_hash_count": len(retrieval_corpus_hashes),
        "memory_baseline_hash_count": len(memory_baseline_hashes),
        "delegation_chain_hash_count": len(delegation_chain_hashes),
        "hitl_approval_policy_hash_count": len(hitl_approval_policy_hashes),
        "sbom_hash_count": len(sbom_hashes),
        "aibom_hash_count": len(aibom_hashes),
        "cbom_hash_count": len(cbom_hashes),
        "slsa_provenance_hash": manifest.get("slsa_provenance_hash"),
        "slsa_level": manifest.get("slsa_level"),
        "transparency_log_anchor_count": len(transparency_log_anchors),
        "destination_count": len(network_destinations),
        "required_secret_names": [
            value
            for value in required_secrets
            if isinstance(value, str) and value
        ],
        "usage_meter_names": [
            value.get("name")
            for value in usage_meters
            if isinstance(value, dict) and value.get("name")
        ],
    }


def _trust_assurance_matrix(
    manifest: Dict[str, Any],
    assurance_profile: str,
    external_assurance: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    manifest_bound = bool(
        manifest.get("configured")
        and manifest.get("validation_status") == "valid"
        and manifest.get("signature_present")
        and manifest.get("manifest_hash")
    )
    trace_certified = _external_assurance_has(external_assurance, "trace_certification")
    cmcp_certified = _external_assurance_has(external_assurance, "cmcp_certification")
    slsa_attested = _external_assurance_has(external_assurance, "slsa_attestation")
    sbom_aibom_attested = _external_assurance_has(external_assurance, "sbom_aibom_certification")
    cbom_attested = _external_assurance_has(external_assurance, "cbom_certification")
    transparency_anchored = _external_assurance_has(external_assurance, "transparency_anchoring")
    hardware_attested = _external_assurance_has(external_assurance, "hardware_attestation")
    a2a_attested = _external_assurance_has(external_assurance, "a2a_delegation")
    workload_identity_attested = _external_assurance_has(external_assurance, "workload_identity")
    hitl_audited = _external_assurance_has(external_assurance, "hitl_audit")
    tee_attestation_included = assurance_profile == "tee_attested" or hardware_attested
    return {
        "profile": ASSURANCE_MATRIX_PROFILE,
        "generated_by": "agent_capsule.enterprise_trust_record.v1",
        "checks": {
            "agent_identity": {
                "status": "signed_manifest_bound" if manifest_bound else "observed_trace_subject",
                "manifest_hash": manifest.get("manifest_hash"),
                "manifest_signature_present": bool(manifest.get("signature_present")),
                "evidence": ["subject.run_id", "subject.trace_id", "subject.instrumentation", "agent_manifest"],
            },
            "trace_evidence": {
                "status": "signed_profile_claim",
                "external_trace_certified": trace_certified,
                "evidence": ["trace_claim.jwt_sha256", "artifacts.trace_claim", "claims.observed_data_classes"]
                + (["external_assurance_evidence.trace_certification"] if trace_certified else []),
            },
            "tool_policy_enforcement": {
                "status": "software_local_policy_hooks",
                "external_cmcp_certified": cmcp_certified,
                "evidence": ["gateway_claim.jwt_sha256", "policy_patch.sha256", "claims.ci_command"]
                + (["external_assurance_evidence.cmcp_certification"] if cmcp_certified else []),
            },
            "supply_chain_provenance": {
                "status": "signed_manifest_bound" if manifest_bound else "not_configured",
                "container_digest": manifest.get("container_digest"),
                "policy_hash": manifest.get("policy_hash"),
                "dependency_hash_count": manifest.get("dependency_hash_count", 0),
                "sbom_hash_count": manifest.get("sbom_hash_count", 0),
                "aibom_hash_count": manifest.get("aibom_hash_count", 0),
                "cbom_hash_count": manifest.get("cbom_hash_count", 0),
                "slsa_provenance_hash": manifest.get("slsa_provenance_hash"),
                "slsa_level": manifest.get("slsa_level"),
                "transparency_log_anchor_count": manifest.get("transparency_log_anchor_count", 0),
                "external_slsa_attested": slsa_attested,
                "external_sbom_aibom_attested": sbom_aibom_attested,
                "external_cbom_attested": cbom_attested,
                "external_transparency_anchored": transparency_anchored,
                "evidence": [
                    "agent_manifest.container_digest",
                    "agent_manifest.policy_hash",
                    "agent_manifest.dependency_hash_count",
                    "agent_manifest.sbom_hash_count",
                    "agent_manifest.aibom_hash_count",
                    "agent_manifest.cbom_hash_count",
                    "agent_manifest.slsa_provenance_hash",
                    "agent_manifest.slsa_level",
                    "agent_manifest.transparency_log_anchor_count",
                ]
                + (["external_assurance_evidence.slsa_attestation"] if slsa_attested else [])
                + (["external_assurance_evidence.sbom_aibom_certification"] if sbom_aibom_attested else [])
                + (["external_assurance_evidence.cbom_certification"] if cbom_attested else [])
                + (["external_assurance_evidence.transparency_anchoring"] if transparency_anchored else []),
            },
            "model_configuration": {
                "status": "manifest_bound" if manifest_bound and manifest.get("model_configuration_present") else "not_configured",
                "model_configuration_present": bool(manifest.get("model_configuration_present")),
                "evidence": ["agent_manifest.model_configuration_present", "agent_manifest.manifest_hash"],
            },
            "prompt_tool_inventory": {
                "status": "manifest_bound"
                if manifest_bound and (manifest.get("prompt_template_hash_count", 0) > 0 or manifest.get("tool_definition_count", 0) > 0)
                else "not_configured",
                "prompt_template_hash_count": manifest.get("prompt_template_hash_count", 0),
                "tool_definition_count": manifest.get("tool_definition_count", 0),
                "evidence": ["agent_manifest.prompt_template_hash_count", "agent_manifest.tool_definition_count"],
            },
            "retrieval_corpus_inventory": {
                "status": "manifest_bound"
                if manifest_bound and manifest.get("retrieval_corpus_hash_count", 0) > 0
                else "not_configured",
                "retrieval_corpus_hash_count": manifest.get("retrieval_corpus_hash_count", 0),
                "evidence": ["agent_manifest.retrieval_corpus_hash_count", "agent_manifest.manifest_hash"],
            },
            "memory_baseline_inventory": {
                "status": "manifest_bound"
                if manifest_bound and manifest.get("memory_baseline_hash_count", 0) > 0
                else "not_configured",
                "memory_baseline_hash_count": manifest.get("memory_baseline_hash_count", 0),
                "evidence": ["agent_manifest.memory_baseline_hash_count", "agent_manifest.manifest_hash"],
            },
            "delegation_chain_inventory": {
                "status": "manifest_bound"
                if manifest_bound and manifest.get("delegation_chain_hash_count", 0) > 0
                else "not_configured",
                "delegation_chain_hash_count": manifest.get("delegation_chain_hash_count", 0),
                "evidence": ["agent_manifest.delegation_chain_hash_count", "agent_manifest.manifest_hash"],
            },
            "hitl_policy_inventory": {
                "status": "manifest_bound"
                if manifest_bound and manifest.get("hitl_approval_policy_hash_count", 0) > 0
                else "not_configured",
                "hitl_approval_policy_hash_count": manifest.get("hitl_approval_policy_hash_count", 0),
                "evidence": ["agent_manifest.hitl_approval_policy_hash_count", "agent_manifest.manifest_hash"],
            },
            "a2a_delegation": {
                "status": "signed_delegation_bound" if a2a_attested else "not_observed",
                "external_a2a_attested": a2a_attested,
                "evidence": ["external_assurance_evidence.a2a_delegation"] if a2a_attested else [],
                "evidence_required_for_upgrade": None
                if a2a_attested
                else "signed A2A delegation transcript bound to the run and agent identity",
            },
            "hitl_approval_controls": {
                "status": "externally_audited_policy_response" if hitl_audited else "policy_response_bound",
                "external_hitl_audit_attested": hitl_audited,
                "evidence": ["policy_patch.selected_action", "gateway_claim.decisions.selected_action", "claims.policy_patch_verified"]
                + (["external_assurance_evidence.hitl_audit"] if hitl_audited else []),
            },
            "workload_identity": {
                "status": "external_identity_bound" if workload_identity_attested else "localhost_jwt_subject",
                "external_workload_identity_attested": workload_identity_attested,
                "evidence": ["assurance.local_jwt_auth", "signature.key_id", "subject.run_id"]
                + (["external_assurance_evidence.workload_identity"] if workload_identity_attested else []),
            },
            "protocol_gateway_attestation": {
                "status": "external_cmcp_gateway_attested" if cmcp_certified else "not_attested",
                "cmcp_gateway_attested": cmcp_certified,
                "evidence": ["external_assurance_evidence.cmcp_certification"] if cmcp_certified else [],
                "evidence_required_for_upgrade": None
                if cmcp_certified
                else "external cMCP gateway certificate or protocol-level gateway attestation",
            },
            "runtime_attestation": {
                "status": "tee_attested" if tee_attestation_included else "software_only_no_tee_attestation",
                "tee_attestation_included": tee_attestation_included,
                "evidence": ["external_assurance_evidence.hardware_attestation"] if hardware_attested else [],
                "evidence_required_for_upgrade": None
                if tee_attestation_included
                else "hardware TEE attestation evidence bound to the manifest hash",
            },
            "hardware_attestation": {
                "status": "hardware_attested"
                if hardware_attested
                else "operator_asserted_tee_profile"
                if assurance_profile == "tee_attested"
                else "not_attested",
                "hardware_attestation_included": tee_attestation_included,
                "external_hardware_attested": hardware_attested,
                "evidence": ["external_assurance_evidence.hardware_attestation"] if hardware_attested else [],
            },
            "plaintext_exclusion": {
                "status": "verified_safe_metadata_only",
                "plaintext_payloads_included": False,
                "evidence": ["redaction_attestation.contains_plaintext_payloads=false", "customer_report.privacy_summary"],
            },
            "auth_posture": {
                "status": "localhost_jwt_hs256",
                "review_access": "server_verified_session_bound_jwt",
                "session_bound_jwt": True,
                "raw_session_token_default": False,
                "browser_secret_handling": "jwt stored in session storage and removed from URL after load",
            },
        },
        "external_certification": {
            "trace_certified": trace_certified,
            "cmcp_certified": cmcp_certified,
            "slsa_attested": slsa_attested,
            "sbom_aibom_attested": sbom_aibom_attested,
            "cbom_attested": cbom_attested,
            "transparency_anchored": transparency_anchored,
            "hardware_attested": hardware_attested,
        },
    }


def _trace_claim_record_summary(
    payload: Dict[str, Any],
    signed_claim: Dict[str, Any],
    artifact: Dict[str, Any],
) -> Dict[str, Any]:
    compatibility = payload.get("compatibility") if isinstance(payload.get("compatibility"), dict) else {}
    return {
        "profile": TRACE_CLAIM_PROFILE,
        "claim_type": TRACE_CLAIM_TYPE,
        "claim_version": TRACE_CLAIM_VERSION,
        "package_id": payload.get("package_id"),
        "jwt_relative_path": artifact.get("relative_path"),
        "jwt_sha256": artifact.get("sha256"),
        "sidecar_relative_path": artifact.get("sidecar_relative_path"),
        "payload_sha256": signed_claim.get("payload_sha256"),
        "signature_algorithm": signed_claim.get("algorithm"),
        "key_id": signed_claim.get("key_id"),
        "external_trace_certified": bool(compatibility.get("external_trace_certified")),
        "trace_tests_status": "profile-compatible-claim",
    }


def _gateway_claim_record_summary(
    payload: Dict[str, Any],
    signed_claim: Dict[str, Any],
    artifact: Dict[str, Any],
) -> Dict[str, Any]:
    gateway = payload.get("gateway") if isinstance(payload.get("gateway"), dict) else {}
    decision_chain = payload.get("decision_audit_chain") if isinstance(payload.get("decision_audit_chain"), dict) else {}
    return {
        "profile": GATEWAY_CLAIM_PROFILE,
        "claim_type": GATEWAY_CLAIM_TYPE,
        "claim_version": GATEWAY_CLAIM_VERSION,
        "package_id": payload.get("package_id"),
        "jwt_relative_path": artifact.get("relative_path"),
        "jwt_sha256": artifact.get("sha256"),
        "sidecar_relative_path": artifact.get("sidecar_relative_path"),
        "payload_sha256": signed_claim.get("payload_sha256"),
        "signature_algorithm": signed_claim.get("algorithm"),
        "key_id": signed_claim.get("key_id"),
        "gateway_mode": gateway.get("mode"),
        "external_cmcp_certified": bool(gateway.get("external_cmcp_certified")),
        "cmcp_gateway_attested": bool(gateway.get("cmcp_gateway_attested")),
        "policy_patch_sha256": (payload.get("policy_bundle") or {}).get("policy_patch_sha256"),
        "decision_audit_chain_profile": decision_chain.get("profile"),
        "decision_chain_root_sha256": decision_chain.get("root_sha256"),
        "decision_chain_tip_sha256": decision_chain.get("tip_sha256"),
        "decision_count": decision_chain.get("decision_count"),
    }


def _gateway_policy_decisions(destinations: List[Any], selected_action: Any) -> List[Dict[str, Any]]:
    decisions = []
    for destination in destinations:
        if not isinstance(destination, dict):
            continue
        decisions.append({
            "destination_id": destination.get("id"),
            "domain": destination.get("domain"),
            "egress_risk": destination.get("egress_risk"),
            "declared_in_policy": bool(destination.get("declared_in_policy")),
            "observed_data_classes": destination.get("observed_data_classes", []),
            "findings": destination.get("findings", []),
            "actions": destination.get("actions", []),
            "selected_action": selected_action,
        })
    return decisions


def _gateway_policy_decision_chain(
    policy_bundle: Dict[str, Any],
    decisions: List[Dict[str, Any]],
    package_id: Any,
) -> Dict[str, Any]:
    root_payload = {
        "profile": "agent_capsule.gateway_decision_audit_chain.v1",
        "package_id": package_id,
        "policy_bundle": policy_bundle,
    }
    root_hash = _sha256_bytes(_canonical_json(root_payload))
    previous_hash = root_hash
    links = []
    for index, decision in enumerate(decisions):
        link_payload = {
            "index": index,
            "previous_sha256": previous_hash,
            "decision": decision,
        }
        link_hash = _sha256_bytes(_canonical_json(link_payload))
        links.append({
            "index": index,
            "destination_id": decision.get("destination_id"),
            "previous_sha256": previous_hash,
            "decision_sha256": _sha256_bytes(_canonical_json(decision)),
            "link_sha256": link_hash,
        })
        previous_hash = link_hash
    return {
        "profile": "agent_capsule.gateway_decision_audit_chain.v1",
        "algorithm": "sha256-canonical-json-linked-list",
        "policy_bundle_sha256": _sha256_bytes(_canonical_json(policy_bundle)),
        "root_sha256": root_hash,
        "tip_sha256": previous_hash,
        "decision_count": len(decisions),
        "links": links,
    }


def _manifest_validation_errors(manifest: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    required = [
        "manifest_version",
        "agent_name",
        "agent_version",
        "language",
        "runtime_version",
        "sdk_version",
        "container_digest",
        "dependency_hashes",
        "prompt_template_hashes",
        "tool_definitions",
        "model_configuration",
        "retrieval_corpus_hashes",
        "memory_baseline_hashes",
        "delegation_chain_hashes",
        "hitl_approval_policy_hashes",
        "sbom_hashes",
        "aibom_hashes",
        "cbom_hashes",
        "slsa_provenance_hash",
        "slsa_level",
        "transparency_log_anchors",
        "policy_hash",
        "policy_version",
        "network_destinations",
        "required_secrets",
        "usage_meters",
        "signature",
    ]
    if not isinstance(manifest, dict):
        return ["manifest must be an object"]
    for key in required:
        if key not in manifest:
            errors.append("missing required key %s" % key)
    if errors:
        return errors
    if manifest.get("language") not in {"python", "typescript", "java", "go", "rust"}:
        errors.append("language is unsupported")
    if manifest.get("container_digest") is not None and not _looks_like_sha256(manifest.get("container_digest")):
        errors.append("container_digest must be sha256:<64 hex chars> or null")
    for field, label in [
        ("dependency_hashes", "dependency"),
        ("prompt_template_hashes", "prompt template"),
        ("retrieval_corpus_hashes", "retrieval corpus"),
        ("memory_baseline_hashes", "memory baseline"),
        ("delegation_chain_hashes", "delegation chain"),
        ("hitl_approval_policy_hashes", "HITL approval policy"),
        ("sbom_hashes", "SBOM"),
        ("aibom_hashes", "AIBOM"),
        ("cbom_hashes", "CBOM"),
        ("transparency_log_anchors", "transparency log anchor"),
    ]:
        values = manifest.get(field)
        if not isinstance(values, dict):
            errors.append("%s must be an object" % field)
            continue
        for name, value in values.items():
            if not _looks_like_sha256(value):
                errors.append("%s hash for %s is invalid" % (label, name))
    if manifest.get("slsa_provenance_hash") is not None and not _looks_like_sha256(manifest.get("slsa_provenance_hash")):
        errors.append("slsa_provenance_hash must be sha256:<64 hex chars> or null")
    slsa_level = manifest.get("slsa_level")
    if slsa_level is not None and (
        not isinstance(slsa_level, int)
        or isinstance(slsa_level, bool)
        or slsa_level < 0
        or slsa_level > 4
    ):
        errors.append("slsa_level must be an integer from 0 to 4 or null")
    if not _looks_like_sha256(manifest.get("policy_hash")):
        errors.append("policy_hash is invalid")
    if not isinstance(manifest.get("policy_version"), int) or isinstance(manifest.get("policy_version"), bool):
        errors.append("policy_version must be an integer")
    signature = manifest.get("signature")
    if not isinstance(signature, dict):
        errors.append("signature must be an object")
    else:
        if not signature.get("algorithm"):
            errors.append("signature.algorithm is required")
        if not signature.get("key_id"):
            errors.append("signature.key_id is required")
        if not signature.get("value"):
            errors.append("signature.value is required")
    return errors


def _looks_like_sha256(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    digest = value.split(":", 1)[1]
    return len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)


def _cli_path(path: Path) -> str:
    path = Path(path)
    if not path.is_absolute():
        return path.as_posix()
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _ci_command(policy_path: Optional[Path], trace_dir: Path) -> str:
    policy_arg = _cli_path(policy_path or Path("agent-capsule.policy.yaml"))
    trace_arg = _cli_path(trace_dir)
    return "python3 -m agent_capsule_cli ci check --policy %s --trace-dir %s" % (
        shlex.quote(policy_arg),
        shlex.quote(trace_arg),
    )


def _customer_report_cli_path(path: Path) -> str:
    path = Path(path)
    if not path.is_absolute():
        return path.as_posix()
    local_path = _local_review_path(path)
    if local_path != path.as_posix():
        return local_path
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.name


def _customer_report_ci_command(policy_path: Optional[Path], trace_dir: Path, existing_command: Optional[str]) -> Optional[str]:
    if not existing_command:
        return existing_command
    policy_arg = _customer_report_cli_path(policy_path or Path("agent-capsule.policy.yaml"))
    trace_arg = _customer_report_cli_path(trace_dir)
    return "python3 -m agent_capsule_cli ci check --policy %s --trace-dir %s" % (
        shlex.quote(policy_arg),
        shlex.quote(trace_arg),
    )


def _customer_safe_policy_patch(policy_patch: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(policy_patch, dict):
        return None
    safe_patch = copy.deepcopy(policy_patch)
    artifact = safe_patch.get("artifact")
    if isinstance(artifact, dict):
        artifact.pop("path", None)
        artifact.pop("sidecar_path", None)
    return safe_patch


def _run_execution_capabilities(trace: Any) -> Dict[str, Any]:
    source = trace if isinstance(trace, dict) else {}
    agent = source.get("agent") if isinstance(source.get("agent"), dict) else {}
    agent_id = str(agent.get("name") or "")
    agent_under_test = _safe_agent_under_test(source.get("agent_under_test"))
    source_file = str(agent_under_test.get("source_file") or "").replace("\\", "/")
    has_bundled_profile = (
        agent_id == "claims-triage"
        and agent_id in LOCAL_LIVE_AGENT_PROFILES
        and agent_under_test.get("execution_mode") == "source_checkout_example"
        and source_file.endswith("examples/claims-triage-python/claims_triage.py")
        and _claims_triage_example_path().exists()
    )
    return {
        "browser_run_scenarios": has_bundled_profile,
        "scenario_suite": has_bundled_profile,
        "source": "bundled_claims_triage" if has_bundled_profile else "local_trace_store",
    }


def _live_test_scenario(value: Any) -> Dict[str, Any]:
    scenario_id = str(value or DEFAULT_LIVE_SCENARIO_ID)
    return LOCAL_LIVE_SCENARIOS.get(scenario_id) or LOCAL_LIVE_SCENARIOS[DEFAULT_LIVE_SCENARIO_ID]


def _policy_patch_from_response(
    privacy_map: Dict[str, Any],
    selected_response: Dict[str, Any],
    package_id: str,
    run: Dict[str, Any],
    created_at: str,
    policy_path: Optional[Path],
    trace_dir: Path,
) -> Dict[str, Any]:
    action = selected_response.get("action")
    destinations = _suggested_policy_patch(privacy_map, action)
    review_notes: List[str] = []
    blocked_destinations: List[str] = []

    if not destinations:
        destinations = _fallback_policy_patch(privacy_map, action)

    if action == "block":
        destinations = {}
        blocked_destinations = _policy_patch_destination_ids(privacy_map)
        review_notes.append("Keep the destination undeclared or remove the tool call before customer release.")

    if action == "allow_fields":
        review_notes.append("Review allowed_data before customer release; the artifact records observed classes only.")

    if not destinations and not blocked_destinations:
        review_notes.append("No destination-level policy patch was available from the safe trace metadata.")

    return {
        "patch_version": 1,
        "package_id": package_id,
        "created_at": created_at,
        "run_id": run.get("run_id"),
        "trace_id": run.get("trace_id"),
        "selected_action": action,
        "selected_policy_response": {
            "title": selected_response.get("title"),
            "outcome": selected_response.get("outcome"),
            "ci_status": selected_response.get("ci_status"),
        },
        "destinations": destinations,
        "blocked_destinations": blocked_destinations,
        "review_notes": review_notes,
        "ci_command": _ci_command(policy_path, trace_dir),
    }


def _suggested_policy_patch(privacy_map: Dict[str, Any], action: Any) -> Dict[str, Any]:
    destinations: Dict[str, Any] = {}
    for suggestion in _as_list(privacy_map.get("policy_suggestions")):
        if not isinstance(suggestion, dict) or suggestion.get("action") != action:
            continue
        destinations.update(_sanitize_policy_patch_destinations(suggestion.get("policy_patch")))
    return destinations


def _fallback_policy_patch(privacy_map: Dict[str, Any], action: Any) -> Dict[str, Any]:
    destinations: Dict[str, Any] = {}
    for destination in _as_list(privacy_map.get("destinations")):
        if not isinstance(destination, dict):
            continue
        destination_id = _bounded_text(destination.get("id"), "", limit=120)
        if not destination_id:
            continue
        observed = _safe_string_list(destination.get("observed_data_classes"))
        base = {
            "type": _bounded_text(destination.get("type"), "external_tool", limit=120),
            "domain": _bounded_text(destination.get("domain"), "", limit=240) or None,
            "risk": _bounded_text(
                destination.get("destination_risk") or destination.get("egress_risk"),
                "medium",
                limit=40,
            ),
        }
        if action in {"allow", "allow_fields"}:
            destinations[destination_id] = dict(base, allowed_data=observed, redact=[], require_approval=[])
        elif action == "redact":
            destinations[destination_id] = dict(base, allowed_data=[], redact=observed, require_approval=[])
        elif action == "require_approval":
            destinations[destination_id] = dict(base, allowed_data=[], redact=[], require_approval=observed)
    return destinations


def _sanitize_policy_patch_destinations(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    destinations: Dict[str, Any] = {}
    for raw_destination_id, raw_destination in value.items():
        if not isinstance(raw_destination, dict):
            continue
        destination_id = _bounded_text(raw_destination_id, "", limit=120)
        if not destination_id:
            continue
        destinations[destination_id] = {
            "type": _bounded_text(raw_destination.get("type"), "external_tool", limit=120),
            "domain": _bounded_text(raw_destination.get("domain"), "", limit=240) or None,
            "risk": _bounded_text(raw_destination.get("risk"), "medium", limit=40),
            "allowed_data": _safe_string_list(raw_destination.get("allowed_data")),
            "redact": _safe_string_list(raw_destination.get("redact")),
            "require_approval": _safe_string_list(raw_destination.get("require_approval")),
        }
    return dict(sorted(destinations.items()))


def _policy_patch_destination_ids(privacy_map: Dict[str, Any]) -> List[str]:
    destination_ids = [
        destination.get("id")
        for destination in _as_list(privacy_map.get("destinations"))
        if isinstance(destination, dict) and destination.get("id")
    ]
    return _safe_string_list(destination_ids)


def _safe_string_list(value: Any) -> List[str]:
    result = []
    for item in _as_list(value):
        text = _bounded_text(item, "", limit=120).strip()
        if text:
            result.append(text)
    return sorted(set(result))


def _render_yaml(value: Any) -> str:
    return "\n".join(_render_yaml_lines(value, 0)) + "\n"


def _render_yaml_lines(value: Any, indent: int) -> List[str]:
    prefix = " " * indent
    if isinstance(value, dict):
        if not value:
            return [prefix + "{}"]
        lines = []
        for key, child in value.items():
            safe_key = str(key)
            if isinstance(child, (dict, list)) and child:
                lines.append("%s%s:" % (prefix, safe_key))
                lines.extend(_render_yaml_lines(child, indent + 2))
            else:
                lines.append("%s%s: %s" % (prefix, safe_key, _yaml_scalar(child)))
        return lines
    if isinstance(value, list):
        if not value:
            return [prefix + "[]"]
        lines = []
        for item in value:
            if isinstance(item, (dict, list)) and item:
                lines.append(prefix + "-")
                lines.extend(_render_yaml_lines(item, indent + 2))
            else:
                lines.append("%s- %s" % (prefix, _yaml_scalar(item)))
        return lines
    return [prefix + _yaml_scalar(value)]


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(str(value))


def _customer_report_scorecard(
    verification: Dict[str, Any],
    package: Dict[str, Any],
    safe_trace: Dict[str, Any],
    privacy_map: Dict[str, Any],
    coverage: Dict[str, Any],
    agent_under_test: Dict[str, Any],
) -> Dict[str, Any]:
    policy_response = package.get("selected_policy_response") or {}
    ci_gate = package.get("ci_gate") or {}
    high_risk_findings = [
        finding
        for finding in privacy_map.get("findings", [])
        if finding.get("kind") == "undeclared_high_risk_egress"
    ]
    redaction_marker_count = len(safe_trace.get("redaction_markers", []))
    content_hash_count = len(safe_trace.get("content_hashes", []))
    policy_action = policy_response.get("action")
    controlled_actions = {"allow_fields", "redact", "require_approval", "block"}
    observed_high_risk = len(high_risk_findings)
    open_high_risk = int(ci_gate.get("open_high_risk_findings", observed_high_risk) or 0)
    controlled_high_risk = max(0, observed_high_risk - open_high_risk)
    scenario_suite_reviewed = bool(coverage.get("scenario_suite_reviewed"))
    real_agent_execution = agent_under_test.get("execution_mode") == "real_agent"
    policy_patch_verified = bool(ci_gate.get("policy_patch_verified"))
    release_ci_verified = _ci_gate_is_release_ready(ci_gate)

    checks = [
        {
            "id": "real_agent_execution",
            "label": "Real instrumented agent run",
            "status": "pass" if real_agent_execution else "review",
            "detail": "%s via %s." % (
                agent_under_test.get("execution_mode", "unknown"),
                agent_under_test.get("source_file", "unknown source"),
            ),
        },
        {
            "id": "scenario_coverage",
            "label": "Scenario suite reviewed",
            "status": "pass" if scenario_suite_reviewed else "review",
            "detail": "%s coverage with %s and %s." % (
                coverage.get("scope", "single_run"),
                _count_label(int(coverage.get("scenario_count", 0) or 0), "scenario"),
                _count_label(int(coverage.get("total_findings", 0) or 0), "finding"),
            ),
        },
        {
            "id": "artifact_integrity",
            "label": "Evidence package hash verified",
            "status": "pass" if verification.get("verification_status") == "verified" else "fail",
            "detail": verification.get("verification_status", "unknown"),
        },
        {
            "id": "plaintext_exclusion",
            "label": "Plaintext payloads excluded",
            "status": "pass",
            "detail": "Prompts, documents, outputs, tool bodies, secrets, and user identifiers are excluded.",
        },
        {
            "id": "destination_control",
            "label": "High-risk finding accounting",
            "status": "fail" if open_high_risk else "pass" if policy_action in controlled_actions else "review",
            "detail": "Observed: %s. Controlled: %s. Open: %s. Policy action: %s." % (
                _count_label(observed_high_risk, "high-risk finding"),
                _count_label(controlled_high_risk, "controlled high-risk finding"),
                _count_label(open_high_risk, "open high-risk finding"),
                policy_action or "not_set",
            ),
        },
        {
            "id": "policy_patch",
            "label": "Policy patch artifact generated",
            "status": "pass" if policy_patch_verified else "review",
            "detail": ci_gate.get("summary", "CI gate status unavailable."),
        },
        {
            "id": "ci_gate",
            "label": "Release CI evidence",
            "status": "pass" if release_ci_verified else "review",
            "detail": (
                "Committed policy and CI evidence are attached."
                if release_ci_verified
                else ci_gate.get("ci_command") or "Run Agent Capsule CI before customer release."
            ),
        },
        {
            "id": "evidence_completeness",
            "label": "Hashes and redaction markers retained",
            "status": "pass" if content_hash_count and redaction_marker_count else "review",
            "detail": "%s content hashes and %s redaction markers." % (
                content_hash_count,
                redaction_marker_count,
            ),
        },
    ]
    score = 100
    for check in checks:
        if check["status"] == "fail":
            score -= 30
        elif check["status"] == "review":
            score -= 15
    if not scenario_suite_reviewed or not real_agent_execution:
        score = min(score, 85)
    score = max(0, score)
    if any(check["status"] == "fail" for check in checks):
        status = "blocked"
        summary = "Do not share until failed controls are resolved."
    elif all(check["status"] == "pass" for check in checks):
        status = "ready"
        summary = "Scenario suite, policy control, artifact integrity, and release CI evidence are complete."
    elif score >= 70:
        status = "needs_review"
        summary = "Proof is verified for review; add scenario coverage, policy patch evidence, and CI evidence before customer-ready status."
    else:
        status = "needs_review"
        summary = "Proof is incomplete for customer-ready status; add a real agent run, scenario coverage, policy patch evidence, and CI evidence."
    return {
        "score": score,
        "status": status,
        "summary": summary,
        "checks": checks,
    }


def _safe_policy_response(value: Any) -> Dict[str, Any]:
    allowed_actions = {"allow", "allow_fields", "redact", "require_approval", "block"}
    source = value if isinstance(value, dict) else {}
    action = str(source.get("action", "redact"))
    if action not in allowed_actions:
        action = "redact"
    return {
        "action": action,
        "title": _bounded_text(source.get("title"), "Redact fields"),
        "outcome": _bounded_text(source.get("outcome"), "Sensitive fields are redacted before egress."),
        "ci_status": _bounded_text(source.get("ci_status"), "CI gate validates safe policy evidence."),
        "patch_preview": [
            _bounded_text(line, "")
            for line in _as_list(source.get("patch_preview"))[:8]
            if _bounded_text(line, "")
        ],
    }


def _safe_agent_under_test(value: Any) -> Dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    instrumentation = [
        _bounded_text(item, "", limit=120)
        for item in _as_list(source.get("instrumentation"))[:8]
        if _bounded_text(item, "", limit=120)
    ]
    execution_mode = _bounded_text(source.get("execution_mode"), "unknown", limit=80)
    if execution_mode not in {"real_agent", "source_checkout_example", "unknown"}:
        execution_mode = "unknown"
    return {
        "execution_mode": execution_mode,
        "evaluation_path": _bounded_text(source.get("evaluation_path"), "unknown", limit=80),
        "language": _bounded_text(source.get("language"), "unknown", limit=80),
        "source_file": _bounded_text(source.get("source_file"), "unknown", limit=240),
        "entrypoint": _bounded_text(source.get("entrypoint"), "unknown", limit=120),
        "instrumentation": instrumentation,
        "scenario_id": _bounded_text(source.get("scenario_id"), "unknown", limit=120),
    }


def _agent_under_test_from_trace(trace: Dict[str, Any]) -> Dict[str, Any]:
    explicit = _safe_agent_under_test(trace.get("agent_under_test"))
    if explicit.get("execution_mode") in {"real_agent", "source_checkout_example"}:
        return explicit

    spans = trace.get("spans") if isinstance(trace.get("spans"), list) else []
    agent = trace.get("agent") if isinstance(trace.get("agent"), dict) else {}
    agent_name = _bounded_text(agent.get("name"), "", limit=120)
    sdk_version = _bounded_text(trace.get("sdk_version"), "", limit=80)
    if not spans or not agent_name or not sdk_version:
        return explicit

    useful_spans = [
        span
        for span in spans
        if isinstance(span, dict) and span.get("component_type") in {"model_call", "tool_call"}
    ]
    useful_with_destination = [span for span in useful_spans if span.get("destination_id")]
    useful_with_data = [span for span in useful_spans if span.get("data_classes")]
    destinations = trace.get("destinations") if isinstance(trace.get("destinations"), list) else []
    destinations_with_data = [
        destination
        for destination in destinations
        if isinstance(destination, dict) and destination.get("observed_data_classes")
    ]
    if not useful_spans or not useful_with_destination or not useful_with_data or not destinations_with_data:
        return explicit

    component_types = {
        _bounded_text(span.get("component_type"), "", limit=80)
        for span in useful_spans
        if isinstance(span, dict)
    }
    instrumentation = ["Agent Capsule SDK trace metadata"]
    if "model_call" in component_types:
        instrumentation.append("model call spans")
    if "tool_call" in component_types:
        instrumentation.append("tool call spans")
    instrumentation.append("destination metadata")
    instrumentation.append("observed data classes")

    return _safe_agent_under_test({
        "execution_mode": "real_agent",
        "evaluation_path": "customer_real_agent",
        "language": trace.get("language") or "unknown",
        "source_file": "local trace store",
        "entrypoint": "capsule run",
        "instrumentation": instrumentation,
        "scenario_id": "single_run",
    })


def _safe_evidence_coverage(value: Any) -> Dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    scenario_count = _bounded_int(source.get("scenario_count"), 0)
    total_findings = _bounded_int(source.get("total_findings"), 0)
    reviewed = bool(source.get("scenario_suite_reviewed")) and scenario_count > 0
    return {
        "scope": "scenario_suite" if reviewed else "single_run",
        "scenario_suite_reviewed": reviewed,
        "suite_id": _bounded_text(source.get("suite_id"), "", limit=120) or None,
        "scenario_count": scenario_count,
        "total_findings": total_findings,
        "safe_payloads_only": bool(source.get("safe_payloads_only", True)),
    }


def _policy_action_controls_high_risk(action: Any) -> bool:
    return str(action) in {"allow_fields", "redact", "require_approval", "block"}


def _ci_gate_is_release_ready(ci_gate: Dict[str, Any]) -> bool:
    return ci_gate.get("status") in {"release_ready", "ready_for_merge"}


def _bounded_text(value: Any, fallback: str, limit: int = 240) -> str:
    text = str(value) if value is not None else fallback
    text = " ".join(text.splitlines()) if "\n" in text and limit <= 240 else text
    return text[:limit]


def _bounded_int(value: Any, fallback: int = 0, limit: int = 100000) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return fallback
    return max(0, min(parsed, limit))


def _count_label(count: int, singular: str) -> str:
    return "%s %s%s" % (count, singular, "" if count == 1 else "s")


def _as_list(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _claims_triage_example_path() -> Path:
    return _repo_root() / "examples" / "claims-triage-python" / "claims_triage.py"


def _run_claims_triage_workflow(
    trace_dir: Path,
    policy_path: Optional[Path],
    run_id: str,
    scenario_id: str,
    agent_profile: Dict[str, Any],
) -> Dict[str, Any]:
    path = _claims_triage_example_path()
    spec = importlib.util.spec_from_file_location("agent_capsule_claims_triage_example", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("claims triage example could not be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.run_claims_triage(
        trace_dir=str(trace_dir),
        policy_path=str(policy_path) if policy_path else None,
        run_id=run_id,
        scenario_id=scenario_id,
        agent_version=agent_profile["version"],
        model_destination_id="model_vendor",
        model_destination_domain="models.example.com",
        crm_destination_id=agent_profile["destination_id"],
        crm_destination_domain=agent_profile["destination_domain"],
    )


def _trace_status(trace: Dict[str, Any]) -> str:
    statuses = {span.get("status") for span in trace.get("spans", [])}
    for status in ("error", "blocked", "approval_required", "redacted"):
        if status in statuses:
            return status
    return "ok"
