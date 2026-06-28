# Local API Bridge

Purpose: localhost-only API bridge between the CLI, encrypted trace store, and Agent Capsule Console.

## Behavior

- Bind to `127.0.0.1` by default
- Use an ephemeral port unless `--port` is configured
- Require bearer auth on every API request; `capsule view` uses a signed JWT for evaluation URLs
- Return safe metadata by default
- Gate plaintext reveal behind explicit `--enable-payload-reveal`
- Audit local reveal attempts and reveals
- Shut down when the console calls `POST /session/end`, unless `--keep-alive` is set

## Normal Console Review

For founder/customer review, start the bridge through the CLI so the console opens with a signed `jwt=...` URL:

```bash
bash scripts/start-local-review.sh -- <real-agent-command>
```

The printed URL is scoped to the localhost bridge. The JWT includes a `sid` session-binding hash for the current bridge session; the bridge rejects signed tokens that do not match that session. Review JWTs default to 120 minutes and are capped at 8 hours even when a longer TTL is requested. The browser stores the JWT in session storage, removes it from the address bar, and sends it only as `Authorization: Bearer <jwt>` to the loopback bridge.

## Diagnostic Direct Startup

Use direct bridge startup only for local diagnostics or API development, not for client handoff:

```bash
source ci/python-env.sh
SESSION_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
TRACE_DIR=".agent-capsule/review-sessions/manual/traces"
python3 -m agent_capsule_local_api \
  --trace-dir "$TRACE_DIR" \
  --policy agent-capsule.policy.yaml \
  --port 0 \
  --session-token "$SESSION_TOKEN" \
  --jwt-secret "$JWT_SECRET"
```

The startup line prints the selected localhost port, `auth_scheme`, `evaluation_token`, and `evaluation_token_expires_at` as JSON. The token is bound to the printed bridge session, even when `--jwt-secret` differs from `--session-token`. Use `Authorization: Bearer <evaluation_token>` for direct diagnostic calls. The normal console path should use the signed `jwt=...` URL produced by `capsule view` or `scripts/start-local-review.sh`.

## Endpoints

- `GET /health`
- `GET /runs`
- `GET /runs/:run_id`
- `GET /runs/:run_id/timeline`
- `GET /runs/:run_id/data-flow`
- `GET /runs/:run_id/privacy-map`
- `GET /runs/:run_id/policy-decisions`
- `POST /runs/:run_id/export-safe-trace`
- `POST /runs/:run_id/replay`
- `POST /runs/:run_id/evidence-package`
- `GET /evidence-packages/:package_id/verify`
- `GET /evidence-packages/:package_id/customer-report`
- `GET /evidence-packages/:package_id/trust-record`
- `GET /manifests/:manifest_id`
- `GET /session`
- `POST /payloads/:payload_id/reveal-local`
- `POST /session/end`

`GET /manifests/:manifest_id` returns safe signed-manifest metadata when the bridge starts with `--manifest` or `AGENT_CAPSULE_MANIFEST`: `configured`, `manifest_hash`, `validation_status`, policy hash, container digest, prompt/tool/model inventory, retrieval/RAG corpus hashes, memory baseline hashes, delegation-chain hashes, HITL approval policy hashes, destination declarations, required secret names, usage meters, and signature presence. Missing manifests return `configured: false` and `validation_status: missing` so first local review can proceed while release review can require a signed manifest.

`GET /session` returns server-verified session metadata only: auth scheme, JWT verification status, `jwt_session_bound`, `jwt_session_binding_verified`, evaluator role, expiry, localhost bridge scope, safe-metadata payload policy, review-session paths, and `customer_proof_allowed`. It never returns raw tokens or signing secrets. Evidence package, customer report, and trust-record generation require `customer_proof_allowed: true`, which depends on a verified external-evaluator JWT and verified session binding; raw session-token compatibility mode is diagnostic-only.

Bundled example validation endpoints. These endpoints are hidden from customer evidence flows and are not used for founder/customer review:

- `POST /live-agents/:agent_id/run`
- `POST /live-agents/:agent_id/scenario-suite`

## Bundled Example Validation Endpoints

`POST /live-agents/:agent_id/run` is source-checkout verification for the bundled example only. The endpoint is intentionally limited to the bundled `claims-triage` agent at `examples/claims-triage-python/claims_triage.py`; it does not synthesize runs for arbitrary agent IDs. To test a founder or customer agent, record it with `bash scripts/start-local-review.sh -- <real-agent-command>` or `capsule run`, then refresh the signed console URL. The one-command review path uses an isolated `.agent-capsule/review-sessions/<session-id>/traces` store so older examples do not appear in customer evidence. The request can include `scenario_id` with one of `sensitive-crm-egress`, `metadata-only-check`, or `approval-required`. The endpoint writes encrypted payload sidecars to the local trace store, exports a safe trace, generates a privacy map, audits the test capture, and returns only safe metadata to the browser.

Unsupported agent IDs return `400` with guidance to record a real local command. This prevents the console from presenting a fabricated browser-run result as customer evidence.

The response includes:

- `run`: safe run metadata
- `test_scenario`: selected scenario name, expected result, data classes, and destination ID
- `agent_under_test`: source-checkout provenance (`execution_mode: source_checkout_example`, `evaluation_path: source_checkout_validation`), plus language, source file, entrypoint, scenario ID, and SDK instrumentation hooks
- `test_result`: safe result status, finding summary, encrypted payload count, and safe-payload attestation
- `safe_trace`: redacted timeline, workflow graph, component versions, payload sizes, token counts, policy decisions, content hashes, and redaction markers
- `privacy_map`: destinations, data classes, findings, and policy suggestions
- `proof`: safe-trace readiness, encrypted payload count, redaction markers, and policy finding count

`POST /live-agents/:agent_id/scenario-suite` runs every built-in scenario for the selected agent. It creates encrypted traces for each scenario and returns a safe suite summary with scenario IDs, run IDs, trace IDs, finding counts, encrypted payload counts, and safe-payload attestation. It does not return plaintext prompts, documents, model outputs, tool bodies, secrets, or user identifiers. The console can then open any suite result by using the returned `run_id` with `GET /runs/:run_id/timeline` and `GET /runs/:run_id/privacy-map`.

## Evidence Package

`POST /runs/:run_id/evidence-package` builds a share-safe review artifact for a selected run. The request may include a selected policy response:

```json
{
  "policy_response": {
    "action": "redact",
    "title": "Redact fields",
    "outcome": "Observed sensitive fields are redacted before destination egress.",
    "ci_status": "CI command checks redaction markers before customer release.",
    "patch_preview": ["observed_destination:", "  redact: [observed_data_classes]"]
  }
}
```

The response includes safe run metadata, safe trace, privacy map, selected policy response, generated policy patch metadata, manifest summary, CI gate summary, and redaction attestation. It does not include plaintext prompts, documents, model outputs, tool payloads, secrets, or user identifiers.

The bridge also writes the package next to the configured trace store. For the one-command review flow, paths look like:

```text
.agent-capsule/review-sessions/<session-id>/evidence/<package_id>.json
.agent-capsule/review-sessions/<session-id>/evidence/<package_id>.json.sha256
.agent-capsule/review-sessions/<session-id>/policy-patches/<package_id>.policy-patch.yaml
.agent-capsule/review-sessions/<session-id>/policy-patches/<package_id>.policy-patch.yaml.sha256
.agent-capsule/review-sessions/<session-id>/customer-reports/<package_id>.customer-report.json
.agent-capsule/review-sessions/<session-id>/customer-reports/<package_id>.customer-report.json.sha256
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.trace-claim.jwt
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.trace-claim.jwt.sha256
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.gateway-claim.jwt
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.gateway-claim.jwt.sha256
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.enterprise-trust-record.json
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.enterprise-trust-record.json.sha256
```

If the bridge is pointed at `.agent-capsule/traces`, the same files are written under `.agent-capsule/evidence/`, `.agent-capsule/policy-patches/`, `.agent-capsule/customer-reports/`, and `.agent-capsule/trust-records/`. The `.sha256` sidecars are detached SHA-256 hashes of the saved JSON package, proposed policy patch, customer report, TRACE claim JWT, gateway claim JWT, and trust record. The responses include `artifact.*`, `policy_patch.artifact.*`, `ci_gate.policy_patch_verified`, and `ci_gate.ci_command` so the console can show where the safe review artifacts were stored locally and the exact command that should run before customer release.

`GET /evidence-packages/:package_id/verify` recomputes the saved package hash and compares it with the sidecar. It returns `verified` when the artifact matches and `mismatch` when the saved JSON changed after the sidecar was written.

`GET /evidence-packages/:package_id/customer-report` builds a customer report from the saved evidence package and saves it as a hash-verified JSON artifact. The report includes verification status, SHA-256 hash, sidecar path, safe run metadata, policy response, policy patch path/hash, CI command, destination summaries, finding counts, content-hash counts, redaction-marker counts, readiness scorecard, and an explicit statement that plaintext payloads are not included. The scorecard evaluates artifact integrity, plaintext exclusion, destination control, policy patch generation, CI command attachment, and evidence completeness. `ready_for_customer_review` means the local evidence and patch artifact are ready to inspect; `release_ready` means the policy has been committed and CI evidence is attached for customer release.

`GET /evidence-packages/:package_id/trust-record` signs a real-agent trust record from the saved evidence package, policy patch, customer report, TRACE claim JWT, and gateway claim JWT, writes it with a `.sha256` sidecar, and verifies the signature before returning. It refuses bundled source-checkout evidence and only signs records where `agent_under_test.execution_mode` is `real_agent` and `agent_under_test.evaluation_path` is `customer_real_agent`. When the evidence package includes a configured signed manifest, the record also binds `agent_manifest.manifest_hash`, `validation_status`, policy hash, container digest, prompt/tool/model inventory, retrieval/RAG corpus hashes, memory baseline hashes, delegation-chain hashes, HITL approval policy hashes, signature presence, and matching manifest claims. The TRACE and gateway claims are profile-compatible JWTs for external verifier workflows; they are not claims of third-party TRACE or cMCP gateway certification.

To validate a received record against the public profile, run:

```bash
python3 scripts/trust-record-conformance.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json
```

That public profile check does not require the private signing secret. Standalone trust-record exports can also use `--ed25519-private-key` plus `--public-key-output` for buyer-side public verification with `trust-record-conformance.py --ed25519-public-key`. Maintainers run optional secret-backed HMAC verification privately during intake.

## Safety Notes

All endpoints require `Authorization: Bearer <evaluation-jwt>` from `capsule view` or direct local API startup. Raw session-token auth is disabled by default; direct localhost tooling can opt into backward-compatible `Authorization: Bearer <session-token>` or `X-Agent-Capsule-Session: <session-token>` with `--allow-raw-session-token`. Raw session-token mode can inspect safe metadata, but it cannot create evidence packages, customer reports, or enterprise trust records. Safe metadata endpoints do not decrypt raw payload sidecars for display. The live agent test creates encrypted payloads locally and returns only safe metadata. Evidence packages bundle safe metadata and policy review state only. `reveal-local` returns plaintext only when the bridge process was started with `--enable-payload-reveal`, and reveal events are appended to the local audit log.
