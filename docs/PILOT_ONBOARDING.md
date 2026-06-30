# TracerYX Pilot Onboarding

Use this when a design partner needs to send a real agent run into TracerYX. For regulated pilots, run the TracerYX sidecar in the customer's VPC and treat the hosted app as a thin viewer only.

## Prerequisites

- A TracerYX sidecar or runtime URL, for example `https://traceryx.example.com`.
- A workspace user for the pilot company.
- A real agent workflow that can run once and exit.
- Either OTLP/JSON GenAI spans or a native OpenAI tool loop using the TracerYX tool registry.

Production must set `TRACERYX_JWT_SECRET`. Native OpenAI runs also require `OPENAI_API_KEY`. Set `OPENAI_MODEL` only when overriding the default `gpt-5.5`. Do not enable `TRACERYX_ALLOW_LOCAL_AGENT` for hosted or regulated pilots.

## Path A: In-VPC OTLP Ingest

OTLP ingest is the lowest-friction path when the pilot already emits OpenTelemetry or Langfuse/LangSmith-style GenAI spans. It requires configuration, not zero-touch instrumentation.

1. Sign in to `/runtime`.
2. Create an org-scoped API key:

```bash
curl -sS -X POST "$TRACERYX_URL/api/traceryx/api-keys" \
  -H "content-type: application/json" \
  -H "cookie: traceryx_runtime_session=$SESSION_COOKIE" \
  -d '{"label":"pilot otlp ingest"}'
```

The response includes `token` exactly once. Store it in the pilot agent environment as `TRACERYX_API_KEY`.

3. Post an OTLP/JSON payload:

```bash
curl -sS -X POST "$TRACERYX_URL/api/traceryx/otel/v1/traces" \
  -H "authorization: Bearer $TRACERYX_API_KEY" \
  -H "content-type: application/json" \
  -d @sample-otlp-genai-run.json
```

The route accepts the existing login cookie or `Authorization: Bearer <token>`. It derives a TracerYX run, signs an evidence packet, and returns both objects.

4. Open `/runtime/dashboard` and confirm the ingested run appears with lineage, egress ledger, policy decisions, and a packet download.
5. Open the packet's public verify URL under `/runtime/verify/<packet-id>`.

## Path B: Inline Enforcement

Use this path when the pilot wants TracerYX boundary enforcement inline with tool execution. This is the only path that can block, redact, or hash before egress.

1. Register each business tool with the TracerYX tool registry.
2. Give every tool a destination and data-class contract.
3. Run the protected agent once from the dashboard or a thin authenticated runner.
4. Confirm at least one tool call was intercepted by the boundary and appears in the packet.

The native path currently supports the OpenAI SDK loop and signs packets with the same evidence pipeline as OTLP ingest.

## Offline Verification

Download the packet, download the public key from `/api/traceryx/trust/public-key`, and verify without calling the TracerYX server:

```bash
cd agent-capsule-console
npm run verify:packet -- packet.json --public-key public-key.pem --json
```

Reviewers can also open `public/traceryx-offline-verifier.html` locally and paste the packet plus public key.

## API Key Operations

List safe metadata:

```bash
curl -sS "$TRACERYX_URL/api/traceryx/api-keys" \
  -H "cookie: traceryx_runtime_session=$SESSION_COOKIE"
```

Revoke a key:

```bash
curl -sS -X PATCH "$TRACERYX_URL/api/traceryx/api-keys" \
  -H "content-type: application/json" \
  -H "cookie: traceryx_runtime_session=$SESSION_COOKIE" \
  -d '{"id":"oak_...","revoked":true}'
```

Stored API keys are SHA-256 hashed at rest. The raw token is not returned after creation.

## Success Check

A pilot onboarding pass means:

- The run came from the pilot's own agent or telemetry, not a canned scenario.
- The dashboard shows the run, lineage graph, egress ledger, controls, and signed packet.
- The packet verifies publicly and offline with Ed25519 signature, canonical hash, TRACE-compatible projection, and hash-chain status.
- The review packet does not contain API keys, raw prompts, raw tool payloads, or password hashes.
- The pilot has a latency report from the representative environment. Local-only reference output lives in `docs/LATENCY_REPORT.md`.
- PHI-scoped pilots have counsel-reviewed BAA terms based on `docs/PILOT_BAA_TEMPLATE.md`.

## Known Pilot Gaps

- The current local store is file-backed. Use it for local sidecar evaluation only; a hosted multi-tenant pilot still needs the Postgres adapter from `plan.md`.
- Rate limits are process-local until a distributed limiter is attached.
- Pilot builds use one instance signing key for all tenants; per-tenant signing keys are not claimed yet.
- p99 blocking latency must be measured on the pilot workload before it is included in security collateral.
