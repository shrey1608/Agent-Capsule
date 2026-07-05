# TracerYX Pilot Partner Setup

Use this guide when onboarding a design partner or pilot customer. It gives the partner one setup path, one integration contract, and one deployment story without implying zero-touch integration or hardware attestation.

## Recommended Pilot Shape

Default to an in-VPC sidecar for regulated or security-sensitive pilots:

1. Run TracerYX in the partner network.
2. Connect the partner's agent or telemetry collector to TracerYX.
3. Generate at least one real run from the partner agent.
4. Download the signed evidence packet and public key.
5. Verify the packet offline before sharing it with a reviewer.

Use hosted or local demo mode only for non-regulated evaluation. Do not route PHI, secrets, or production customer payloads through a shared hosted tenant until the managed database boundary, retention workflow, distributed rate limiter, and tenant-isolation deployment gates are complete. The cloud-neutral target architecture and blocker list are in [TRACERYX_CLOUD_ARCHITECTURE.md](TRACERYX_CLOUD_ARCHITECTURE.md).

## Partner Intake Checklist

Collect this before setup:

- Pilot company name and reviewer contacts.
- Whether data is regulated: PHI, PCI, financial data, secrets, or customer support data.
- Agent runtime: Python, TypeScript/Node, Go, Java, Rust, workflow platform, or hosted agent service.
- Existing telemetry path: OpenTelemetry collector, Langfuse/LangSmith-style traces, custom JSON logs, or none.
- Agent tool boundary: where the agent calls business tools, HTTP clients, webhooks, databases, queues, or payment/refund actions.
- Destination allowlist: the domains, services, queues, and internal APIs the agent is allowed to call.
- Data classes: PII, payment data, secrets, PHI, customer content, internal-only metadata, or public data.
- Pilot success criteria: observe-only packet, inline blocking proof, latency target, reviewer packet, or BAA-scoped sidecar.

## Setup Steps

### 1. Pick The Deployment Mode

| Mode | Use when | What it proves | Do not claim |
| --- | --- | --- | --- |
| Local demo | Internal review or first technical walkthrough | Product flow, packet signing, offline verification | Production isolation or live-provider proof |
| Partner VPC sidecar | Regulated or real pilot data | Data stays in partner network; packets and reviewer exports are generated there | Hosted multi-tenant readiness |
| Hosted pilot viewer | Non-regulated reviewer workflow only | Shareable dashboard and review links | Customer data residency unless the contract and deployment support it |

For most pilot partners, use the sidecar path documented in [SIDECAR_DEPLOYMENT.md](SIDECAR_DEPLOYMENT.md).

### 2. Deploy The Sidecar

From `agent-capsule-console/`:

```bash
docker build -t traceryx-sidecar .
TRACERYX_JWT_SECRET="$(openssl rand -base64 48)" \
  docker compose -f deploy/sidecar/docker-compose.yml up
```

For Kubernetes, start from `agent-capsule-console/deploy/sidecar/k8s-sidecar.yaml`:

- Replace the image with the reviewed build.
- Store `TRACERYX_JWT_SECRET` in a Kubernetes Secret.
- Mount durable storage for `/app/.traceryx-runtime` so signing keys and evidence do not reset on restart.
- Keep the service internal unless the partner explicitly approves a reviewer-facing URL.
- Keep `TRACERYX_ALLOW_LOCAL_AGENT=0` for hosted or regulated pilots.

### 3. Create A Workspace And API Key

Sign in at `/runtime`, then create an org API key from the dashboard or the API:

```bash
curl -sS -X POST "$TRACERYX_URL/api/traceryx/api-keys" \
  -H "content-type: application/json" \
  -H "cookie: traceryx_runtime_session=$SESSION_COOKIE" \
  -d '{"label":"pilot agent ingest"}'
```

The response returns the raw `token` once. Store it in the partner agent or collector as `TRACERYX_API_KEY`. TracerYX stores only a token hash.

### 4. Connect The Agent

Choose one connection path.

| Connection | Endpoint or surface | Best fit | Enforcement |
| --- | --- | --- | --- |
| OTLP/JSON ingest | `POST /api/traceryx/otel/v1/traces` | Agent already emits OpenTelemetry or GenAI spans | Observe-only unless the tool boundary is also wrapped |
| Inline boundary | TracerYX tool registry and boundary wrapper | Pilot needs allow/redact/hash/block before egress | Yes |
| Native OpenAI tool loop | Dashboard protected run with `OPENAI_API_KEY` | Early provider-backed demo with TracerYX-owned tools | Yes |
| Custom wrapper | Partner-owned middleware around tool calls | Agent has no compatible telemetry yet but has a clear tool boundary | Yes, once routed through the boundary |
| OTLP forwarding | `TRACERYX_OTLP_ENDPOINT` and `TRACERYX_OTLP_HEADERS` | Partner wants TracerYX run spans copied to an existing collector | No additional enforcement |

OTLP ingest is the easiest partner connection when telemetry already exists. Inline boundary is the right path when the partner wants TracerYX to stop unsafe actions instead of only describing them after the fact.

### 5. Minimum OTLP Attributes

TracerYX accepts OTLP/JSON and derives a run from spans. Tool spans become policy decisions when they include these attributes:

```text
service.name
gen_ai.request.model or gen_ai.response.model
gen_ai.tool.name or traceryx.tool.name
gen_ai.tool.call.id
traceryx.destination or net.peer.name
traceryx.data_classes
traceryx.payload.bytes
```

Minimal ingest example:

```bash
curl -sS -X POST "$TRACERYX_URL/api/traceryx/otel/v1/traces" \
  -H "authorization: Bearer $TRACERYX_API_KEY" \
  -H "content-type: application/json" \
  -d @sample-otlp-genai-run.json
```

If `traceryx.data_classes` is omitted, TracerYX treats the payload as `public`. If `traceryx.destination` is omitted, the destination is `unknown`, which usually fails useful allowlist review. Partners should send both.

### 6. Verify The Evidence

After the run appears in `/runtime/dashboard`:

1. Confirm the lineage graph, egress ledger, boundary decisions, and compliance mapping are populated.
2. Download the evidence packet.
3. Download the public key from `/api/traceryx/trust/public-key`.
4. Verify offline:

```bash
cd agent-capsule-console
npm run verify:packet -- packet.json --public-key public-key.pem --json
```

The packet should verify with Ed25519 signature, canonical hash, and hash-chain status. Do not share raw prompts, raw tool payloads, private signing keys, API keys, reviewer-link tokens, or runtime data directories.

## Deployment Strategy

### Phase 0: Local Technical Fit

Run the local fallback only to prove the UI and packet mechanics:

```bash
cd agent-capsule-console
npm ci
TRACERYX_ALLOW_LOCAL_AGENT=1 \
TRACERYX_RUNTIME_DATA_NAMESPACE=partner-demo \
TRACERYX_JWT_SECRET=local-runtime-secret \
npm run dev -- --port 3021
```

This is not a provider-backed or customer-data proof.

### Phase 1: Partner VPC Sidecar

Deploy the sidecar beside the agent, the partner's OpenTelemetry collector, or the service that owns the tool boundary. Keep evidence storage, signing state, and packet exports inside the partner network.

Recommended network shape:

```text
Partner agent or collector -> TracerYX sidecar -> signed packet and dashboard
                                  |
                                  + optional OTLP forward to partner collector
```

Use this for real pilot data and regulated data. Measure p50/p95/p99 in the partner environment before putting latency numbers in security collateral.

### Phase 2: Reviewer Access

Give reviewers one of these:

- Offline packet plus public key.
- Public verify URL for a specific packet id.
- External review link generated from the dashboard.
- Reviewer packet from `/api/traceryx/reviewer-packet`.

Reviewer links should be scoped, time-bound, and revoked when no longer needed.

### Phase 3: Hosted Or Managed Deployment

Use hosted deployment only after the missing production boundaries are complete for the pilot scope:

- Managed database adapter for runtime data.
- Tested retention and deletion workflow.
- Distributed rate limiting.
- Per-tenant or customer-managed signing-key plan, if the customer requires it.
- Cross-tenant isolation tests in CI for the deployed storage backend.
- Legal review for DPA, BAA, subprocessors, and retention.

Until then, the sidecar is the safest deployment strategy for pilot partners.

## Readiness Gate Before Sending To A Partner

Run from the repository root:

```bash
bash ci/check-traceryx.sh
```

This runs lint, a production standalone build, explicit TypeScript checking, Playwright desktop/mobile runtime and API tests, and the TracerYX release audit.

## Pilot Success Criteria

A pilot setup is complete when:

- The run came from the partner's real agent or telemetry path.
- The dashboard shows lineage, egress, policy decisions, controls, and packet download.
- The packet verifies offline with the downloaded public key.
- The partner understands whether the run is observe-only or inline-enforced.
- The deployment mode matches the data sensitivity.
- Any latency, provider, or attestation claim is backed by real evidence from that environment.
