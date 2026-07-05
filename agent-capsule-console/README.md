# TracerYX Runtime

TracerYX is the signed evidence and enforcement runtime for AI agent tool boundaries. The dashboard is intentionally a thin viewer; the deliverable is the offline-verifiable evidence packet.

## What It Ships

- Authenticated runtime workspace under `/runtime`.
- Inline allow/redact/hash/block enforcement for native tool calls.
- OTLP/JSON ingest for external agent telemetry.
- Ed25519-signed, hash-chained evidence packets.
- TRACE-compatible trust-record projection inside the signed packet body.
- Static offline verifier and Node CLI verifier.
- Public verification page and public-key endpoint.
- Sidecar Docker, Compose, and Kubernetes templates.

## Run Locally

Requires Node.js 20.9 or newer.

```bash
npm ci
TRACERYX_ALLOW_LOCAL_AGENT=1 \
TRACERYX_RUNTIME_DATA_NAMESPACE=manual \
TRACERYX_JWT_SECRET=local-runtime-secret \
npm run dev -- --port 3021
```

Open `http://127.0.0.1:3021/runtime/signup`, create a workspace, run a protected agent, inspect the lineage and evidence views, download a packet, and verify it.

Provider-backed runs require `OPENAI_API_KEY`. The default model is `gpt-5.5`; set `OPENAI_MODEL` to override it. Without that key, local verification requires the explicit `TRACERYX_ALLOW_LOCAL_AGENT=1` fallback.

## Verify A Packet Offline

Download an evidence packet from the dashboard and a public key from `/api/traceryx/trust/public-key`.

```bash
npm run verify:packet -- packet.json --public-key public-key.pem --json
```

You can also open `public/traceryx-offline-verifier.html` directly in a browser and paste the packet plus public key.

## Measure Boundary Latency

Start the runtime with `TRACERYX_ALLOW_LOCAL_AGENT=1`, then measure the local sidecar boundary path:

```bash
npm run measure:latency -- --url http://127.0.0.1:3021 --runs 17 --output ../docs/LATENCY_REPORT.json
```

This measures deterministic policy/tool/egress boundary spans. It does not replace the live OpenAI proof packet.

## OTLP Ingest

Create an org API key from `/api/traceryx/api-keys`, then post OTLP/JSON GenAI spans:

```bash
curl -sS -X POST "$TRACERYX_URL/api/traceryx/otel/v1/traces" \
  -H "authorization: Bearer $TRACERYX_API_KEY" \
  -H "content-type: application/json" \
  -d @sample-otlp-genai-run.json
```

The route derives a run, signs a packet, and returns both objects. OTLP ingest is observe-only unless the customer's tool execution is also routed through the TracerYX boundary.

## Sidecar Deployment

Build and run from this directory:

```bash
docker build -t traceryx-sidecar .
TRACERYX_JWT_SECRET="$(openssl rand -base64 48)" docker compose -f deploy/sidecar/docker-compose.yml up
```

Sidecar docs and Kubernetes templates live in `deploy/sidecar/`. Regulated pilots should use this in-VPC path and keep hosted multi-tenant data out of scope unless a managed database boundary, tenant isolation tests, legal terms, and retention controls are in place.

## Documentation

- `../docs/TRACERYX_PACKET_SPEC.md`
- `../docs/TRACERYX_THREAT_MODEL.md`
- `../docs/SIDECAR_DEPLOYMENT.md`
- `../docs/PILOT_ONBOARDING.md`
- `../docs/SECURITY_REVIEW_PACKET.md`

## Build And Test

Local development loop:

```bash
npm run lint
npx tsc --noEmit
npm run build
npx playwright install chromium
npm run test:ui
```

Before pushing from the repository root, run `bash ci/check-traceryx.sh` so Playwright verifies the standalone production server path.
