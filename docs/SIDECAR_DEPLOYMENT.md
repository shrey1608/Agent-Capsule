# TracerYX In-VPC Sidecar

The sidecar is the product path for regulated pilots. It runs in the customer's network so prompts, tool payloads, telemetry, and signing state do not need to leave the customer environment.

For the multi-cloud target architecture and the current production blockers, see [TRACERYX_CLOUD_ARCHITECTURE.md](TRACERYX_CLOUD_ARCHITECTURE.md).

## Deployment Artifacts

- Dockerfile: `agent-capsule-console/Dockerfile`
- Compose template: `agent-capsule-console/deploy/sidecar/docker-compose.yml`
- Kubernetes template: `agent-capsule-console/deploy/sidecar/k8s-sidecar.yaml`
- Sidecar notes: `agent-capsule-console/deploy/sidecar/README.md`
- Multi-cloud reference: `docs/TRACERYX_CLOUD_ARCHITECTURE.md`

The current sidecar template intentionally uses one replica with durable runtime storage. Do not increase replicas until the file-backed runtime store, in-memory rate limiter, and instance-level signing key are replaced with the managed Postgres, Redis, and KMS/HSM services described in the cloud reference architecture.

## Integration Paths

### OTLP-Native Agents

Configure the agent or collector to send OTLP/JSON GenAI spans to:

```text
POST /api/traceryx/otel/v1/traces
```

This path is configuration work for agents that already emit compatible spans. It produces lineage, egress, compliance, and signed packet evidence. It is observe-only unless tool execution is also routed through TracerYX.

### Inline Boundary Enforcement

Wrap tool calls through the TracerYX boundary. The boundary evaluates policy before execution and records allow, redact, hash, or block decisions. This is a one-time integration, not zero-touch instrumentation.

### Native OpenAI Tool Loop

Set `OPENAI_API_KEY` and run the protected tool loop. The default model is `gpt-5.5`; set `OPENAI_MODEL` to override it. This is useful for pilot demos and early integrations where TracerYX owns the tool registry.

## Required Runtime Settings

- `TRACERYX_JWT_SECRET`: required in production.
- `TRACERYX_ALLOW_LOCAL_AGENT=0`: keep disabled for hosted or regulated pilots.
- `TRACERYX_RUNTIME_DATA_NAMESPACE`: namespace for local file-backed evaluation.
- `OPENAI_API_KEY`: required only for native OpenAI runs.
- `OPENAI_MODEL`: optional model override; defaults to `gpt-5.5`.
- `TRACERYX_OTLP_ENDPOINT` and `TRACERYX_OTLP_HEADERS`: optional forwarding to an existing collector.

## p99 Latency

Do not claim a production blocking path until p99 enforcement latency is measured on a representative workload. The p99 latency number should be published with the pilot's security-review collateral.

For local sidecar/runtime measurement without an OpenAI key, start the runtime with the explicit local fallback and run:

```bash
cd agent-capsule-console
TRACERYX_ALLOW_LOCAL_AGENT=1 \
TRACERYX_RUNTIME_DATA_NAMESPACE=latency \
TRACERYX_JWT_SECRET=latency-runtime-secret \
npm run dev -- --port 3021

npm run measure:latency -- --url http://127.0.0.1:3021 --runs 17 --output ../docs/LATENCY_REPORT.json
```

`docs/LATENCY_REPORT.json` records request, policy-boundary, tool-boundary, and egress-boundary p50/p95/p99 values. Treat this as local deterministic sidecar evidence. A live OpenAI-backed pilot still needs its own report from the customer's representative environment.
