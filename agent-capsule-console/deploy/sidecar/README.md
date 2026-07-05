# TracerYX Sidecar Deployment

The sidecar deployment runs TracerYX next to the customer's agent or telemetry collector. It is the regulated-data path: the customer keeps prompts, tool payloads, telemetry, signing state, and reviewer exports in their own network.

The Kubernetes template is intentionally single-replica while the runtime uses file-backed storage. Scale-out requires the managed Postgres, Redis, and KMS/HSM target architecture in `../../../docs/TRACERYX_CLOUD_ARCHITECTURE.md`.

## Local Container

From `agent-capsule-console/`:

```bash
docker build -t traceryx-sidecar .
TRACERYX_JWT_SECRET="$(openssl rand -base64 48)" docker compose -f deploy/sidecar/docker-compose.yml up
```

The compose file binds the runtime to `127.0.0.1:3000` and persists `.traceryx-runtime` in a Docker volume so the local signing key does not rotate on every restart.

## Kubernetes Shape

`k8s-sidecar.yaml` is a sidecar pilot template with a PersistentVolumeClaim, health probes, resource limits, and a non-root security context. Replace the image, set `TRACERYX_JWT_SECRET` from a Kubernetes Secret, mount durable storage for `/app/.traceryx-runtime`, and route only internal traffic to the service unless the customer explicitly wants a reviewer-facing URL.

## Integration Honesty

- OTLP-native agents need config changes to send GenAI spans to `/api/traceryx/otel/v1/traces`.
- Non-instrumented agents need one-time wrapper or SDK work at the tool boundary.
- Native OpenAI tool-loop enforcement requires `OPENAI_API_KEY`.
- Observe-only OTLP ingest proves lineage and packet integrity, but it does not block egress. Inline enforcement requires the native tool boundary.

## Latency

The runtime records boundary decision timing in spans. Publish customer-specific p99 from a representative workload before claiming a production blocking path.
