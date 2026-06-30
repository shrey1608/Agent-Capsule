# TracerYX Local Sidecar Latency Report

Measured at: `2026-06-30T22:35:11.613Z`

Environment:

- Runtime URL: `http://127.0.0.1:3021`
- Scenario: `claims-refund`
- Execution mode: `local-deterministic-loop`
- Warmup runs: `3`
- Measured runs: `17`
- Provider packet excluded: `true`

This report measures the local deterministic sidecar/runtime boundary path. It does not replace the live OpenAI proof packet or a customer-environment production latency report.

## Results

| Surface | Count | p50 | p95 | p99 | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Full API request | 17 | 113.352 ms | 152.171 ms | 152.171 ms | 152.171 ms |
| Policy boundary span | 68 | 0 ms | 0 ms | 1 ms | 1 ms |
| Tool boundary span | 68 | 0 ms | 0 ms | 1 ms | 1 ms |
| Egress boundary span | 68 | 0 ms | 0 ms | 1 ms | 1 ms |

The JSON source of truth is `docs/LATENCY_REPORT.json`.

## Reproduce

```bash
cd agent-capsule-console
TRACERYX_ALLOW_LOCAL_AGENT=1 \
TRACERYX_RUNTIME_DATA_NAMESPACE=latency \
TRACERYX_JWT_SECRET=latency-runtime-secret \
npm run dev -- --port 3021

npm run measure:latency -- --url http://127.0.0.1:3021 --runs 17 --warmup 3 --output ../docs/LATENCY_REPORT.json
```
