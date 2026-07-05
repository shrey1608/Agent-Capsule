# TracerYX

**Prove what AI agents do without exposing the data.**

TracerYX is a runtime trust plane for AI agents. It sits at the agent's tool and telemetry boundary, enforces policy in real time where integrated inline, and turns each run into an Ed25519-signed, hash-chained evidence packet that security reviewers can verify offline.

## What It Ships

- Runtime workspace under `/runtime` for signup, runs, evidence packets, reviewer links, and trust status.
- Native boundary decisions for allow, redact, hash, and block.
- OTLP/JSON ingest at `POST /api/traceryx/otel/v1/traces` for partner agents that already emit telemetry.
- Ed25519-signed evidence packets with canonical hashes and hash-chain links.
- TRACE-compatible trust-record projection inside the signed packet body.
- Public packet verification page and static offline verifier.
- Node CLI verifier: `agent-capsule-console/bin/traceryx-verify.mjs`.
- Sidecar deployment assets for Docker Compose and Kubernetes.

## Quickstart

```bash
cd agent-capsule-console
npm ci
TRACERYX_ALLOW_LOCAL_AGENT=1 \
TRACERYX_RUNTIME_DATA_NAMESPACE=local-demo \
TRACERYX_JWT_SECRET=local-runtime-secret \
npm run dev -- --port 3021
```

Open `http://127.0.0.1:3021/runtime/signup`, create a workspace, run a protected scenario, inspect the lineage graph and egress ledger, then download the signed packet.

Verify a downloaded packet offline:

```bash
cd agent-capsule-console
npm run verify:packet -- packet.json --public-key public-key.pem --json
```

Provider-backed native runs require `OPENAI_API_KEY`. Do not enable `TRACERYX_ALLOW_LOCAL_AGENT` for hosted or regulated pilots.

## Pilot Partner Setup

For a design partner, start with [docs/PILOT_PARTNER_SETUP.md](docs/PILOT_PARTNER_SETUP.md). It covers:

- partner intake checklist
- sidecar deployment
- OTLP/JSON ingest
- inline boundary integration
- minimum telemetry attributes
- offline verification
- reviewer-link workflow
- cloud-neutral reference architecture
- local demo, in-VPC sidecar, and future hosted deployment strategy

The recommended real-pilot path is:

```text
Partner agent or telemetry collector -> TracerYX sidecar -> signed packet and reviewer workflow
```

## Deployment Strategy

Use the same TracerYX container everywhere and make only the deployment wrapper cloud-specific.

| Stage | Deployment | Use for |
| --- | --- | --- |
| Local demo | `npm run dev` with explicit local fallback | Product walkthrough and packet mechanics |
| Pilot sidecar | Docker Compose or Kubernetes inside the partner network | Real pilot data and regulated workflows |
| Scaled deployment | EKS, GKE, AKS, ECS, Cloud Run, or Container Apps with managed storage and secrets | Production pilots after database, retention, rate-limit, and key-management boundaries are complete |

For most pilot partners, start with the in-VPC sidecar. Keep prompts, customer payloads, signing state, and packet exports inside the partner environment.

## Documentation

| Document | What it answers |
| --- | --- |
| [Pilot partner setup](docs/PILOT_PARTNER_SETUP.md) | End-to-end partner setup, agent connections, and deployment strategy |
| [Cloud reference architecture](docs/TRACERYX_CLOUD_ARCHITECTURE.md) | AWS/GCP/Azure deployable target, architecture diagram, and current blockers |
| [Pilot onboarding](docs/PILOT_ONBOARDING.md) | OTLP ingest, inline enforcement, API keys, and offline verification |
| [Sidecar deployment](docs/SIDECAR_DEPLOYMENT.md) | Docker, Compose, Kubernetes, and latency measurement |
| [Evidence packet spec](docs/TRACERYX_PACKET_SPEC.md) | Signed packet format and verification rules |
| [Threat model](docs/TRACERYX_THREAT_MODEL.md) | Honest scope, software attestation limits, and TEE roadmap |
| [Security review packet](docs/SECURITY_REVIEW_PACKET.md) | Data flow, isolation, stored data, and subprocessors |
| [Pilot acceptance playbook](docs/PILOT_ACCEPTANCE_PLAYBOOK.md) | 90-day paid pilot operating plan |
| [BAA starting template](docs/PILOT_BAA_TEMPLATE.md) | Counsel-review-required baseline for regulated pilots |
| [Latency report](docs/LATENCY_REPORT.json) | Local deterministic boundary latency reference |
| [Limitations](LIMITATIONS.md) | Explicit non-claims |

## What TracerYX Does Not Claim

TracerYX packets are tamper-evident software evidence, not tamper-proof hardware attestation. A privileged host process can still lie to software. Hardware-backed TEE attestation and attestation-gated key release are roadmap items until real verifier evidence exists.

TracerYX does not currently claim SOC 2 Type II, third-party TRACE certification, external cMCP certification, hosted confidential computing, or production multi-tenant isolation for regulated data. See [LIMITATIONS.md](LIMITATIONS.md) and [docs/TRACERYX_THREAT_MODEL.md](docs/TRACERYX_THREAT_MODEL.md).

## Build And Test

Run the full slim release gate:

```bash
bash ci/check-traceryx.sh
```

The gate runs ESLint, a production standalone build, explicit TypeScript checking, Playwright desktop/mobile runtime and API tests against the standalone server, and the TracerYX release-layout audit. Use this command before pushing.

## Repository Layout

```text
agent-capsule-console/           TracerYX Next.js runtime, APIs, verifier, tests, and sidecar assets
docs/                            Pilot, architecture, deployment, packet, threat-model, and security-review docs
scripts/traceryx-release-audit.py Slim release audit for TracerYX-only pilot readiness
ci/check-traceryx.sh             Local/CI release gate
```
