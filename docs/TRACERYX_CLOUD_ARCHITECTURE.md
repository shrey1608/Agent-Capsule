# TracerYX Cloud Reference Architecture

This is the deployable target architecture for running TracerYX across AWS, GCP, Azure, or a private Kubernetes environment. It separates what the current repo can safely deploy today from the production services required before claiming scaled hosted multi-tenant operation.

## Diagram 1 — In-VPC Sidecar Pilot (what ships today)

This is the recommended pilot topology and the picture to show a security reviewer first. The trust boundary is the point: **everything except the signed evidence packet stays inside the partner network**, and the packet crosses only when the partner chooses to share it. Verification happens offline against the published public key — no TracerYX servers involved.

Canonical source: [TRACERYX_SIDECAR_PILOT.mmd](TRACERYX_SIDECAR_PILOT.mmd).

```mermaid
flowchart LR
  classDef partner fill:#f7f7fb,stroke:#9ca3af,color:#111827
  classDef runtime fill:#eef2ff,stroke:#6d5dfc,color:#111827
  classDef evidence fill:#ecfdf5,stroke:#059669,color:#111827
  classDef reviewer fill:#fdf2f8,stroke:#db2777,color:#111827
  classDef stays fill:#fffbeb,stroke:#d97706,color:#111827
  classDef blocked fill:#fef2f2,stroke:#dc2626,color:#111827

  subgraph VPC["PARTNER VPC — prompts, payloads, keys, and runtime data never leave this boundary"]
    direction LR
    Agent["Partner AI agent"]:::partner
    Boundary["TracerYX sidecar<br/>policy boundary: allow / redact / hash / block"]:::runtime
    Tools["Business tools<br/>CRM, payments, support"]:::partner
    Blocked["Blocked call<br/>stops here, never egresses"]:::blocked
    Store["Runtime data + Ed25519 signing key<br/>partner-owned volume"]:::stays
    Packet["Signed evidence packet<br/>SHA-256 canonical hash + hash chain"]:::evidence

    Agent -->|"every tool call"| Boundary
    Boundary -->|"allowed / redacted / hashed"| Tools
    Boundary -->|"policy violation"| Blocked
    Boundary -->|"decision + spans + lineage"| Store
    Store --> Packet
  end

  Reviewer["External security reviewer"]:::reviewer
  Verifier["Offline verifier<br/>CLI or static HTML — no vendor servers"]:::reviewer

  Packet -->|"one file, shared by partner choice<br/>no dashboard access required"| Reviewer
  Reviewer --> Verifier
  Verifier -->|"signature + chain verified locally"| Reviewer
```

## Diagram 2 — Boundary Decision and Evidence Lifecycle

The core mechanic on every tool call, from classification through offline verification.

Canonical source: [TRACERYX_EVIDENCE_FLOW.mmd](TRACERYX_EVIDENCE_FLOW.mmd).

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant B as TracerYX boundary
  participant T as Tool / destination
  participant P as Packet builder
  participant R as Reviewer (offline verifier)

  A->>B: tool call (name, payload, destination)
  B->>B: classify data classes (PII / secret / payment / internal)
  B->>B: evaluate policy (allowlist, ceilings, injection screen, egress rules)
  alt allowed
    B->>T: forward call unchanged
  else redact / hash
    B->>T: forward transformed payload only
  else blocked
    B-->>A: containment result — call never egresses
  end
  B->>P: decision + OTel spans + lineage edge
  P->>P: canonical JSON → SHA-256 → Ed25519 sign → append to org hash chain
  P-->>R: one packet file + published public key
  R->>R: verify signature + chain link locally — no trust in the vendor required
```

## Diagram 3 — Hosted Control-Plane Target Architecture

The scaled hosted multi-tenant topology. This is the **target**, not the current deployable — the gap boxes and the flaw table below are the honest delta. Canonical source: [TRACERYX_CLOUD_ARCHITECTURE.mmd](TRACERYX_CLOUD_ARCHITECTURE.mmd), rendered SVG: [TRACERYX_CLOUD_ARCHITECTURE.svg](TRACERYX_CLOUD_ARCHITECTURE.svg).

```mermaid
flowchart LR
  classDef partner fill:#f7f7fb,stroke:#9ca3af,color:#111827
  classDef runtime fill:#eef2ff,stroke:#6d5dfc,color:#111827
  classDef data fill:#ecfdf5,stroke:#059669,color:#111827
  classDef security fill:#fff7ed,stroke:#ea580c,color:#111827
  classDef ops fill:#eff6ff,stroke:#2563eb,color:#111827
  classDef reviewer fill:#fdf2f8,stroke:#db2777,color:#111827
  classDef gap fill:#fef2f2,stroke:#dc2626,color:#111827

  subgraph P["Partner network, VPC, or private cloud"]
    Agent["AI agent runtime<br/>OpenAI, LangChain, custom, or hosted agent"]:::partner
    Tools["Business tools<br/>CRM, DMS, phone, payments, scheduling"]:::partner
    Collector["Existing telemetry collector<br/>OpenTelemetry or JSON logs"]:::partner
    Reviewer["Partner reviewers<br/>founder, CISO, security, procurement"]:::reviewer
  end

  subgraph R["TracerYX runtime plane - same container image on AWS, GCP, Azure, or private Kubernetes"]
    Ingress["Private ingress or API gateway<br/>TLS, WAF, auth, network allowlist"]:::security
    Console["Runtime console and API<br/>Next.js standalone containers"]:::runtime
    Boundary["Inline boundary adapter<br/>allow, redact, hash, block"]:::runtime
    Otlp["OTLP/JSON ingest<br/>/api/traceryx/otel/v1/traces"]:::runtime
    PacketWorker["Evidence and reviewer workers<br/>packet build, exports, webhooks"]:::runtime
    Verify["Public verification endpoints<br/>packet id, public key, offline verifier"]:::reviewer
  end

  subgraph D["Required production data and control services"]
    Db[("Managed Postgres<br/>tenants, users, runs, policy, reviewer state")]:::data
    ObjectStore[("Object storage<br/>signed packets, offline bundles, immutable exports")]:::data
    Redis[("Distributed cache<br/>rate limits, idempotency, sessions")]:::data
    Queue[("Durable queue<br/>packet jobs, reviewer exports, retries")]:::data
    Kms["KMS or HSM<br/>per-tenant signing keys, rotation, audit"]:::security
    Secrets["Secret manager<br/>JWT secret, provider keys, OTLP headers"]:::security
    Audit["Append-only audit sink<br/>SIEM, WORM bucket, or ledger"]:::security
    OTelOut["Observability pipeline<br/>logs, metrics, traces, alerts"]:::ops
  end

  subgraph C["Cloud-provider substitutions"]
    AWS["AWS<br/>EKS/ECS, ALB/WAF, RDS/Aurora, S3, KMS, ElastiCache, SQS"]:::ops
    GCP["GCP<br/>GKE/Cloud Run, Load Balancing/Armor, Cloud SQL/AlloyDB, GCS, Cloud KMS, Memorystore, Pub/Sub"]:::ops
    Azure["Azure<br/>AKS/Container Apps, App Gateway/WAF, Azure PostgreSQL, Blob, Key Vault/HSM, Azure Cache, Service Bus"]:::ops
  end

  Agent -->|"inline tool call"| Boundary
  Boundary -->|"approved call only"| Tools
  Boundary -->|"decision and span"| Console
  Collector -->|"OTLP/JSON spans"| Ingress
  Agent -->|"direct OTLP when no collector"| Ingress
  Reviewer -->|"review link or verify URL"| Ingress
  Ingress --> Console
  Ingress --> Otlp
  Console --> Boundary
  Otlp --> Console
  Console --> PacketWorker
  Console --> Verify
  PacketWorker --> Verify

  Console <--> Db
  PacketWorker <--> Db
  Console <--> Redis
  PacketWorker <--> Queue
  PacketWorker --> ObjectStore
  Console --> ObjectStore
  Console --> Kms
  PacketWorker --> Kms
  Console --> Secrets
  Console --> Audit
  Boundary --> Audit
  Otlp --> OTelOut
  Console --> OTelOut
  PacketWorker --> OTelOut

  R -.-> AWS
  R -.-> GCP
  R -.-> Azure

  subgraph G["Current repo limitations to remove before hosted multi-tenant scale"]
    FileStore["Current file-backed JSON store<br/>single replica only"]:::gap
    LocalRateLimit["Current in-memory rate limit<br/>per process only"]:::gap
    LocalKey["Current instance-level signing key<br/>stored with runtime data"]:::gap
  end

  FileStore -.-> Db
  LocalRateLimit -.-> Redis
  LocalKey -.-> Kms
```

## Deployable Modes

| Mode | Current repo support | Deploy target | Claim allowed |
| --- | --- | --- | --- |
| Local demo | Yes | `npm run dev` or standalone container with local fallback | Product flow and packet mechanics only |
| In-VPC sidecar | Yes | One TracerYX container, internal service, durable volume, partner-owned network | Real pilot data can stay in partner environment |
| Cloud Kubernetes sidecar | Yes, with partner hardening | EKS, GKE, AKS, or private Kubernetes, one replica while file-backed store remains | Single-tenant or single-pilot runtime, not hosted scale |
| Hosted multi-tenant control plane | Target architecture only | Stateless containers plus managed Postgres, Redis, object store, queue, KMS, audit, and observability | Do not claim until the blockers below are implemented and tested |

## Cloud Provider Mapping

Use the same OCI image and runtime contract everywhere. Swap only managed services and ingress primitives.

| Capability | AWS | GCP | Azure | Contract TracerYX expects |
| --- | --- | --- | --- | --- |
| Container runtime | EKS, ECS, Fargate | GKE, Cloud Run | AKS, Container Apps | OCI image, private networking, health checks |
| Private ingress | ALB/NLB, API Gateway, PrivateLink, WAF | Cloud Load Balancing, API Gateway, Private Service Connect, Cloud Armor | Application Gateway, API Management, Private Link, WAF | TLS termination, allowlists, auth forwarding |
| Relational state | RDS/Aurora PostgreSQL | Cloud SQL PostgreSQL or AlloyDB | Azure Database for PostgreSQL | tenant-scoped transactions and migrations |
| Distributed cache | ElastiCache Redis | Memorystore Redis | Azure Cache for Redis | rate limits, idempotency, short-lived sessions |
| Object storage | S3 | Cloud Storage | Blob Storage | packet exports and offline bundles |
| Queue | SQS or EventBridge | Pub/Sub or Cloud Tasks | Service Bus or Event Grid | durable retries for packet and reviewer jobs |
| Signing keys | KMS or CloudHSM | Cloud KMS or Cloud HSM | Key Vault or Managed HSM | per-tenant signing, rotation, audit trail |
| Secrets | Secrets Manager or SSM | Secret Manager | Key Vault | provider keys, JWT secret, OTLP headers |
| Observability | CloudWatch, X-Ray, OpenTelemetry collector | Cloud Logging, Cloud Trace, Managed Service for Prometheus | Azure Monitor, Application Insights | logs, metrics, traces, alert routing |

## Request Flows

### Inline Enforcement

1. Partner agent calls a tool through the TracerYX boundary adapter.
2. The boundary evaluates allowlist, data class, action ceiling, and prompt-injection policy.
3. Allowed calls continue to the partner tool; redacted or hashed calls are transformed before egress; blocked calls stop before egress.
4. TracerYX records the boundary decision, lineage span, and control mapping.
5. The runtime signs an evidence packet and appends it to the tenant hash chain.

### OTLP Observe-Only Ingest

1. Partner agent or collector posts OTLP/JSON spans to `/api/traceryx/otel/v1/traces`.
2. TracerYX derives runs, destinations, data classes, and tool events from spans.
3. TracerYX signs the evidence packet and exposes review and verification surfaces.
4. This path proves what happened after the fact. It does not block unsafe actions unless the partner also routes tool calls through the inline boundary.

### Reviewer Packet

1. Reviewer link is created only after the launch checklist has at least one allowed run, one containment run, signed evidence, and no unresolved required objections.
2. External reviewer inspects safe packet evidence, public verification, rubrics, and human-only gaps.
3. Reviewer approval or objection is stored against the tenant and included in the reviewer packet.
4. Resolved objections become part of the improvement ledger.

## Current Architecture Flaws

These are real blockers in the current implementation. They are acceptable for local demo and single-tenant sidecar pilots, but they are not acceptable for a scaled hosted control plane.

| Finding | Evidence in repo | Risk | Production fix |
| --- | --- | --- | --- |
| File-backed runtime data | `lib/traceryx/store.ts` writes `.traceryx-runtime/<namespace>/data.json` | One replica only; no schema migrations; weak backup/restore; cannot safely autoscale | Managed PostgreSQL adapter, migrations, tenant isolation tests, backup and restore runbooks |
| File lock plus single writer | `store.ts` uses a lock directory and process-local queue | Cross-pod lock semantics depend on the volume; high write latency under concurrency | Database transactions and optimistic concurrency |
| Instance-level signing key | `initialData()` stores one Ed25519 private key in runtime data | No per-tenant key isolation, HSM boundary, rotation, or key-use audit | KMS/HSM-backed per-tenant signing keys and rotation policy |
| In-memory rate limiting | `lib/traceryx/rate-limit.ts` stores counters in a process `Map` | Limits reset on restart and do not work across replicas | Redis-backed distributed limiter with tests |
| Kubernetes manifest is pilot-grade | `deploy/sidecar/k8s-sidecar.yaml` has one replica and an internal service | No HPA, PDB, network policy, private ingress, TLS, or cloud-native secret controller | Helm chart with provider overlays, network policies, private ingress, and sealed/external secrets |
| Local auth store | users and password hashes live in runtime data | No SSO, SCIM, enterprise RBAC, account recovery, or centralized audit | OIDC/SAML SSO, RBAC, admin audit log, service accounts |
| Synchronous packet work | API routes build packets inline | Heavy packet exports or reviewers can increase request latency | Durable queue plus worker deployment |
| Retention is manual | no enforced retention/deletion workflow in runtime store | Regulated pilots need deletion, hold, and evidence-retention proof | Retention scheduler, legal-hold model, object lifecycle policy, deletion audit |
| Hosted isolation is not proven | current tests cover API scoping in local store only | Insufficient evidence for production multi-tenant claims | Cross-tenant integration tests against the production database/cache/object store stack |

## Production Readiness Gates

Do not deploy TracerYX as a hosted regulated multi-tenant service until these are complete:

1. Replace file-backed state with managed PostgreSQL and migrations.
2. Replace in-memory rate limits with distributed Redis limits.
3. Move signing into KMS/HSM with per-tenant keys and rotation.
4. Store packet exports in object storage with lifecycle, encryption, and access logs.
5. Add a durable queue and worker for packet/reviewer jobs.
6. Add OIDC/SAML SSO, RBAC, service accounts, and admin audit events.
7. Add network policy, private ingress, WAF, TLS, resource limits, probes, HPA, PDB, and backup/restore runbooks.
8. Run cross-tenant isolation tests against the deployed cloud stack.
9. Run latency tests in the partner environment before publishing p95 or p99 numbers.
10. Complete DPA, BAA, subprocessors, retention, and incident-response review for regulated pilots.

## Deployment Recommendation

For Start or YC pilots, use the in-VPC sidecar first. It is the cleanest path because the partner keeps prompts, customer data, tool payloads, signing state, and packet exports in their own network while TracerYX proves the runtime flow. Use hosted deployment only for non-regulated reviewer workflows until the production readiness gates above are done.
