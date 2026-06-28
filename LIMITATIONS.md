# Limitations And Threat Model

Agent Capsule is local-first evidence tooling for evaluating real AI agents before release. This document states what the current open-source release proves, what it does not prove, and what enterprise reviewers should ask for before treating a pilot as production-ready.

## Current Assurance Scope

The normal customer path can prove:

- A real local agent command was run through Agent Capsule instrumentation.
- The run produced a new model/tool trace with destination metadata and observed data classes.
- Raw prompts, documents, tool payload bodies, model outputs, secrets, and user identifiers were excluded from browser-visible safe metadata and customer-safe packets.
- A policy response was selected and written as a hash-verified policy patch artifact.
- The evidence package, policy patch, customer report, TRACE-style claim JWT, gateway-style claim JWT, and enterprise trust record came from the same review session.
- A configured signed Agent Manifest can be bound into the evidence package and trust record.
- The local reviewer console used a short-lived localhost bearer JWT with a session-binding claim.

This is suitable for founder/customer evaluation, procurement review of share-safe artifacts, and enterprise pilot due diligence. It is not, by itself, a hosted production security certification.

## Explicit Non-Claims

Agent Capsule does not claim any of the following unless independent evidence is attached and hash-bound into the enterprise trust record:

- Third-party AgentTrust acceptance.
- External TRACE conformance certification.
- External cMCP gateway certification.
- Hardware-backed TEE or confidential-computing attestation.
- External SLSA attestation, SBOM/AIBOM/CBOM certification, or SCITT transparency anchoring for a deployed build. The signed manifest can bind supplied SBOM, AIBOM, CBOM, SLSA provenance, and transparency-anchor artifacts by hash, but that binding is not an independent external certification.
- Hosted workload identity, tenant isolation, SSO/RBAC, or production authorization.
- SOC 2, ISO 27001, HIPAA, PCI, FedRAMP, or other compliance certification.
- Complete prompt-injection prevention, model safety, or model-output correctness.
- Complete discovery of data movement outside instrumented model/tool spans.

The repository includes AgentTrust-style compatibility artifacts and readiness maps, but those are internal alignment evidence. They are not a substitute for third-party conformance results.

## Threat Model

Agent Capsule assumes:

- The evaluator runs the local review service on their own machine or a trusted developer workstation.
- The private review link and bearer JWT are kept private.
- The agent command is instrumented with an Agent Capsule SDK wrapper.
- The operating system, local filesystem, Python/Node runtime, and shell environment are not already compromised.
- The application does not deliberately bypass the SDK wrappers for sensitive model/tool calls.

Agent Capsule protects against accidental exposure of plaintext payloads through the browser console, public docs, CI logs, and customer-safe packets. It does not protect against a malicious local user, a compromised workstation, uninstrumented network calls, exfiltration by the agent application itself, or a local review service intentionally exposed beyond loopback.

## Local Review Service Boundary

The local review service is developer-machine tooling. Keep it bound to `127.0.0.1`, do not expose it through a tunnel or public interface, and treat private review links, JWTs, bearer tokens, raw session tokens, and trust-record signing secrets as secrets.

Raw session-token compatibility mode is diagnostic-only and is disabled by default. Customer proof artifacts require server-verified JWT access.

## Founder-Readiness Claim

The product can be sent for real founder/customer evaluation now, but do not claim founder-validated readiness until the strict feedback gate passes:

- 25-30 returned external reviews.
- At least 25 distinct verified review-session IDs.
- At least 20 unique companies.
- Same-session evidence package, policy patch, customer report, TRACE claim, gateway claim, and enterprise trust record hashes.
- No counted review used the bundled source-checkout example, demo, mock, sample, fixture, placeholder command, or copied artifacts from another session.

Use `scripts/founder-feedback-summary.py` and the generated receipts to prove that claim.

## Enterprise Pilot Requirements

For large-enterprise, cloud, hardware, or OEM review, provide the enterprise buyer packet and readiness report rather than raw local session directories. The packet should include only share-safe artifacts, hash sidecars, readiness receipts, the AgentTrust-style capability matrix, and explicit non-claim guardrails.

Before claiming enterprise-pilot readiness for a deployed product, attach the relevant external evidence:

- Signed Agent Manifest with supply-chain, model, prompt, tool, retrieval/RAG, memory, delegation, HITL, destination, secret-name, and usage-meter inventory.
- External TRACE or cMCP conformance evidence if those claims are needed.
- Hardware or confidential-computing attestation if a hardware-backed claim is needed.
- Hosted workload identity and tenant-isolation evidence for cloud deployment.
- Release CI and policy enforcement evidence for the exact build being reviewed.

## Data Handling Rules

Do not send:

- Private review links, review access JWTs, bearer tokens, raw session tokens, or signing secrets.
- Raw `.agent-capsule` review-session directories.
- Encrypted payload sidecars unless there is a separate approved private process.
- Raw prompts, documents, model outputs, tool payload bodies, secrets, private keys, local service logs, or internal screenshots with customer data.

Send only:

- Generated customer-safe evidence packages and `.sha256` sidecars.
- Policy patches and `.sha256` sidecars.
- Customer reports.
- TRACE claim JWTs and gateway claim JWTs with sidecars. These are verifier claim artifacts, not review access tokens, and they do not grant console access.
- Enterprise trust records and readiness reports.
- Verified buyer packets or reviewer return zips.

## Example Path Boundary

The bundled source-checkout example is developer validation only. It is useful for testing the installation and CI gates, but it is not customer evidence and must not be counted in founder, buyer, or enterprise readiness claims.
