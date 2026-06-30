# Agent Capsule Standards Hub

Use this hub when evaluating Agent Capsule from source. It maps the real-agent review path, SDK adoption path, customer evidence artifacts, and AgentTrust-style standards alignment without turning examples into customer evidence or claiming third-party certification.

## Start Here

| Reader | Goal | Start with |
| --- | --- | --- |
| Founder or customer engineer | Run one real local agent and return safe evidence | [../EVALUATOR_QUICKSTART.md](../EVALUATOR_QUICKSTART.md) |
| Operator sending a pilot | Prepare a sendable packet and avoid leaking tokens or traces | [../CUSTOMER_PILOT_HANDOFF.md](../CUSTOMER_PILOT_HANDOFF.md), [../OPERATOR_SEND_GUIDE.md](../OPERATOR_SEND_GUIDE.md) |
| Developer integrating the SDK | Wrap model calls, tool calls, retrieval, and HTTP egress | [real-agent-integration.md](real-agent-integration.md) |
| Security or procurement reviewer | Verify received evidence and inspect non-claims | [customer-verification-bundle.md](customer-verification-bundle.md), [enterprise-trust-record.md](enterprise-trust-record.md) |
| Open-source contributor | Understand contribution, security, support, and release expectations | [../CONTRIBUTING.md](../CONTRIBUTING.md), [../SECURITY.md](../SECURITY.md), [../SUPPORT.md](../SUPPORT.md) |

## TracerYX Product Path

The current product path is documented in:

- [REPO_STRUCTURE.md](REPO_STRUCTURE.md)
- [TRACERYX_PACKET_SPEC.md](TRACERYX_PACKET_SPEC.md)
- [TRACERYX_THREAT_MODEL.md](TRACERYX_THREAT_MODEL.md)
- [SIDECAR_DEPLOYMENT.md](SIDECAR_DEPLOYMENT.md)
- [PILOT_ONBOARDING.md](PILOT_ONBOARDING.md)
- [SECURITY_REVIEW_PACKET.md](SECURITY_REVIEW_PACKET.md)
- [PILOT_BAA_TEMPLATE.md](PILOT_BAA_TEMPLATE.md)
- [PILOT_ACCEPTANCE_PLAYBOOK.md](PILOT_ACCEPTANCE_PLAYBOOK.md)

## Real-Agent Review Path

Customer evidence must come from a real instrumented agent command. The normal path is:

```bash
bash scripts/customer-pilot-doctor.sh -- <real-agent-command>
bash scripts/start-local-review.sh -- <real-agent-command>
```

The doctor validates the command shape, executable path, local app files, package scripts, and real-agent handoff policy without running the agent. The launcher repeats the doctor checks, records the agent into a fresh review-session trace store, starts the loopback-only local review service, and prints a private local review link only after a useful model or tool span exists.

Bundled examples are for maintainer smoke tests only and are not customer evidence. Keep example commands out of customer handoff packets.

## SDK And Runtime Map

Agent Capsule keeps the SDK surface source-installable and conformance-tested across:

- Python: [../sdk-python/README.md](../sdk-python/README.md)
- TypeScript: [../sdk-typescript/README.md](../sdk-typescript/README.md)
- Go: [../sdk-go/README.md](../sdk-go/README.md)
- Java: [../sdk-java/README.md](../sdk-java/README.md)
- Rust: [../sdk-rust/README.md](../sdk-rust/README.md)

The shared evidence model records safe trace metadata, policy decisions, destination metadata, observed data classes, content hashes, redaction markers, and replay/conformance outputs. It does not upload plaintext prompts, documents, model outputs, tool payload bodies, secrets, or private keys to Agent Capsule.

## Evidence Artifacts

The real-agent review path can produce:

- Evidence package JSON with safe trace metadata and policy response.
- Policy patch artifact and CI command.
- Customer report with plaintext-exclusion statement.
- TRACE-style claim JWT for the safe trace.
- MCP/gateway-style policy claim JWT for software-local tool egress controls.
- Enterprise trust record that binds real-agent identity, run/session ids, artifact hashes, manifest/build proof when present, JWT posture, and external assurance evidence when attached.
- Customer return zip plus `.sha256` sidecar for what the evaluator should send back.
- Enterprise buyer packet for procurement review when strict release evidence is available.

Reviewer-safe verification starts with:

```bash
python3 scripts/trust-record-conformance.py .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json
python3 scripts/verify-enterprise-buyer-packet.py <buyer-packet.zip> --require-public-signature
```

## AgentTrust-Style Alignment

Agent Capsule tracks the public AgentTrust GitHub surface as a baseline for buyer comparisons:

- Agent Manifest style build/deployment artifact binding.
- TRACE-style runtime evidence, module readiness, and claim binding.
- cMCP/gateway-style software-local tool policy controls.
- Integrations packet structure for standards review.
- Public docs, examples, governance, and ecosystem positioning.

Run the comparison gates before enterprise sends:

```bash
python3 scripts/agentrust-parity-audit.py
python3 scripts/agentrust-capability-matrix.py --verify-public-baseline --markdown agentrust-capability-matrix.md
python3 scripts/create-external-assurance-evidence.py --verify .agent-capsule/external-assurance.json
```

`--verify-public-baseline` checks the live public `agentrust-io` GitHub organization and records whether the local comparison baseline is current.

## Claims And Non-Claims

Agent Capsule claims local, signed, plaintext-excluding evidence for real-agent review when the verification commands pass. It does not claim third-party AgentTrust acceptance, TRACE certification, cMCP certification, SLSA attestation, SBOM/AIBOM/CBOM certification, transparency anchoring, hardware-backed TEE attestation, hosted confidential computing, or production authorization unless independent evidence is attached and hash-bound through `agent_capsule.external_assurance_evidence.v1`.

Founder/customer market-readiness claims require returned real-agent evidence from 25 distinct qualified evaluators. Internal simulations, reused sessions, bundled examples, or unverified feedback forms do not satisfy that gate.

## Release Gates

Use these gates before sending packets or claiming readiness:

```bash
python3 scripts/release-readiness-audit.py
bash scripts/client-readiness-check.sh -- <real-agent-command>
bash scripts/enterprise-readiness-check.sh -- <real-agent-command>
```

For founder cohorts, use the batch tools in [../FOUNDER_EVALUATION.md](../FOUNDER_EVALUATION.md) and require verified returned artifacts before treating feedback as market evidence.
