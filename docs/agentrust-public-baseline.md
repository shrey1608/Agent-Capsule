# AgentTrust Public Baseline

Source check date: 2026-06-28.

This checklist maps Agent Capsule against the public `agentrust-io` GitHub surface. It is an implementation guide, not a certification claim.

## Public Baseline

AgentTrust's public repos currently center on these product surfaces:

| Repo | Public baseline signal | Agent Capsule stance |
| --- | --- | --- |
| `agent-manifest` | Signed manifest binding the ten deployment-defining artifacts: prompt, policy bundle, tool schemas, model identity, RAG corpus, memory state, decision trace, A2A delegation chain, supply-chain provenance, and HITL approvals. | Covered as a signed-manifest-compatible evidence lane when explicit artifact hashes are provided. Missing artifacts stay visible as enterprise gaps. |
| `cmcp` | Confidential MCP runtime: Cedar policy bundle, per-tool-call enforcement, audit chain, TRACE-style gateway claim, TEE/provider modes including software fallback. | Covered as software-local gateway/policy evidence and gateway claim binding. External cMCP certification or hardware-backed gateway attestation requires attached verifier evidence. |
| `trace-spec` | TRACE trust record answering what ran, where, under which policy, which data/tools, and third-party verification without trusting the operator. | Covered as TRACE-style JWT plus enterprise trust record. External TRACE certification remains a non-claim unless conformance evidence is attached and hash-bound. |
| `trace-tests` | Seven conformance modules: envelope, signature, runtime, policy, tool transcript, transparency anchoring, and supply chain. | Mapped in trust-record readiness output. Passing the external suite is required before claiming TRACE conformance. |
| `integrations` | Vendor-maintained integration manifest with community/verified tiers and no self-declared verified status. | Covered by `create-agentrust-integration-packet.py` as a schema-shaped community-style submission. Verified status is never self-claimed. |

## Required Product Posture

- Do not show demo, mock, sample, or source-checkout surfaces on the customer/founder review path.
- No hosted account is required for the local review path.
- Private review links use short-lived local JWT access and are treated as secrets.
- The browser only shows safe metadata; raw prompts, documents, tool payloads, model outputs, private keys, and local logs are not sendable.
- Founder/customer evidence is countable only when returned artifacts bind to a real-agent review session.
- Enterprise buyer claims must separate covered software-local evidence from external certification gaps.

## Current Differentiators To Preserve

- Local-first review flow that does not require a hosted login before a founder can test their real agent.
- Side-panel SaaS console that opens into review work, not a marketing or canned workspace.
- Strict command builder that rejects obvious non-customer command markers before launch.
- Customer-safe return zip plus `.sha256` sidecar as the primary sendable artifact.
- Batch founder loop requiring 25-30 named reviewers, distinct companies, verified same-session artifacts, strict scoring, and resolved repeated-feedback receipts before any readiness claim.
- Multi-language SDK path for Python, TypeScript, Go, Java, and Rust real-agent instrumentation.

## Next Implementation Gaps

1. Add an enterprise buyer gate that can optionally require packet-local Ed25519 public-key verification for all buyer packets, not only HMAC-local inspection.
2. Add direct external TRACE test import support so a passed `trace-tests` result can be attached as `agent_capsule.external_assurance_evidence.v1`.
3. Add direct cMCP certification evidence import with provider, issued-at time, hash, and explicit scope.
4. Expand signed manifest generation UX so prompt/tool/model/retrieval/memory/HITL/A2A/supply-chain artifact gaps are shown in the console before buyer packet export.
5. Keep the public-baseline verifier current by failing enterprise send readiness when the AgentTrust repo baseline changes and the local matrix has not been refreshed.
