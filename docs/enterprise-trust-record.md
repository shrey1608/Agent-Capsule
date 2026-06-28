# Enterprise Trust Record

The enterprise trust record is Agent Capsule's verifier-facing artifact for founder, customer engineer, and security review.

It is designed to cover the same buying question as AgentTrust-style manifest and TRACE artifacts: what ran, under which policy, what data classes moved, which destinations were involved, which evidence files were generated, and whether the proof can be checked without trusting the operator.

## What It Binds

`scripts/create-enterprise-trust-record.py` signs these same-session artifacts:

- Evidence package JSON plus `.sha256`.
- Policy patch YAML plus `.sha256`.
- Customer report JSON plus `.sha256`.
- TRACE claim JWT plus `.sha256`.
- Gateway claim JWT plus `.sha256`.
- Assurance matrix profile `agent_capsule.enterprise_assurance_matrix.v1`, including fields for agent identity, trace evidence, software tool-policy enforcement, supply-chain provenance, model configuration, prompt/tool inventory, A2A delegation, HITL approval controls, workload identity, protocol gateway attestation, runtime attestation, hardware attestation, plaintext exclusion, and local JWT auth posture. External workload identity, gateway, runtime, and hardware claims are marked not configured or not claimed unless external evidence is attached.
- Run ID, trace ID, real-agent provenance, source file, entrypoint, and SDK instrumentation.
- Observed destinations, data classes, policy status, and CI command.
- Configured signed-manifest hash, validation status, signature presence, policy hash, container digest, dependency hashes, SBOM hashes, AIBOM hashes, CBOM hashes, SLSA provenance hash/level, transparency anchors by hash, prompt/tool/model inventory, retrieval/RAG corpus hashes, memory baseline hashes, delegation-chain hashes, HITL approval policy hashes, required secret names, and usage meter names when the review bridge is started with `--manifest` or `AGENT_CAPSULE_MANIFEST`.
- Local auth posture: short-lived HS256 JWT, localhost bridge scope, and browser token removal.

The record refuses bundled source-checkout/example evidence. It only signs evidence where `agent_under_test.execution_mode` is `real_agent` and `agent_under_test.evaluation_path` is `customer_real_agent`.

## Agent Manifest Artifact Coverage

Agent Capsule's manifest path intentionally maps to the AgentTrust-style artifact questions an enterprise reviewer will ask before trusting an agent run:

- `identity/runtime`: agent name, version, language, runtime version, and SDK version.
- `supply chain`: container digest, dependency hashes, SBOM artifact hashes, AIBOM artifact hashes, CBOM artifact hashes, optional SLSA provenance hash/level, and optional transparency/SCITT anchor receipt hashes.
- `prompt inventory`: prompt template hashes.
- `tool inventory`: tool definitions and schema hashes.
- `model configuration`: provider, model, and configuration hash.
- `retrieval/RAG corpus`: corpus manifest, vector-index build receipt, or source inventory hashes.
- `memory baseline`: approved memory policy, state snapshot, or memory baseline hashes.
- `A2A delegation chain`: signed delegation-chain artifact hashes when the agent delegates to other agents.
- `HITL approval policies`: human-approval runbook or approval-policy hashes.
- `policy`: policy hash and policy version.
- `network destinations`: declared destination IDs, domains, types, and risk levels.
- `required secrets`: secret names required by the run, never secret values.
- `usage meters`: declared billable or operational meters.
- `signature posture`: signature presence, algorithm, key id, and bound manifest hash.

The trust record stores this as safe metadata and counts, not raw prompts, retrieval corpus text, memory contents, delegation transcripts, approval logs, package lists, provenance contents, CBOM contents, transparency receipts, tool payloads, or secret values. SBOM/AIBOM/CBOM/SLSA/transparency fields are hash bindings to supplied artifacts; external SLSA attestation, SBOM/AIBOM/CBOM certification, SCITT transparency anchoring, hardware attestation, external TRACE certification, and external cMCP gateway attestation remain separate external assurance claims and are false unless attached through `agent_capsule.external_assurance_evidence.v1`.

## Create And Verify

The normal console path is automatic for real customer-agent runs:

1. Start a signed local review with `bash scripts/start-local-review.sh -- <real-agent-command>`. For release-style review, prefer `bash scripts/send-enterprise-pilot-review.sh ... -- <real-agent-command>` so enterprise pilot assets, the strict manifest-bound gate, and the buyer packet are produced together. When troubleshooting manually, create enterprise pilot assets first with `python3 scripts/create-enterprise-pilot-assets.py`, then set `AGENT_CAPSULE_MANIFEST` and `AGENT_CAPSULE_POLICY` to the generated manifest and policy so the trust record binds the manifest hash and declared destinations.
2. Open the printed console URL.
3. Choose the policy response in the proof step.
4. Click **Complete evidence package**.

The console asks the localhost bridge to generate and verify the evidence package, policy patch, customer report, TRACE claim JWT, gateway claim JWT, and signed enterprise trust record. The TRACE claim, gateway claim, and trust record are written under `.agent-capsule/review-sessions/<session-id>/trust-records/`.

The headless readiness path is also automatic:

```bash
bash scripts/verify-real-agent-review.sh -- python3 billing_agent.py
```

That command records a real agent run, generates the evidence package, policy patch, customer report, TRACE claim JWT, gateway claim JWT, enterprise trust record, and verifies the trust-record signature before passing. It also binds the signed manifest when `AGENT_CAPSULE_MANIFEST` is set.

Reviewer-safe conformance is available as a standalone command and does not require the private trust-record signing secret:

```bash
python3 scripts/trust-record-conformance.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json
```

The conformance runner validates the public `agent_capsule.enterprise_trust_record.v1` profile: record type/version, sidecar hash, real-agent subject, customer evaluation path, plaintext exclusion, policy patch verification, CI command, destination/data-class claims, configured manifest hash/status/signature binding, manifest-bound SBOM/AIBOM/CBOM/SLSA/transparency evidence shapes, TRACE claim artifact binding, gateway claim artifact binding, gateway decision audit-chain root/tip/count, required artifact kinds, assurance matrix checks, AgentTrust-alignment fields, Ed25519 public-key record signatures when present, and source-checkout marker exclusion.

The JSON output also includes `agent_capsule.trace_tests_readiness.v1`, a reviewer-safe map against the public `trace-tests` modules: `TR-ENV`, `TR-SIG`, `TR-RTE`, `TR-POL`, `TR-TXN`, `TR-ANC`, and `TR-SCA`. This is a readiness map, not a TRACE conformance certificate. Hardware runtime attestation, SCITT transparency anchoring, and external TRACE compliance remain non-claims unless independent verifier evidence is attached through `agent_capsule.external_assurance_evidence.v1`.

For buyer handoff where the reviewer should verify the record without a shared secret, create the trust record with an Ed25519 record-signing key and export the public key:

```bash
python3 scripts/create-enterprise-trust-record.py \
  --evidence-package <evidence-response.json> \
  --customer-report <customer-report-response.json> \
  --signing-secret "$AGENT_CAPSULE_TRUST_RECORD_SECRET" \
  --ed25519-private-key review-signing-key.pem \
  --public-key-output review-public-key.json

python3 scripts/trust-record-conformance.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --ed25519-public-key review-public-key.json
```

The record embeds `signature.public_key_sha256` and an Ed25519 public key value so the public profile can verify the detached trust-record signature. The exported public-key JSON lets a buyer pin the same fingerprint out of band.

Maintainers can run optional secret-backed HS256 verification only in a private intake channel:

```bash
python3 scripts/trust-record-conformance.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --signing-secret "$AGENT_CAPSULE_TRUST_RECORD_SECRET"
```

The TRACE claim is an Agent Capsule TRACE-style JWT intended for verifier workflows. It binds safe-trace and privacy-map hashes, artifacts, manifest summary, destinations, policy status, and plaintext exclusion. TRACE compliance or certification requires external TRACE test evidence attached through `agent_capsule.external_assurance_evidence.v1`.

The gateway claim is an Agent Capsule gateway-style JWT for software-local policy hooks. It binds destination decisions, policy patch hash, CI command, artifact hashes, a canonical SHA-256 linked decision audit chain, and explicit cMCP certification flags. The trust record stores the decision-chain root, tip, and decision count, and conformance compares those fields to the signed gateway JWT payload when the artifact is available. cMCP certification flags are false by default and only become true when the attached external assurance evidence includes a valid `cmcp_certification` section.

External verifier results can be bound into interactive and headless reviews by setting:

```bash
AGENT_CAPSULE_EXTERNAL_ASSURANCE=.agent-capsule/external-assurance.json \
bash scripts/start-local-review.sh -- <real-agent-command>
```

Build that attachment from real verifier output files rather than hand-editing hashes:

```bash
python3 scripts/create-external-assurance-evidence.py \
  --output .agent-capsule/external-assurance.json \
  --default-issued-at 2026-06-28T00:00:00Z \
  --trace-certification trace-verifier-result.json \
  --trace-certification-provider "TRACE verifier" \
  --cmcp-certification cmcp-verifier-result.json \
  --cmcp-certification-provider "cMCP verifier" \
  --hardware-attestation hardware-attestation-result.json \
  --hardware-attestation-provider "TEE verifier"

python3 scripts/create-external-assurance-evidence.py \
  --verify .agent-capsule/external-assurance.json
```

The attachment must use profile `agent_capsule.external_assurance_evidence.v1`. Supported sections are `trace_certification`, `cmcp_certification`, `slsa_attestation`, `sbom_aibom_certification`, `cbom_certification`, `transparency_anchoring`, `hardware_attestation`, `a2a_delegation`, `workload_identity`, and `hitl_audit`; each claimed section must include provider or issuer, `issued_at`, and a full `sha256:<64 hex>` `evidence_sha256`. The trust record stores a safe source reference plus the attachment hash, not raw verifier documents. Treat that attachment as external evidence for the specific claims it names, not as blanket certification.

Manual creation is available when the console/local API has already generated the evidence artifacts:

```bash
AGENT_CAPSULE_TRUST_RECORD_SECRET="$(openssl rand -hex 32)" \
python3 scripts/create-enterprise-trust-record.py \
  --evidence-package .agent-capsule/run/verify-evidence-response.json \
  --customer-report .agent-capsule/run/verify-report-response.json
```

Manual private verification:

```bash
python3 scripts/create-enterprise-trust-record.py \
  --verify .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --signing-secret "$AGENT_CAPSULE_TRUST_RECORD_SECRET"
```

## External Integration Packet

For AgentTrust-inspired integration review, package a generated trust record and its share-safe artifacts:

```bash
python3 scripts/create-agentrust-integration-packet.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json
python3 scripts/create-agentrust-integration-packet.py --verify .agent-capsule/agentrust-integration-packets/<packet-dir>
```

The packet writes a public AgentTrust `integrations`-schema-compatible `integration.yaml`, `ARTIFACTS.json`, a README, copied evidence artifacts, TRACE claim JWT, gateway claim JWT, enterprise trust record, assurance matrix summary, and `.sha256` sidecars. `integration.yaml` is intentionally conservative and schema-shaped; detailed Agent Capsule proof, certification flags, and hardware-attestation flags live in `ARTIFACTS.json`. The default manifest integrates with `agent-manifest`. Add `--integrates-with trace --trace-conformance-level <0|1|2>` only after AgentTrust trace tests pass for the submitted integration, and add `--integrates-with cmcp` only when the submitted code/config targets released cMCP packages.

For enterprise pilot review, generate a readiness and gap report from the same trust record:

```bash
python3 scripts/enterprise-pilot-readiness-report.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --markdown
```

The report writes `agent_capsule.enterprise_pilot_readiness_report` data. It separates founder-local readiness from enterprise-pilot readiness and makes missing evidence explicit: signed manifest, supply-chain provenance, model configuration, prompt/tool inventory, retrieval/RAG corpus inventory, memory baseline inventory, HITL approval policy inventory, declared high-risk destination policy, workload identity upgrades for hosted deployment, A2A delegation or delegation-chain evidence if the agent delegates, and external TRACE/cMCP/hardware attestation evidence only when those claims are needed.

To create the complete enterprise buyer packet from one trust record:

```bash
bash scripts/create-enterprise-buyer-packet.sh \
  --trust-record .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --ed25519-public-key review-public-key.json \
  --verify-agentrust-public-baseline
```

The wrapper runs `scripts/trust-record-conformance.py`, creates and verifies the AgentTrust-inspired integration packet, writes an AgentTrust-style parity audit JSON/Markdown report, writes JSON and Markdown readiness reports, optionally records live public AgentTrust baseline verification, creates a share-safe zip, and writes `agent_capsule.enterprise_buyer_packet_receipt`. When `--ed25519-public-key` is provided, the wrapper copies the public key into `public-verification/`, runs conformance against that packet-local key, and records `conformance.signature_verification.mode=ed25519_public_key`. The receipt records the trust-record hash, conformance result, public-key artifact when used, integration packet verification, AgentTrust-style parity status, AgentTrust public-baseline verification when requested, readiness lane statuses, required enterprise actions, `send_only`, `do_not_send`, and non-claim guardrails. Use `--verify-agentrust-public-baseline` before major enterprise sends. Use `--require-enterprise-ready` to exit non-zero unless the readiness report is `enterprise_pilot_ready`. This wrapper is a packet assembly and verification step; it does not claim third-party AgentTrust acceptance, external TRACE certification, external cMCP gateway certification, external SLSA/SBOM/AIBOM/CBOM certification, external transparency anchoring, or hardware-backed TEE attestation unless independent verifier evidence is attached and hash-bound through `agent_capsule.external_assurance_evidence.v1`.

The buyer packet also includes an AgentTrust capability matrix:

```bash
python3 scripts/agentrust-capability-matrix.py \
  --trust-record .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --output agentrust-capability-matrix.json \
  --markdown agentrust-capability-matrix.md \
  --verify-public-baseline
```

The matrix maps the trust record to the public AgentTrust `agent-manifest`, `trace-spec`, `trace-tests`, `cmcp`, and `integrations` baseline. With `--verify-public-baseline`, it fetches the current public `agentrust-io` GitHub repo list and records `agent_capsule.agentrust_public_baseline_verification`, failing if the comparison baseline is stale. It labels each capability as covered, partial, not claimed, or Agent Capsule advantage, and keeps third-party AgentTrust acceptance, TRACE conformance, cMCP certification, SLSA/SBOM/AIBOM/CBOM certification, transparency anchoring, and hardware-backed TEE attestation as explicit non-claims unless external evidence is attached and hash-bound.

To verify the received buyer packet from the recipient side:

```bash
python3 scripts/verify-enterprise-buyer-packet.py \
  <enterprise-buyer-packet-dir-or-zip> \
  --require-public-signature \
  --require-agentrust-public-baseline
```

The verifier extracts nested zips safely, finds the packet receipt, reruns the integration packet verifier, reruns `scripts/trust-record-conformance.py` against the packet-local trust record, verifies the packet-local Ed25519 public key when present, rescans for signed localhost URLs, bearer tokens, private keys, encrypted sidecars, logs, and raw payload/key directories, checks the readiness and AgentTrust-style parity reports, and can require the packet-local `agent_capsule.agentrust_public_baseline_verification` result. Use `--require-public-signature` for enterprise handoffs so HMAC-only packets fail instead of relying on private-secret trust, and use `--require-agentrust-public-baseline` when the buyer packet is being compared against the public AgentTrust GitHub surface.

To enforce that status in CI or before an enterprise pilot handoff:

```bash
bash scripts/send-enterprise-pilot-review.sh \
  --agent-name "Company Agent Name" \
  --container-digest sha256:<64-hex-container-image-digest> \
  --destination destination_id:external_tool:api.company.example:high \
  --redact-data destination_id=email,account_id \
  --model-provider "Provider Name" \
  --model "model-name" \
  --trust-record-ed25519-public-key review-public-key.json \
  --require-public-signature \
  -- <real-agent-command>
```

That wrapper creates the enterprise pilot assets, runs `scripts/enterprise-pilot-check.sh`, assembles the buyer packet with `scripts/create-enterprise-buyer-packet.sh --require-enterprise-ready`, verifies the final zip with `scripts/verify-enterprise-buyer-packet.py`, writes `agent_capsule.enterprise_pilot_review_send_receipt`, and creates the sendable enterprise buyer zip. When an Ed25519 public key is provided, public-signature verification is required before the send receipt is written. The receipt records `send_only`, `do_not_send`, recipient-side verification status, and non-claim guardrails; no third-party AgentTrust acceptance, external TRACE certification, external cMCP gateway certification, external SLSA/SBOM/AIBOM/CBOM certification, external transparency anchoring, or hardware-backed TEE attestation is claimed unless independent verifier evidence is attached and hash-bound.

For lower-level troubleshooting:

```bash
python3 scripts/create-enterprise-pilot-assets.py \
  --agent-name "Company Agent Name" \
  --container-digest sha256:<64-hex-container-image-digest> \
  --destination destination_id:external_tool:api.company.example:high \
  --redact-data destination_id=email,account_id \
  --model-provider "Provider Name" \
  --model "model-name"

bash scripts/enterprise-pilot-check.sh \
  --manifest .agent-capsule/manifests/<agent-slug>-capsule-manifest.json \
  --policy .agent-capsule/enterprise-pilot-assets/<agent-slug>/agent-capsule.policy.yaml \
  -- <real-agent-command>
```

The first command writes safe inventory artifacts, review-safe SBOM/AIBOM/CBOM/SLSA provenance pointers, transparency anchor pointers, and a signed manifest from explicit operator inputs. The second wraps the real-agent evidence verifier, generates both JSON and markdown readiness reports, and fails unless the JSON report is `enterprise_pilot_ready`.

## Competitive Position

AgentTrust's public repos center on Agent Manifest, cMCP, TRACE, TRACE tests, integrations, and runnable examples; their README also calls out manifest artifacts such as workload identity, SLSA/SBOM/AIBOM/CBOM, model identity, A2A delegation, HITL approvals, transparency anchoring, and hardware-rooted attestation. Agent Capsule should not claim cMCP, TRACE, SLSA/SBOM/AIBOM/CBOM certification, or external transparency anchoring unless those external test suites or verifier processes are actually passed. The current trust record is a software-only, signed review record that is differentiated for founder/customer pilots because it is local-first, requires no hosted account, excludes plaintext payloads from the browser, binds the customer report to the evidence package, policy patch, TRACE claim, and gateway claim in one verifier-facing artifact, and includes a machine-checkable assurance matrix that separates proven software controls from unclaimed external certification.

Roadmap gaps are explicit:

- MCP gateway enforcement adapter for protocol-level tool interception.
- TEE/attestation attachment for hardware-backed assurance.
- Integration catalog for third-party governance and security tools.
- External certification against third-party TRACE/cMCP suites.
