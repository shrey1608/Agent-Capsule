# TracerYX

**Prove what your AI agents do — without exposing the data.**

TracerYX is a runtime trust plane for AI agents. It sits at the agent's tool/egress boundary, **enforces** policy in real time (allow / redact / hash / block — the agent is stopped, not just observed), and turns every run into a **signed, hash-chained evidence packet** that a security reviewer can verify **offline, without trusting us or our servers**.

- **Enforcement, not just observability.** Deny-by-default destination allowlists, PII/secret/payment egress rules, payment ceilings, and injection screens are evaluated inline on every tool call.
- **One shareable evidence file.** Each run produces an Ed25519-signed, hash-chained packet mapping run behavior line-by-line to SOC 2, GDPR Art. 32, PCI-DSS, and EU AI Act controls — with an open [packet spec](docs/TRACERYX_PACKET_SPEC.md) and a [TRACE-compatible](https://github.com/agentrust-io/trace-spec) trust-record projection inside the signed body.
- **Verify without trusting the vendor.** Use the [CLI verifier](agent-capsule-console/bin/traceryx-verify.mjs) or the [static offline verifier page](agent-capsule-console/public/traceryx-offline-verifier.html) — both check the signature and hash chain locally.
- **Runs in your VPC.** Deploy as a [sidecar](docs/SIDECAR_DEPLOYMENT.md) (Docker / Compose / Kubernetes templates in [`agent-capsule-console/deploy/sidecar/`](agent-capsule-console/deploy/sidecar/)) so regulated data never leaves your network.
- **OpenTelemetry-native.** Emits OTLP/JSON and ingests external agent telemetry (`POST /api/traceryx/otel/v1/traces`) — keep your existing observability stack; add the security plane beside it.

## Quickstart (5 minutes)

```bash
cd agent-capsule-console
npm ci
cp .env.example .env   # set TRACERYX_JWT_SECRET; set OPENAI_API_KEY for provider-backed runs
npm run dev -- --port 3021
```

Open `http://127.0.0.1:3021/runtime/signup`, run a protected agent scenario, watch the lineage graph and egress ledger, then download the signed evidence packet and verify it:

```bash
npm run verify:packet -- packet.json --public-key public-key.pem --json
```

Full runtime documentation: [`agent-capsule-console/README.md`](agent-capsule-console/README.md).

## Pilot & security-review documentation

| Document | What it answers |
| --- | --- |
| [Pilot onboarding](docs/PILOT_ONBOARDING.md) | How to wire your agent in (native tool loop or OTLP ingest) |
| [Sidecar deployment](docs/SIDECAR_DEPLOYMENT.md) | In-VPC deployment and latency measurement |
| [Evidence packet spec](docs/TRACERYX_PACKET_SPEC.md) | Exact signed-artifact format and verification rules |
| [Threat model](docs/TRACERYX_THREAT_MODEL.md) | Honest scope: tamper-evident, **not** tamper-proof; TEE is roadmap |
| [Security review packet](docs/SECURITY_REVIEW_PACKET.md) | Data flow, isolation, and handling for reviewers |
| [Pilot acceptance playbook](docs/PILOT_ACCEPTANCE_PLAYBOOK.md) | The 90-day paid-pilot operating plan |
| [BAA starting template](docs/PILOT_BAA_TEMPLATE.md) | Counsel-review-required baseline for regulated pilots |
| [Latency report](docs/LATENCY_REPORT.json) | Measured local boundary p50/p95/p99 (live-provider report pending per pilot) |
| [Limitations](LIMITATIONS.md) | Explicit non-claims — read this before relying on any claim |

## What TracerYX does **not** claim

Software attestation only, today: packets are tamper-evident, not tamper-proof; a privileged host process could lie to the recorder. Hardware-backed TEE attestation (attestation-gated key release on H100-CC / Intel TDX / AMD SEV-SNP) is the roadmap that closes this gap, and we will never render a fake attestation. No SOC 2 Type II report exists yet. See [LIMITATIONS.md](LIMITATIONS.md) and the [threat model](docs/TRACERYX_THREAT_MODEL.md).

## Repository layout

The TracerYX runtime lives in [`agent-capsule-console/`](agent-capsule-console/). The remaining directories are the original **Agent Capsule** local-first SDK/CLI modules (Python/TypeScript/Go/Java/Rust SDKs, policy engine, local review service), retained for real-agent instrumentation, conformance fixtures, and CI gates. See [docs/REPO_STRUCTURE.md](docs/REPO_STRUCTURE.md) for the full map. The legacy documentation follows below.

---

# Agent Capsule (legacy module documentation)

Agent Capsule is an open-source, local-first SDK and CLI for instrumenting AI agent workflows, recording encrypted local traces, evaluating data-movement policy, and exporting safe evidence without Agent Capsule uploading or exporting plaintext prompts, documents, tool payloads, model outputs, secrets, or user identifiers.

It is designed for teams that need to test real agents with client or enterprise reviewers before release. The local evaluation path runs without a hosted account; reviewers open a private local review link while raw payloads stay on the developer machine.

## What It Does

- Observe agent runs with model and tool wrappers.
- Store raw payload sidecars encrypted locally while writing safe metadata separately.
- Classify data classes and destinations for model/tool egress review.
- Evaluate policies in development and CI.
- Export safe traces, privacy maps, manifests, replay comparisons, customer evidence packages, and hash-verified policy patch artifacts.
- Open a local console through a local review service without uploading private payloads.

## Local Evaluation Quickstart

Requirements:

- Python 3.10 or newer is required for founder/customer review. Do not use Python 3.9 for customer packets.
- Node.js 20.9 or newer for the Next.js console and TypeScript SDK tooling.

If you are giving Agent Capsule to a founder, customer engineer, or enterprise reviewer:

- Send a reviewer-scoped zip from `scripts/send-customer-pilot-review.sh` or `scripts/send-customer-pilot-batch.sh`.
- Provide Agent Capsule through the checkout, tag, or install link your operator reviewed when the reviewer does not already have it.
- Tell the reviewer to open packet-local `START_HERE.md` first.
- Use [EVALUATOR_QUICKSTART.md](EVALUATOR_QUICKSTART.md) for the direct real-agent review path.
- Use [OPERATOR_SEND_GUIDE.md](OPERATOR_SEND_GUIDE.md) for packet sending, intake, cohort scoring, and enterprise buyer packets.
- Use [docs/README.md](docs/README.md) as the standards hub for SDK paths, evidence artifacts, AgentTrust-style alignment, and non-claims.
- Read [LIMITATIONS.md](LIMITATIONS.md) before making founder-readiness, enterprise-readiness, AgentTrust, TRACE, cMCP, hardware-attestation, or hosted-production claims.

Founder/customer evidence must use the real local agent path. The public handoff is a reviewer-scoped zip, the reviewed checkout/tag/install link when needed, and a real one-shot agent command; internal developer validation is kept out of the founder flow.

## Developer Setup For This Reviewed Evaluation Release

For this evaluation release, operators provide a reviewed Agent Capsule checkout or install link. Evaluators should start with the reviewer-scoped packet and packet-local `START_HERE.md`; developers integrating from source can wire the SDKs below and keep all Agent Capsule packages on the same reviewed commit.

| Runtime | How to wire your app |
| --- | --- |
| Python | `pip install -e ./policy-engine -e ./sdk-python -e ./local-api -e ./cli`; see [sdk-python/README.md](sdk-python/README.md). |
| TypeScript | `"@agent-capsule/sdk-typescript": "file:../Agent-Capsule/sdk-typescript"`; see [sdk-typescript/README.md](sdk-typescript/README.md). |
| Go | `replace github.com/agentcapsule/sdk-go => ../Agent-Capsule/sdk-go`; see [sdk-go/README.md](sdk-go/README.md). |
| Java | Compile `sdk-java/src/main/java` with your app sources; see [sdk-java/README.md](sdk-java/README.md). |
| Rust | `agent-capsule = { path = "../Agent-Capsule/sdk-rust" }`; see [sdk-rust/README.md](sdk-rust/README.md). |

For Python source checkouts with `AGENT_CAPSULE_CHECKOUT` set, install the local Python packages together:

```bash
python3 -m pip install -e "$AGENT_CAPSULE_CHECKOUT/policy-engine" -e "$AGENT_CAPSULE_CHECKOUT/sdk-python" -e "$AGENT_CAPSULE_CHECKOUT/local-api" -e "$AGENT_CAPSULE_CHECKOUT/cli"
```

For cross-language status and conformance coverage, see [docs/multi-language-sdk-support.md](docs/multi-language-sdk-support.md).

## Start Here: Review A Real Local Agent

Use this path if you are a founder, customer engineer, or developer evaluating one real local agent.

For concrete model/tool/retrieval/HTTP wrapper placement, one-shot runner patterns, framework adapters, policy patch application, and missing-URL diagnosis, use [docs/real-agent-integration.md](docs/real-agent-integration.md).

Point to the Agent Capsule checkout before copying the commands below, then run preflight and review from the real agent application's working directory:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"
cd "$COMPANY_AGENT_CHECKOUT"
```

1. Instrument the agent with an Agent Capsule SDK wrapper.
2. From the agent application working directory, run `bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- npm run agent` when `npm run agent` is the real one-shot agent runner for that app.
3. From that same directory, run `bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent`, replacing only the command after `--` when the app uses a different real one-shot runner such as `python agent.py`, `go run ./cmd/agent`, or `cargo run --bin agent`.
4. Open the private review link printed by the script.
5. Choose and confirm the policy response, then click **Complete evidence package**. The console creates the customer-safe evidence package, customer report, and return zip; verifier artifacts such as TRACE/gateway claims and the enterprise trust record are generated alongside them when the review is eligible.
6. For evidence-only review, share only the generated `.customer-return.zip` and its `.sha256` sidecar. For scored founder/customer feedback, complete `feedback-form.md` and package that console zip with `scripts/package-customer-review-return.py --customer-return-zip`, then share only the generated review return zip and its `.sha256` sidecar.
7. Do not share review access JWTs, bearer tokens, private review links, raw traces, encrypted sidecars, local service logs, secrets, or private keys. TRACE claim JWT and gateway claim JWT files are verifier claim artifacts; they do not grant console access and are share-safe only with their `.sha256` sidecars, preferably inside generated return or buyer zips.

Private review link terminology matters: the review access JWT that backs the local link is secret localhost evaluator access. TRACE claim JWT and gateway claim JWT files are signed evidence artifacts; share them only with their `.sha256` sidecars and preferably inside generated return or buyer zips.

For a shorter evaluator-facing version of this flow, use [EVALUATOR_QUICKSTART.md](EVALUATOR_QUICKSTART.md).
For the one-page founder/customer send flow, use [CUSTOMER_PILOT_HANDOFF.md](CUSTOMER_PILOT_HANDOFF.md).

Founder/customer review uses the real-agent path only. Your agent must initialize Agent Capsule and record at least one model/tool call with destination metadata and observed data classes. A workflow-only trace is rejected, and no private review link is printed.

The one-command console/evidence path requires an agent that writes Agent Capsule trace-store metadata. Python is the primary supported SDK path. TypeScript, Go, Java, and Rust also write the local trace store for Node, Go, JVM, and Rust agents.

Run the customer pilot doctor with the same command you plan to review. It checks the source checkout, local console build, executable, app-relative command files, `npm run` scripts, and real-agent handoff policy without running the agent. It writes both the normal preflight receipt and an `agent_capsule.customer_pilot_doctor_receipt` that is safe to reference in handoff notes:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- npm run agent
```

If you want to force a specific Python interpreter, set `AGENT_CAPSULE_PYTHON` on the same command:

```bash
AGENT_CAPSULE_PYTHON=python3.11 \
  bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- npm run agent
```

Then run your own instrumented agent with one command. Replace everything after `--` with the real command that starts the instrumented agent you want reviewed. The launcher runs the customer pilot doctor again before executing the agent, so direct `start-local-review.sh` usage still writes the safe doctor/preflight receipts and blocks non-customer command markers:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent
# or, for a Go agent that uses github.com/agentcapsule/sdk-go:
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- go run ./cmd/agent
# or, for a JVM agent that uses dev.agentcapsule:
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- java -cp build/classes com.company.Agent
# or, for a Rust agent that uses agent-capsule:
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- cargo run --bin agent
```

Run preflight and the launcher from the agent application's working directory when the command uses app-relative paths such as `npm run agent`, `go run ./cmd/agent`, or `cargo run --bin agent`. The launcher keeps that working directory for the agent command while it uses the Agent Capsule checkout for the local console and local review service.

If your real app is not instrumented yet, use [docs/real-agent-integration.md](docs/real-agent-integration.md). Do not create synthetic smoke-test evidence for founder/customer review.

No-login local access model: `start-local-review.sh` creates a private review link backed by short-lived local access (`jwt=...` in the launch URL) only after a useful real-agent trace exists. Treat the link and JWT as secret local access. The console removes the JWT from the address bar after load and sends it only to the local review service. This is not SSO/RBAC, public buyer verification, or production workload identity.

## Maintainer-Only Handoff Prep

Before handing the repo to a founder or customer engineer, run the full client readiness gate against the same real command:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"
cd "$COMPANY_AGENT_CHECKOUT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/client-readiness-check.sh" -- npm run agent
```

That gate runs Agent Capsule's local preflight, public `--example` rejection, the release-readiness audit, API tests, founder-feedback scoring tests, trust-record conformance tests, console TypeScript, the browser UI suite, and a real-agent evidence packet check. It keeps the current agent application working directory for app-relative commands such as `npm run agent`.
It writes both a real-agent verification summary and an `agent_capsule.client_readiness_receipt` under `.agent-capsule/readiness-receipts/`; use that receipt only for the same command and commit.

To create the actual customer pilot packet to send, use the one-command send wrapper:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-review.sh" --company "Company Name" -- npm run agent
```

Run it from the agent application working directory. It runs the full readiness gate, creates the company handoff packet, exports a share-safe zip, writes an `agent_capsule.founder_review_send_receipt`, and writes an `agent_capsule.founder_review_send_readiness` receipt/report. Open the send-readiness report first, then send the printed zip only. Do not send raw `.agent-capsule` session directories, private review links, review access JWTs, bearer tokens, encrypted payload sidecars, local service logs, private keys, signing secrets, or internal draft packets.

Before forwarding a founder/customer zip, or when a reviewer wants to verify what they received, run:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-founder-review-packet.py" \
  .agent-capsule/founder-review-exports/<packet>.zip
```

The verifier safely extracts the zip, validates `EXPORT_MANIFEST.json`, checks `START_HERE.md`, `handoff.md`, `ENTERPRISE_REVIEW_CHECKLIST.md`, `feedback-form.md`, and the packet manifest, confirms reviewer-scoped batch zips do not include the full batch manifest or other reviewer entries, rescans for private review links, review access JWTs, bearer tokens, private keys, encrypted sidecars, logs, and raw payload/key directories, and writes an `agent_capsule.founder_review_packet_verification` result. `send-customer-pilot-review.sh` and `send-customer-pilot-batch.sh` run this verifier before writing their send receipts.

To re-check one generated founder/customer packet before forwarding it:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-founder-review-send-readiness.py" \
  --manifest .agent-capsule/handoffs/<packet-dir>/manifest.json \
  --send-receipt .agent-capsule/founder-review-send-receipts/<send-receipt>.json \
  --output .agent-capsule/founder-feedback/<packet>-send-readiness.md \
  --receipt-output .agent-capsule/founder-feedback/<packet>-send-readiness.json
```

If the full gate already passed for the same command and commit, reuse the printed `Client readiness receipt:` and still let the send wrapper create the final share-safe zip:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-review.sh" \
  --company "Company Name" \
  --readiness-receipt .agent-capsule/readiness-receipts/<receipt>.json \
  -- npm run agent
```

That path validates the receipt against the current commit and exact command, creates the company handoff packet, exports the safe zip, and writes the same send receipt without rerunning the full gate.

For a faster headless packet-only check, run:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/verify-real-agent-review.sh" -- npm run agent
```

The headless packet check records a real run, starts the local review service without opening the browser, generates a customer-safe evidence package, policy patch, customer report, TRACE claim JWT, gateway claim JWT, and signed enterprise trust record, verifies SHA-256 sidecars, runs trust-record conformance, and fails if the artifacts do not prove real Agent Capsule instrumentation. To bind a signed build manifest into the evidence package and trust record, set `AGENT_CAPSULE_MANIFEST=.agent-capsule/manifests/capsule-manifest.json` before running the interactive or headless review script. The manifest can bind container, dependency, SBOM, AIBOM, CBOM, SLSA provenance, transparency anchor, policy, model, prompt, tool, retrieval, memory, delegation, HITL, destination, secret-name, and usage-meter evidence by hash.

To bind independent TRACE/cMCP/SLSA/SBOM/AIBOM/CBOM/transparency/hardware verifier results, first create the external assurance attachment from real verifier files:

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

Then set `AGENT_CAPSULE_EXTERNAL_ASSURANCE=.agent-capsule/external-assurance.json` before `start-local-review.sh` or `verify-real-agent-review.sh`. The JSON uses `agent_capsule.external_assurance_evidence.v1`, includes provider or issuer, `issued_at`, and full `sha256:<64 hex>` evidence digests for each claimed section.

The enterprise trust record is the verifier-facing record for teams comparing Agent Capsule with manifest/TRACE/cMCP-style governance stacks. In the console, **Complete evidence package** signs it automatically for real customer-agent runs after the package, policy patch, customer report, TRACE claim, and gateway claim are generated. It signs the real-agent evidence package, policy patch, customer report, TRACE claim hash, gateway claim hash, gateway decision audit-chain root/tip, CI command, data/destination claims, optional signed-manifest hash and validation status, local JWT-auth posture, and the `agent_capsule.enterprise_assurance_matrix.v1` proof matrix into one verifier-facing JSON record. See [docs/enterprise-trust-record.md](docs/enterprise-trust-record.md).

## Claims We Do And Do Not Make

Agent Capsule produces local, signed, plaintext-excluding evidence for real-agent review. It does not claim third-party AgentTrust acceptance, TRACE certification, cMCP certification, SLSA attestation, SBOM/AIBOM/CBOM certification, transparency anchoring, hardware-backed TEE attestation, hosted confidential computing, or production authorization unless independent evidence is attached and hash-bound through `agent_capsule.external_assurance_evidence.v1`.

Enterprise buyer packets are procurement-reviewable evidence. They are not enterprise-certified or enterprise-pilot-ready unless the readiness report says `enterprise_pilot_ready`.

To verify a received record without rerunning the app:

```bash
python3 scripts/trust-record-conformance.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json
```

That command is the reviewer-safe public profile check. Its JSON output includes `agent_capsule.trace_tests_readiness.v1`, a module-by-module map for `TR-ENV`, `TR-SIG`, `TR-RTE`, `TR-POL`, `TR-TXN`, `TR-ANC`, and `TR-SCA`; this is a readiness map, not a TRACE conformance certificate. For buyer packets that need public signature verification, create the record with `--ed25519-private-key` and share only the `--public-key-output` JSON; reviewers can pass it to `trust-record-conformance.py --ed25519-public-key`. Maintainers run optional secret-backed HMAC verification privately during intake; do not send the trust-record signing secret in reviewer packets or support threads.

To prepare an AgentTrust-inspired integration review packet from a generated trust record:

```bash
python3 scripts/create-agentrust-integration-packet.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json
python3 scripts/create-agentrust-integration-packet.py --verify .agent-capsule/agentrust-integration-packets/<packet-dir>
```

The packet writes a public AgentTrust `integrations`-schema-compatible `integration.yaml`, `ARTIFACTS.json`, a README, copied share-safe artifacts, an assurance matrix summary, and hash sidecars. The default submission manifest integrates with `agent-manifest`; add `--integrates-with trace --trace-conformance-level <0|1|2>` only after AgentTrust trace tests pass, and add `--integrates-with cmcp` only when the submitted code/config targets released cMCP packages. Detailed TRACE/cMCP-style proof, supply-chain certification flags, transparency-anchoring flags, and hardware-attestation flags stay in `ARTIFACTS.json` and remain false unless validated external verifier evidence is attached to the trust record.

To export a share-safe MCP/gateway policy posture profile from the committed Agent Capsule policy:

```bash
python3 scripts/create-mcp-gateway-policy-profile.py \
  --policy agent-capsule.policy.yaml \
  --output .agent-capsule/mcp-gateway-policy-profile.json
python3 scripts/create-mcp-gateway-policy-profile.py \
  --verify .agent-capsule/mcp-gateway-policy-profile.json \
  --policy agent-capsule.policy.yaml
```

The profile maps tool-like destinations to allowed data, redaction, approval, and secret-blocking controls for software-local MCP/gateway review. It does not claim external cMCP certification, hardware-backed gateway attestation, or third-party AgentTrust acceptance without external verifier evidence. See [docs/mcp-gateway-policy-profile.md](docs/mcp-gateway-policy-profile.md).

Run the internal AgentTrust-alignment audit before sending enterprise packets:

```bash
python3 scripts/agentrust-parity-audit.py
```

The audit checks signed manifest binding, Agent Manifest artifact coverage including SBOM/AIBOM/CBOM/SLSA/transparency hash bindings, TRACE-style claim binding, cMCP/Gateway-style claim binding, external assurance gating, JWT reviewer access, real-agent handoff enforcement, same-session artifact receipts, portable integration packets, multi-language SDK conformance, and the founder feedback gate. It is an internal AgentTrust-alignment audit and does not claim third-party AgentTrust certification or acceptance.

For a buyer-facing comparison against the public AgentTrust-style baseline, create the capability matrix:

```bash
python3 scripts/agentrust-capability-matrix.py \
  --trust-record .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --output agentrust-capability-matrix.json \
  --markdown agentrust-capability-matrix.md \
  --verify-public-baseline
```

The matrix maps Agent Capsule to the public AgentTrust org surface: `agent-manifest`, `trace-spec`, `trace-tests`, `cmcp`, `integrations`, docs, public examples, and governance index repos. With `--verify-public-baseline`, it fetches the current public `agentrust-io` GitHub repo list and records an `agent_capsule.agentrust_public_baseline_verification` receipt, failing if the comparison baseline is stale. It separates covered capabilities, partial software-local controls, explicit non-claims, public ecosystem gaps, and Agent Capsule advantages such as local-first plaintext exclusion, simple JWT local review, recipient-verifiable buyer packets, real-agent founder gates, and multi-language SDK conformance. The current source checklist is in [docs/agentrust-public-baseline.md](docs/agentrust-public-baseline.md).

To give enterprise reviewers a plain readiness and gap report from the same trust record:

```bash
python3 scripts/enterprise-pilot-readiness-report.py \
  .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --markdown
```

The report separates founder-local readiness from enterprise-pilot readiness. A real-agent run with signed evidence can be founder-review ready while still listing required enterprise attachments such as signed manifest, supply-chain provenance, model configuration, prompt/tool inventory, retrieval/RAG corpus inventory, memory baseline inventory, HITL approval policy inventory, committed high-risk destination policy, workload identity upgrades, delegation-chain inventory when used, and external TRACE/cMCP/hardware certification evidence when those claims are needed.

To assemble the complete enterprise buyer packet in one command:

```bash
bash scripts/create-enterprise-buyer-packet.sh \
  --trust-record .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --ed25519-public-key review-public-key.json \
  --verify-agentrust-public-baseline
```

The wrapper runs trust-record conformance, creates and verifies the AgentTrust-inspired integration packet, writes an AgentTrust-style parity audit JSON/Markdown report, writes the AgentTrust capability matrix JSON/Markdown report, optionally records live public AgentTrust baseline verification, writes enterprise pilot readiness JSON and Markdown, creates a share-safe zip, and writes an `agent_capsule.enterprise_buyer_packet_receipt`. When an Ed25519 public key is supplied, the packet includes the public key under `public-verification/` and the receipt records `conformance.signature_verification.mode=ed25519_public_key`. Use `--verify-agentrust-public-baseline` before major enterprise sends so the buyer packet records that the comparison baseline was checked against the current public AgentTrust GitHub org. Use `--require-enterprise-ready` when the packet must fail unless the readiness report is `enterprise_pilot_ready`. The receipt repeats `send_only`, `do_not_send`, and non-claim guardrails: no third-party AgentTrust acceptance, external TRACE certification, external cMCP gateway certification, or hardware-backed TEE attestation is claimed unless external evidence is attached and hash-bound.

The receiving company can verify the directory or zip without private keys:

```bash
python3 scripts/verify-enterprise-buyer-packet.py \
  .agent-capsule/enterprise-buyer-packets/<packet>.enterprise-buyer-packet.zip \
  --require-public-signature \
  --require-agentrust-public-baseline
```

The verifier extracts nested zips safely, resolves sender-machine paths back to packet-local files, reruns the AgentTrust-inspired integration packet verifier, reruns trust-record conformance against the packet-local trust record, verifies the packet-local Ed25519 public key when present, rescans for private review links, bearer tokens, private keys, encrypted sidecars, logs, and raw payload/key directories, checks the readiness and parity reports, and can require the packet-local `agent_capsule.agentrust_public_baseline_verification` result. Older HMAC-only packets verify with warnings unless `--require-public-signature` is used.

For enterprise pilots, run the broader release gate as well:

```bash
bash scripts/enterprise-readiness-check.sh -- npm run agent
```

That command also runs the product release gate across schemas, SDKs, CLI, policy engine, local API, console production build, multi-language conformance fixtures, and customer verification bundles. Replace only the command after `--` when the company app uses a different real one-shot runner.

When a pilot must be enterprise-ready before sending, use the stricter manifest-bound gate:

```bash
bash scripts/send-enterprise-pilot-review.sh \
  --agent-name "invoice-agent" \
  --container-digest sha256:<64-hex-container-image-digest> \
  --destination billing_system:external_tool:billing.example.com:high \
  --redact-data billing_system=email,account_id \
  --model-provider "Provider Name" \
  --model "model-name" \
  --required-secret BILLING_API_TOKEN \
  --usage-meter reviewed_invoices:run \
  --trust-record-ed25519-public-key review-public-key.json \
  --require-public-signature \
  -- npm run agent
```

That wrapper creates the committed Agent Capsule policy, safe inventory artifacts, review-safe SBOM/AIBOM/CBOM/SLSA provenance pointers, transparency anchor pointers, signed capsule manifest, and build report; runs the strict real-agent `enterprise-pilot-check.sh` gate; packages the enterprise buyer packet with `--require-enterprise-ready`; creates a share-safe zip; verifies that final zip through `verify-enterprise-buyer-packet.py`; and writes an `agent_capsule.enterprise_pilot_review_send_receipt`. When an Ed25519 public key is provided, the wrapper automatically requires packet-local public-signature verification before it prints the sendable zip. Send only the printed enterprise buyer zip. The receipt repeats `send_only`, `do_not_send`, recipient-side verification status, and non-claim guardrails: no third-party AgentTrust acceptance, external TRACE certification, external cMCP gateway certification, external SLSA/SBOM/AIBOM/CBOM certification, external transparency anchoring, or hardware-backed TEE attestation is claimed unless independent verifier evidence is attached and hash-bound.

For lower-level troubleshooting of that flow, run the asset generator and final validation gate separately:

```bash
python3 scripts/create-enterprise-pilot-assets.py \
  --agent-name "invoice-agent" \
  --container-digest sha256:<64-hex-container-image-digest> \
  --destination billing_system:external_tool:billing.example.com:high \
  --redact-data billing_system=email,account_id \
  --model-provider "Provider Name" \
  --model "model-name" \
  --required-secret BILLING_API_TOKEN \
  --usage-meter reviewed_invoices:run

bash scripts/enterprise-pilot-check.sh \
  --manifest .agent-capsule/manifests/invoice-agent-capsule-manifest.json \
  --policy .agent-capsule/enterprise-pilot-assets/invoice-agent/agent-capsule.policy.yaml \
  -- npm run agent
```

`create-enterprise-pilot-assets.py` writes a committed Agent Capsule policy, safe inventory artifacts, review-safe SBOM/AIBOM/CBOM/SLSA provenance pointers, transparency anchor pointers, a signed capsule manifest, and a build report. `enterprise-pilot-check.sh` then records a real run against that policy and manifest, generates the enterprise pilot readiness report, and fails unless the report status is `enterprise_pilot_ready`. The gate still reports external TRACE, cMCP, SLSA/SBOM/AIBOM/CBOM, transparency anchoring, and hardware certification as not claimed unless independent verifier evidence is attached and hash-bound.

For lower-level troubleshooting after the readiness gate passes, create only the unzipped handoff packet:

```bash
bash scripts/prepare-founder-handoff.sh --company "Company Name" -- npm run agent
```

That wrapper runs the client readiness gate for the exact real-agent command, uses the readiness receipt for the current commit, then creates the handoff packet, enterprise review checklist, machine-readable handoff manifest, and feedback form. Use `send-customer-pilot-review.sh` for the final share-safe zip. If you already ran the gate for the same command and commit, either use `send-customer-pilot-review.sh --readiness-receipt <receipt>` for the final zip or create only the packet set with the lower-level creator:

```bash
python3 scripts/create-founder-handoff-packet.py \
  --company "Company Name" \
  --readiness-receipt .agent-capsule/readiness-receipts/<receipt>.json \
  -- npm run agent
```

Each generated handoff directory includes `handoff.md`, `ENTERPRISE_REVIEW_CHECKLIST.md`, and `manifest.json`; the feedback form is written under `.agent-capsule/founder-feedback/`. The manifest records `send_status`, exact command, readiness receipt path/status, git commit, checklist path, handoff path, feedback form path, verified review-session id, and verified artifact hashes. Attached receipts are parsed and must show `status=passed`, the client readiness gate, a concrete git commit, the exact command argv for the packet, and `real_agent_verification` from `verify-real-agent-review.sh` with the same-session evidence package, policy patch, customer report, TRACE claim, gateway claim, enterprise trust record, and CI command. Packet generation without a receipt fails unless `--internal-draft` is explicitly passed; internal drafts are not sendable founder or customer packets.

For an operator-level clone-to-proof receipt without exporting a final zip, run the lower-level wrapper:

```bash
bash scripts/founder-clone-to-proof-check.sh --company "Company Name" -- npm run agent
```

That command runs `prepare-founder-handoff.sh` for the exact real command and writes an `agent_capsule.founder_clone_to_proof_receipt` under `.agent-capsule/founder-handoff-readiness/`. The receipt says the checkout produced a sendable packet for this command and commit; it is not a completed founder-validation claim.

For a 25-30 evaluator founder/developer batch, generate individual packet sets, feedback forms, a tracker, a batch manifest, and strict scoring commands:

```bash
python3 scripts/create-founder-review-batch.py --write-reviewers-template reviewers.csv
```

Fill `company` and `evaluator_name` with real external reviewers. The generated template is intentionally not sendable until those fields are filled.

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-batch.sh" \
  --batch batch-1 \
  --reviewers-file reviewers.csv \
  -- npm run agent
```

That wrapper checks the reviewer cohort quality before running the expensive readiness gate, then runs the full readiness gate once, creates one handoff packet set per reviewer, exports one reviewer-scoped zip per evaluator, writes an `agent_capsule.founder_review_batch_send_receipt`, and writes an `agent_capsule.founder_review_send_readiness` receipt/report. Open the send-readiness report first. Open that receipt and follow `reviewer_send_plan`: each entry names the evaluator, the exact zip to send, the send message, and the expected return files. Send one zip to each evaluator. Do not send the full batch manifest to individual reviewers.

For lower-level troubleshooting after a readiness receipt already exists, generate the batch artifacts directly:

```bash
python3 scripts/create-founder-review-batch.py \
  --batch batch-1 \
  --reviewers-file reviewers.csv \
  --readiness-receipt .agent-capsule/readiness-receipts/<receipt>.json \
  -- npm run agent
```

`reviewers.csv` supports `slot,company,evaluator_name,role,evaluator_type`. Sendable batches require 25-30 reviewers, unique packet slots, at least 25 named and distinct evaluator identities, at least 20 unique companies, at least 8 founder/operator reviewers, at least 8 technical-builder reviewers, and at least 3 buyer/security/procurement reviewers. The final strict claim also requires at least 25 distinct verified review-session IDs from returned real-agent evidence; duplicated forms that reuse one session do not count as 25 reviews. To validate the CSV before running the full product gate, use `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/create-founder-review-batch.py" --validate-cohort-only --reviewers-file reviewers.csv`. The batch output lives under `.agent-capsule/founder-review-batches/<batch>/`, `.agent-capsule/handoffs/<batch>/`, and `.agent-capsule/founder-feedback/<batch>/`. Each reviewer handoff row points to `handoff.md`, `ENTERPRISE_REVIEW_CHECKLIST.md`, and the feedback form. The batch generator validates that the receipt matches the exact command and that the cohort quality gates pass before marking packets `ready_to_send`. Batch generation without `--readiness-receipt` fails unless `--internal-draft` is explicitly passed; draft batches are for internal planning only and should not be sent.

Export sendable zip packets only after the manifests are marked `ready_to_send`:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/export-founder-review-packet.py" \
  --manifest .agent-capsule/handoffs/<packet-dir>/manifest.json
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/export-founder-review-packet.py" \
  --batch-manifest .agent-capsule/founder-review-batches/<batch>/manifest.json
```

The exporter refuses draft packets, scans for private review links, JWT-bearing values, bearer/evaluation/session tokens, private keys, `.enc` payload sidecars, and logs, then writes share-safe zip files under `.agent-capsule/founder-review-exports/`.
Batch exports create one reviewer-scoped zip per evaluator and do not include the full batch manifest or other reviewers' entries.
Each packet zip includes `START_HERE.md`, `handoff.md`, `ENTERPRISE_REVIEW_CHECKLIST.md`, `feedback-form.md`, `manifest.json` or `reviewer-manifest.json`, and `EXPORT_MANIFEST.json` with `agent_capsule.founder_review_packet_export`. Tell evaluators to open `START_HERE.md` first. The exporter also writes an operator-only `OPERATOR_SEND_BRIEFING.md` beside the exported zip or batch output directory; use that file as the send checklist and return-intake checklist, but do not send it to individual reviewers. Verify any exported zip with `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-founder-review-packet.py" <zip>`.

Before sending a batch, or when re-checking a generated batch later, verify the campaign receipt and every reviewer-scoped zip together:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-founder-review-send-readiness.py" \
  --batch-manifest .agent-capsule/founder-review-batches/<batch>/manifest.json \
  --send-receipt .agent-capsule/founder-review-send-receipts/<batch-send-receipt>.json \
  --output .agent-capsule/founder-feedback/<batch>-send-readiness.md \
  --receipt-output .agent-capsule/founder-feedback/<batch>-send-readiness.json
```

The send-readiness receipt checks `reviewer_send_plan`, `reviewer_zips`, the operator briefing, private-access leakage patterns, and recipient-side verification for every outbound zip. It is only an outbound campaign audit; it does not prove any external review happened and is not a founder-readiness claim.

For a customer or founder evaluation, follow [FOUNDER_EVALUATION.md](FOUNDER_EVALUATION.md). It includes the exact handoff message, artifact names, enterprise handoff packet, enterprise checklist, handoff manifest, review script, feedback form, and operator-side cohort validation. Do not claim completed founder validation until distinct real-agent returns include same-session evidence package, policy patch, customer report, TRACE claim, gateway claim, and enterprise trust record hashes.

While collecting returns, check the operational status of a batch:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/founder-review-status.py" --batch batch-1 --send-receipt .agent-capsule/founder-review-send-receipts/<batch-send-receipt>.json --output .agent-capsule/founder-feedback/batch-1-status.md
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/founder-review-status.py" --batch batch-1 --send-receipt .agent-capsule/founder-review-send-receipts/<batch-send-receipt>.json --verify-artifacts --require-verification-summary --artifact-root . --output .agent-capsule/founder-feedback/batch-1-verified-status.md
```

The status command reads the batch manifest, optional batch send receipt, and returned feedback forms, then writes an `agent_capsule.founder_review_status` receipt/report with reviewer-level states such as `batch_not_sendable`, `awaiting_return`, `returned_real_agent_form_unverified`, `countable_real_evaluation`, `returned_not_countable`, `invalid_used_example`, and `invalid_canned_or_disconnected_reported`. With `--send-receipt`, it also binds each reviewer to the exact `send_zip`, send message, expected return files, and `return_contract`. It reports `batch_sendability` before return progress, so draft batches, missing readiness receipts, or failed cohort-quality manifests stay blocked until regenerated. Without `--verify-artifacts --require-verification-summary`, returned real-agent forms are intentionally labeled unverified. It also reports `cohort_progress` so you can see remaining named-reviewer, unique-company, founder/operator, technical-builder, and buyer/security return counts before running the strict claim gate. This is an operational tracker, not a readiness claim.

The same status receipt also indexes `INTAKE_RECEIPT.json` files created by `$AGENT_CAPSULE_CHECKOUT/scripts/intake-founder-review-return.py`, reports `return_intake.verified_return_count`, and attaches each matching receipt as the reviewer `intake_status`. If a returned form is not represented by a verified intake receipt, the next actions tell the operator to intake the return packet before scoring.

After collecting feedback, write a batch summary and run the strict threshold gate:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/score-founder-review-batch.sh" --batch batch-1
```

That wrapper passes the batch manifest into the scorer, writes the markdown summary, fix backlog, strict claim receipt when allowed, and an `agent_capsule.founder_review_loop_receipt`. The claim receipt is refused unless `.agent-capsule/founder-review-batches/<batch>/manifest.json` is `ready_to_send`, has passing `cohort_quality`, has a passed readiness receipt, and lists the feedback forms being counted. It exits non-zero until the verified 25-review gate is claimable.

Close repeated fix-backlog items with a verified resolved-backlog receipt, then rerun the same batch:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/write-founder-backlog-resolution.py" \
  --fix-backlog .agent-capsule/founder-feedback/batch-1-fix-backlog.json \
  --theme "security team needs soc2 language before a customer pilot." \
  --resolution-summary "Added buyer-facing SOC2 and security review language." \
  --verification-command "python3 $AGENT_CAPSULE_CHECKOUT/scripts/release-readiness-audit.py" \
  --verification-artifact-path .agent-capsule/founder-feedback/resolutions/soc2-language-verification.json \
  --output .agent-capsule/founder-feedback/batch-1-resolved-backlog.json
```

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/score-founder-review-batch.sh" \
  --batch batch-1 \
  --resolved-backlog .agent-capsule/founder-feedback/batch-1-resolved-backlog.json \
  --verify-backlog-fixes
```

The writer produces `agent_capsule.founder_feedback_resolved_backlog`, copies `backlog_item_id`, `theme_fingerprint`, and `source_feedback_digest` from the current fix backlog, and requires the verification artifact plus matching `.sha256` sidecar. Do not delete or rewrite original feedback to clear repeated themes. The scorer closes them only through a matching closed receipt, hash-verified verification artifact, and matching `.sha256` sidecar.

The console's **Complete evidence package** action creates the customer-safe return zip for eligible real-agent reviews. For evidence-only review, send only the `.customer-return.zip` plus its `.sha256` sidecar. When evidence-only proof comes back, verify it before storing it:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-customer-return-package.py" \
  reviewer.customer-return.zip \
  --sidecar reviewer.customer-return.zip.sha256 \
  --receipt-output .agent-capsule/customer-return-intake/<reviewer>-receipt.json
```

That verifier checks the outer sidecar, `RETURN_MANIFEST.json`, every packaged artifact hash, every packaged artifact sidecar, required artifact coverage, and private-access leakage patterns. It writes an `agent_capsule.customer_return_package_verification` receipt. Evidence-only returns are customer-safe evidence, not scored founder feedback.

For scored founder/customer feedback, use that console zip as the evidence input and package it with the completed feedback form:

```bash
export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"
export CUSTOMER_RETURN_ZIP="<paste exact path from Customer handoff panel>"
export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py" \
  --feedback-form "$PACKET_DIR/feedback-form.md" \
  --artifact-root "$ARTIFACT_ROOT" \
  --customer-return-zip "$CUSTOMER_RETURN_ZIP"
```

`ARTIFACT_ROOT` is the agent app checkout that contains `.agent-capsule/review-sessions`. With `--customer-return-zip`, the packager imports the console-generated safe artifacts into that root before binding them to the completed feedback form.

If the local review service cannot package the customer return zip, each evaluator can package their completed feedback and evidence return manually:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py" \
  --feedback-form .agent-capsule/founder-feedback/<batch>/<reviewer>.md \
  --artifact-root . \
  --autofill-artifacts
```

The return packager can fill blank artifact path and SHA-256 fields from the real-agent verification summary, then verifies artifact files, `.sha256` sidecars, and summary binding before writing an `agent_capsule.founder_review_return_packet` zip. If the summary path is also blank, pass `--verification-summary .agent-capsule/readiness-summaries/<summary>.json`; nonblank fields that conflict with the summary are refused.

When a return zip comes back, intake it instead of manually unpacking files:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/intake-founder-review-return.py" \
  --return-zip .agent-capsule/founder-review-returns/<return>.zip \
  --batch batch-1 \
  --artifact-root . \
  --receipt-output .agent-capsule/founder-feedback/batch-1-intake-receipt.json
```

The intake command validates `RETURN_MANIFEST.json`, rejects private review links, review access JWTs, bearer tokens, logs, encrypted payload sidecars, non-text files, and path traversal, copies the completed feedback form into the batch feedback directory, preserves returned same-session artifacts under `--artifact-root`, reruns artifact and real-agent summary binding checks, and writes an `agent_capsule.founder_review_return_intake_receipt`.

For lower-level troubleshooting, the wrapper runs the equivalent scorer commands:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/founder-feedback-summary.py" --input-dir .agent-capsule/founder-feedback/batch-1 --output .agent-capsule/founder-feedback/batch-1-summary.md
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/founder-feedback-summary.py" --input-dir .agent-capsule/founder-feedback/batch-1 --backlog-output .agent-capsule/founder-feedback/batch-1-fix-backlog.json
bash "$AGENT_CAPSULE_CHECKOUT/scripts/score-founder-review-batch.sh" --batch batch-1
```

The feedback scorer is a form, batch gate, and fix-backlog generator: it checks distinct evaluator identity, 25 distinct verified review-session IDs, real-agent answers, path shape, same review-session artifact references, SHA-256 string format, repeated issue themes, and hash-verified resolved-backlog receipts. For the final founder-readiness claim, use `bash "$AGENT_CAPSULE_CHECKOUT/scripts/score-founder-review-batch.sh" --batch <batch>` or pass `--verify-artifacts --require-verification-summary --batch-manifest .agent-capsule/founder-review-batches/<batch>/manifest.json --claim-receipt-output <path>` to the scorer directly. That mode resolves each referenced evidence package, policy patch, customer report, TRACE claim, gateway claim, and enterprise trust record under `--artifact-root`, recomputes the artifact hash, requires the matching `.sha256` sidecar, binds the form to an `agent_capsule.real_agent_readiness_verification` summary whose artifact paths and hashes match, and writes an `agent_capsule.founder_readiness_claim_receipt` only when the batch manifest is `ready_to_send`, the cohort quality passed, the readiness receipt passed, and every claimable feedback form is listed in the manifest. The backlog JSON turns repeated founder blockers, confusion, missing SDK/runtime support, and requested improvements into owner-ready fixes. Pair it with console evidence generation or `bash "$AGENT_CAPSULE_CHECKOUT/scripts/verify-real-agent-review.sh" -- npm run agent`, replacing only the command after `--` when the app uses a different real one-shot runner, to create and verify the actual artifacts.

The script installs console dependencies when needed, builds a local Next.js production build, starts `next start` on `http://127.0.0.1:3022` or the next available local port, records a real local agent run through `capsule run`, validates that the command created a new useful model/tool trace with destination metadata and observed data classes, starts the local review service, and prints a private review link. Each run gets an isolated trace store under `.agent-capsule/review-sessions/<session-id>/traces`, so old example traces do not appear in a founder or customer review. Set `AGENT_CAPSULE_CONSOLE_MODE=dev` only for local UI development, and set `AGENT_CAPSULE_REUSE_CONSOLE=1` only when you intentionally want to reuse an already-running console. The JWT is scoped to the local review service, defaults to a 120-minute lifetime, and is removed from the address bar after the console loads. Press `Ctrl-C` in that terminal to stop the console and local service.

For your own agents, the console reviews the run captured by your command. It does not fabricate browser-run scenarios for arbitrary agent IDs.

When you generate customer-safe evidence from the console, Agent Capsule writes these share-safe artifacts next to the same session trace store:

- Evidence package JSON plus `.sha256`: `.agent-capsule/review-sessions/<session-id>/evidence/`
- Proposed policy patch YAML plus `.sha256`: `.agent-capsule/review-sessions/<session-id>/policy-patches/`
- Customer report JSON plus `.sha256`: `.agent-capsule/review-sessions/<session-id>/customer-reports/`
- TRACE claim JWT plus `.sha256`: `.agent-capsule/review-sessions/<session-id>/trust-records/`
- Gateway claim JWT plus `.sha256`: `.agent-capsule/review-sessions/<session-id>/trust-records/`
- Enterprise trust record JSON plus `.sha256`: `.agent-capsule/review-sessions/<session-id>/trust-records/`
- The exact `capsule ci check ...` command shown by the console before customer release.

For a package-style source install, install the local packages in dependency order:

```bash
python3.11 -m venv .venv  # or any Python 3.10+ interpreter
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ./policy-engine -e ./sdk-python -e ./local-api -e ./cli
capsule init
capsule run --mode observe -- npm run agent
capsule trace list
```

## Python SDK Minimal Usage

Developer wiring examples only: replace agent names, domains, data classes, policy destinations, and runner commands with the evaluator's real application before founder/customer review. Do not use these snippets as toy evidence.

```python
from agent_capsule import Capsule, Destination

capsule = Capsule.init(mode="observe", agent_name="invoice-agent", agent_version="0.1.0")

model_destination = Destination(
    id="model_provider",
    type="model_provider",
    domain="api.model.example",
    provider="Example Model",
)

def call_model(payload):
    return {"status": "ok"}

call_model = capsule.wrap_model_client(
    call_model,
    component_name="classify-claim",
    destination=model_destination,
)

with capsule.run("invoice-review") as run:
    result = call_model({"policy_number": "POL-123"})
    run.record_output(result)
```

When the agent is launched with `capsule run`, do not hard-code `trace_dir` in the primary snippet; the CLI provides an isolated review-session trace store through `AGENT_CAPSULE_TRACE_DIR`. For manual SDK-only runs outside `capsule run`, pass `trace_dir=".agent-capsule/traces"` explicitly.

The SDK writes safe trace metadata under `metadata/` and encrypted payload sidecars under `payloads/`. Safe trace export keeps workflow structure, timing, component versions, errors, token counts, payload sizes, policy decisions, content hashes, and redaction markers without decrypting raw payload sidecars.

## TypeScript SDK Minimal Usage

Local evaluation package note: for this OSS evaluation release, the TypeScript SDK is supported from this checkout through your workspace or a local `file:` dependency. Validate it with `cd sdk-typescript && npm ci && npm run typecheck && npm test`.

```ts
import { Capsule, classified } from "@agent-capsule/sdk-typescript";
const policy = {
  version: 1,
  agent: { name: "invoice-agent", owner: "platform-team" },
  destinations: {
    billing_system: {
      type: "external_tool",
      domain: "billing.example.com",
      risk: "high",
      allowed_data: ["account_id"],
      redact: ["account_notes"],
      require_approval: []
    }
  },
  defaults: {
    undeclared_high_risk_egress: "warn",
    undeclared_destination: "warn",
    secrets: "block"
  }
};

const capsule = new Capsule({
  mode: "observe",
  policy,
  agentName: "invoice-agent",
  agentVersion: "0.1.0"
});

const destination = {
  id: "billing_system",
  type: "external_tool",
  domain: "billing.example.com",
  provider: "Billing",
  risk: "high" as const
};

const updateBilling = capsule.wrapTool("billing-update", destination, async (payload) => {
  return { status: "queued" };
});

await capsule.run("invoice-review", async () => {
  await updateBilling({
    account_id: classified("acct_123", ["account_id"]),
    invoice_note: classified("review needed", ["account_notes"])
  });
});
```

When launched by `scripts/start-local-review.sh -- npm run agent` or `capsule run -- npm run agent`, the SDK uses `AGENT_CAPSULE_TRACE_DIR` automatically and writes the same `metadata/`, `payload-index/`, `payloads/`, and `keys/` layout as the Python SDK.

## Go SDK Minimal Usage

Local evaluation package note: for this OSS evaluation release, the Go SDK is supported from this checkout through a local `replace github.com/agentcapsule/sdk-go => ../sdk-go`.

```go
package main

import (
    "context"

    agentcapsule "github.com/agentcapsule/sdk-go"
)

func main() {
    policy := agentcapsule.Policy{
        Version: 1,
        Agent: map[string]string{"name": "invoice-agent", "owner": "platform-team"},
        Destinations: map[string]agentcapsule.DestinationRule{},
        Defaults: agentcapsule.Defaults{
            UndeclaredHighRiskEgress: "warn",
            UndeclaredDestination: "warn",
            Secrets: "block",
        },
    }
    capsule := agentcapsule.NewCapsule("observe", policy, "invoice-agent")

    domain := "billing.example.com"
    destination := agentcapsule.Destination{
        ID: "billing_system", Type: "external_tool", Domain: &domain, Provider: "Billing", Risk: "high",
    }

    updateBilling := capsule.WrapTool("billing-update", destination, func(ctx context.Context, payload any) (any, error) {
        return map[string]string{"status": "queued"}, nil
    })

    _ = capsule.Run(context.Background(), "invoice-review", func(ctx context.Context) error {
        _, err := updateBilling(ctx, map[string]string{
            "account_id": "acct_123",
            "invoice_note": "review needed",
        })
        return err
    })
}
```

When launched by `scripts/start-local-review.sh -- go run ./cmd/agent` or `capsule run -- go run ./cmd/agent`, the SDK uses `AGENT_CAPSULE_TRACE_DIR` automatically and writes the same `metadata/`, `payload-index/`, `payloads/`, and `keys/` layout as the Python SDK.

## Java SDK Minimal Usage

Local evaluation package note: for this OSS evaluation release, the Java SDK is supported by compiling or vendoring `sdk-java/src/main/java/dev/agentcapsule/` with your JVM agent during evaluation.

```java
Policy policy = new Policy(
    1,
    Map.of(
        "billing_system",
        new Policy.DestinationRule(
            "external_tool",
            "billing.example.com",
            "high",
            List.of("account_id"),
            List.of("invoice_note"),
            List.of()
        )
    ),
    new Policy.Defaults("warn", "warn", "block")
);

Capsule capsule = Capsule.builder()
    .mode("observe")
    .policy(policy)
    .agentName("invoice-agent")
    .build();

Destination destination = new Destination(
    "billing_system", "external_tool", "billing.example.com", "Billing", "high"
);

Capsule.ThrowingFunction<Map<String, Object>, Map<String, Object>> updateBilling =
    capsule.wrapTool("billing-update", destination, payload -> Map.of("status", "queued"));

capsule.run("invoice-review", () -> updateBilling.apply(Map.of(
    "account_id", "acct_123",
    "invoice_note", "review needed"
)));
```

When launched by `scripts/start-local-review.sh -- java -cp build/classes com.company.Agent` or `capsule run -- java ...`, the SDK uses `AGENT_CAPSULE_TRACE_DIR` automatically and writes the same `metadata/`, `payload-index/`, `payloads/`, and `keys/` layout as the Python SDK.

## Rust SDK Minimal Usage

Local evaluation package note: for this OSS evaluation release, the Rust SDK is supported through a local path dependency such as `agent-capsule = { path = "../sdk-rust" }`.

```rust
let capsule = Capsule::new("observe", policy, "invoice-agent");
capsule
    .run("invoice-review", || async {
        capsule
            .wrap_tool(
                "billing-update",
                destination,
                serde_json::json!({
                    "account_id": "acct_123",
                    "invoice_note": "review needed"
                }),
                |_payload| async { serde_json::json!({"status": "queued"}) },
            )
            .await
            .unwrap();
    })
    .await;
```

When launched by `scripts/start-local-review.sh -- cargo run --bin agent` or `capsule run -- cargo run --bin agent`, the SDK uses `AGENT_CAPSULE_TRACE_DIR` automatically and writes the same `metadata/`, `payload-index/`, `payloads/`, and `keys/` layout as the Python SDK.

## Repository Map

| Path | Purpose |
| --- | --- |
| `sdk-python/` | Primary Python SDK: observe mode, guard mode, encrypted trace store, safe export, replay. |
| `sdk-typescript/` | Supported TypeScript/JavaScript source SDK: wrappers, policy checks, encrypted local trace store, and conformance tests. |
| `sdk-go/` | Supported Go source SDK: context wrappers, policy checks, encrypted local trace store, and conformance tests. |
| `sdk-java/` | Supported Java source SDK: builder/interceptors, policy checks, encrypted local trace store, and conformance tests. |
| `sdk-rust/` | Supported Rust source SDK: tracing wrappers, policy checks, encrypted local trace store, and conformance tests. |
| `cli/` | `capsule` CLI for init, observe runs, trace listing/export, replay, build, CI, and local review console access. |
| `policy-engine/` | Deterministic policy evaluation and privacy-map generation. |
| `local-api/` | Loopback-only local review service used by the console. |
| `agent-capsule-console/` | Open Next.js console for local runtime review and evidence export. |
| `schemas/` | JSON schemas for traces, safe traces, policies, manifests, and destinations. |
| `fixtures/` | Safe conformance fixtures and example traces used by tests. |
| `examples/` | Runnable agent examples. |
| `ci/` | Local checks that compose SDK, policy, schema, and console validation. |
| `docs/` | Design notes, security baseline, CI/CD, replay, policy semantics, and implementation history. |

## SDK Status

| SDK | Status | Notes |
| --- | --- | --- |
| Python | Primary | Observe mode, Guard Mode, encrypted local trace store, safe export, replay, and tests are implemented. |
| TypeScript | Supported source SDK | Async context propagation, model/tool wrappers, Zod field annotations, encrypted local trace store, safe evidence export through the local review service, and conformance tests. |
| Go | Supported source SDK | Context propagation, explicit wrappers, Guard Mode redaction, encrypted local trace store, safe evidence export through the local review service, and conformance tests. |
| Java | Supported source SDK | Builder/interceptor API, annotation classification, Guard Mode redaction, encrypted local trace store, safe evidence export through the local review service, and conformance tests. |
| Rust | Supported source SDK | Tracing-oriented wrapper surface, serde classification, Guard Mode redaction, encrypted local trace store, safe evidence export through the local review service, and conformance tests. |

## Developer Appendix: CLI And Source-Checkout Validation

Do not include this appendix in founder/customer packets or send emails. The founder path is the reviewer-scoped zip and real-agent command above.

Developer CLI commands:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli init
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli run --mode observe -- python3 agent.py
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli trace list
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli trace export --safe <run_id> --output safe-trace.json
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli ci check --policy agent-capsule.policy.yaml
```

Installed-package shape:

```bash
capsule init
capsule run --mode observe -- python agent.py
capsule trace list
capsule view --console-url http://127.0.0.1:3022 --evaluation-company "Company Name"
```

## Developer Validation Example

The bundled Claims Triage example is only for validating that a source checkout works. Do not use it for founder or customer scoring.

Run it through the one-command path:

```bash
bash scripts/start-source-checkout-example.sh
```

Or inspect its trace metadata manually:

```bash
python3 --version
source ci/python-env.sh
TRACE_DIR=".agent-capsule/review-sessions/manual/traces"
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli init
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli run --mode observe --trace-dir "$TRACE_DIR" -- \
  python3 examples/claims-triage-python/claims_triage.py
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli trace list --trace-dir "$TRACE_DIR"
```

To inspect a real trace store manually, start the console and local review service:

Manual `capsule view` is diagnostic. It does not itself enforce real-agent/new-trace validation. Founder/customer evidence should use `scripts/start-local-review.sh`; use manual view only after you have intentionally created and validated the trace store.

```bash
cd agent-capsule-console
npm ci
npm run build
npm run start -- --port 3022
```

```bash
source ci/python-env.sh
PYTHONPATH="cli/src:local-api/src:$PYTHONPATH" python3 -m agent_capsule_cli view \
  --console-url http://127.0.0.1:3022 \
  --trace-dir "$TRACE_DIR" \
  --evaluation-company "Your Company" \
  --keep-alive \
  --no-open
```

Open the private review link printed by `capsule view`. The link carries the loopback local review service URL plus a short-lived evaluation JWT; after load, the console stores the JWT in session storage and removes the sensitive query parameter.

## Privacy Model

Agent Capsule is privacy-first tooling, not a blanket AI safety system.

- Raw prompts, documents, model outputs, tool payload bodies, secrets, and user identifiers are local by default.
- Safe traces contain metadata such as IDs, timings, sizes, hashes, data classes, destinations, and policy decisions.
- The console renders safe metadata by default.
- Founder/customer review hides raw payload reveal controls; developer source-checkout validation can expose local reveal only when the source-checkout examples flag and local reveal option are both explicitly enabled.
- Policy checks help detect undeclared or high-risk data movement, but teams still own their runtime, policy quality, model behavior, and deployment controls.

Do not use Agent Capsule claims to imply that it eliminates prompt injection, guarantees complete AI safety, or replaces a production authorization layer.

## Development And Tests

Run the broad foundation check:

```bash
bash ci/check-foundation.sh
```

Run component checks:

```bash
bash ci/check-phase2.sh    # Python observe mode
bash ci/check-phase10.sh   # Guard Mode
bash ci/check-phase12.sh   # CI policy gates
bash ci/check-phase13.sh   # Multi-language SDK conformance
```

Frontend checks:

```bash
cd agent-capsule-console && npm ci && npm run build && npm run test:ui
```

## Open Source Readiness

This source release is MIT-licensed and includes security reporting guidance, support guidance, contribution rules, a code of conduct, a changelog, issue templates, a pull request template, and local evaluation commands for the SDK, CLI, local review service, and console.

- License: [LICENSE](LICENSE)
- Vulnerability reporting: [SECURITY.md](SECURITY.md)
- Contribution rules: [CONTRIBUTING.md](CONTRIBUTING.md)
- Community conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- SDK status: Python is the primary supported SDK; TypeScript, Go, Java, and Rust are supported source SDKs for local evaluation from this checkout.
- Package status: this evaluation release supports reviewed source installs. Use the matrix below to choose the supported source dependency path for the runtime under review.
- Artifact privacy: generated local traces, payload sidecars, private review links, review access JWTs, bearer tokens, local service logs, and customer data stay out of public issues, review packets, and exported founder zips.

| Component | Registry status | Supported install path today | Compatibility promise |
| --- | --- | --- | --- |
| Python SDK / CLI / policy engine / local review service | Reviewed source install for this evaluation release | `pip install -e ./policy-engine -e ./sdk-python -e ./local-api -e ./cli` | Keep all local packages on the same reviewed commit. |
| TypeScript SDK | Reviewed source/local `file:` dependency | `"@agent-capsule/sdk-typescript": "file:../Agent-Capsule/sdk-typescript"` | Fixture conformance is the compatibility contract. |
| Go SDK | Reviewed source install with module `replace` | `replace github.com/agentcapsule/sdk-go => ../Agent-Capsule/sdk-go` | Run native and conformance tests before updating. |
| Java SDK | Reviewed source classes | Compile `sdk-java/src/main/java` with your app sources | Source API changes require documented migration notes. |
| Rust SDK | Reviewed source path dependency | `agent-capsule = { path = "../Agent-Capsule/sdk-rust" }` | Conformance fixtures define stable trace semantics. |

Compatibility changes must update SDK READMEs, conformance fixtures, generated schemas, and this matrix. Registry publication should use tagged releases and changelog entries rather than ad hoc package uploads.

Run the static OSS and security posture gate before publishing or sending the repository to a new reviewer:

```bash
python3 scripts/oss-security-posture-audit.py
```

The audit writes `agent_capsule.oss_security_posture_audit` results and checks MIT metadata, community files, private vulnerability-reporting guidance, support-safe troubleshooting instructions, lockfiles, `.gitignore` coverage for local traces and secrets, GitHub Actions read-only permissions, dependency-audit hooks, and high-confidence secret patterns in public docs. It is a repository posture check, not a third-party security certification.

## Security Reporting

Please do not open public issues for suspected vulnerabilities involving trace storage, local review service access, payload reveal, safe trace export, or policy bypasses. See `SECURITY.md` for the current private reporting process.

## Support

Use `SUPPORT.md` for product and evaluation help. Public issues must use safe metadata only; do not post private review links, review access JWTs, bearer tokens, raw payloads, encrypted sidecars, secrets, or private customer data.

## Contributing

Contributions should preserve the privacy baseline: tests and fixtures must not include raw private payloads, secrets, API keys, or user identifiers. Keep SDK semantics aligned with `fixtures/conformance/` and update schemas when changing cross-language contracts.

## License

MIT. See `LICENSE`.
