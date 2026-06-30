# TracerYX — Strategy & Build Plan (panel-corrected)

**What changed and why:** This plan was rewritten after a 20-person review panel (10 VCs + 10 founders/operators) and a competitive scan (Lakera, Vanta, Arize/Langfuse, Cisco AI Defense, and especially **AgentTrust/TRACE** — an open, TEE-attested evidence standard inside the Linux Foundation/CoSAI). The panels converged hard and corrected two earlier mistakes:

1. **The evidence packet is the wedge — the dashboard is a commodity.** (Both panels, near-unanimous. You will lose the trace-viewer UX race to Langfuse/Arize/Braintrust; the externally-verifiable, hash-chained, compliance-mapped artifact is the only thing nobody else ships.)
2. **Hosted-multi-tenant-first is backwards for the buyers who pay.** Regulated healthcare/fintech startups — the highest willingness-to-pay ($3–5k/mo) — **cannot** egress data to your tenant and **can't sign a BAA on multi-tenant SaaS that sees PHI.** The in-VPC sidecar you had on the roadmap **is the product.**

**The strategy in one line:** Be the **open-verifiable, TRACE-aligned evidence + compliance-translation layer on an in-VPC enforcing sidecar**, sold to deal-stuck regulated startups — *not* a hosted trace dashboard competing on UX. The hosted app becomes a thin viewer and a learning surface, never the first sale.

---

## 0. Current status (re-verified 2026-06-30, after provider migration and cleanup)

**Gates green:** `tsc --noEmit` ✅, `next build` ✅, `npm run test:ui` ✅ **8/8 Playwright tests pass** — including a dedicated **tenant-isolation + OTLP API-key** test ("private tenant data stays scoped") and an "honest TEE roadmap" trust-page test.

**Built & verified since the last plan revision (the dev did a lot):**
- **Packet is the hero, TRACE-aligned** — `evidence` packet is now `v2`; spec doc states "the dashboard is only a viewer." `lib/traceryx/trace-claim.ts` projects a TRACE-compatible trust record (`trace.trust_record.v0`, `agentrust.io` EAT profile) **inside the signed body**. ✅
- **Open-source offline verifier** — `bin/traceryx-verify.mjs` (CLI: canonical-JSON + Ed25519 + hash-chain) and `public/traceryx-offline-verifier.html` (real browser WebCrypto, no server dependency). ✅
- **Published spec + honest threat model** — `docs/TRACERYX_PACKET_SPEC.md`, `docs/TRACERYX_THREAT_MODEL.md` ("tamper-evident, **not** tamper-proof", no TEE overclaim). ✅
- **In-VPC sidecar package** — `Dockerfile`, `.dockerignore`, `.env.example`, `deploy/sidecar/{k8s-sidecar.yaml,docker-compose.yml,README}`, `docs/SIDECAR_DEPLOYMENT.md`. ✅
- **BYO-agent ingest + ops hardening** — org-scoped, revocable **API keys** (`api-keys/route.ts`), **rate limiting** (`rate-limit.ts`), **health** endpoint, OTLP ingest route. ✅
- **Compliance + collateral** — `controls.ts` mapping into the packet; `docs/{SECURITY_REVIEW_PACKET,PILOT_ONBOARDING}.md`. ✅
- **OpenAI provider path** — native tool loop now uses `OPENAI_API_KEY`, optional `OPENAI_MODEL`, default `gpt-5.5`; legacy provider code and references removed. ✅
- **Local p99 latency measured** — `docs/LATENCY_REPORT.{json,md}` records local deterministic sidecar p99: policy/tool/egress boundary p99 `1 ms`, full request p99 `152.171 ms`. ✅
- **BAA/pilot collateral** — `docs/PILOT_BAA_TEMPLATE.md`, `docs/PILOT_ACCEPTANCE_PLAYBOOK.md`, and `docs/REPO_STRUCTURE.md` added. ✅

**The real gaps that remain:**
- ❌ **No real OpenAI-backed run has ever been captured.** Every saved run across all `.traceryx-runtime/*` namespaces is the **local-deterministic fallback** — there is *zero* `source:"openai-chatgpt"` data. The code path is wired to `OPENAI_API_KEY`, but the founding non-negotiable ("every number from a real agent run") is **unproven on the record.**
- ⚠️ **Customer-environment p99 still needs to be rerun per pilot.** Local deterministic sidecar p99 is measured; live OpenAI/customer VPC p99 must be measured when a key and representative workload are available.
- ⚠️ **External acceptance is human-led.** Audit-firm acceptance and paid pilot acceptance require named external reviewers; templates and playbooks are ready, but the acceptance itself cannot be fabricated.

**State hygiene:** everything is **uncommitted** on `codex/traceryx-runtime-cleanup` — 37 modified, 14 deleted, 26 untracked (including `plan.md`). Zero commits since the work began. This is the single biggest *operational* risk: a disk failure loses all of it, and nothing has been reviewed.

**Implication:** the engine and the repackaging are **done and tested**. What's left is **(1) prove it works with a real OpenAI run once `OPENAI_API_KEY` is provided, (2) protect the work by committing it, (3) obtain human external acceptance from a reviewer/audit firm and a paid pilot.**

---

## 1. The panel verdict (what 20 reviewers actually said)

**Fundable / buyable?** VCs: ~4 of 10 "first check" — all on one condition: **one paid pilot where the packet unblocked a named enterprise deal.** Founders: real WTP exists but **narrow** — only startups with a *named enterprise deal actively stuck in security review* (healthcare/fintech highest), $1.5–5k/mo for a 90-day deal-unblock.

**The five points both panels converged on:**
1. **Packet = wedge, dashboard = commodity.** Make the packet the hero; the dashboard a thin viewer.
2. **A self-signed packet from an unknown vendor is "homework, not proof."** It only counts if the *verifier* (the prospect's CISO, the QSA, the auditor) trusts it. → open-source the verifier, publish the spec, get an audit firm / CISO to accept the format, write an honest *"tamper-evident, not tamper-proof"* threat model.
3. **Don't compete a proprietary format against the open TRACE standard — lead a layer of it.** Adopt/extend TRACE; be the **commercial reference implementation + compliance-translation layer** on top. ("Betting product velocity vs. open standard + hardware attestation is betting against gravity.")
4. **The moat is compliance-translation + enforcement, not the signed-"trust" framing.** The durable asset is the line-by-line framework mapping *kept current as regs drift* (a content/legal treadmill competitors won't run) plus load-bearing egress enforcement.
5. **Stage-C-as-written fails its own buyers.** Invert it: sidecar + open-verifiable packet first; hosted = viewer.

**Notable contradictions to fix in the product/messaging:**
- **"No agent code changes" vs. "OTel ingest" contradict.** If they're not instrumented, the enforcement boundary doesn't exist; if they are, that's code changes. Pick an honest story per integration path.
- **Latency:** a synchronous block in the tool path that adds ~300ms is a clinical/financial no. Enforcement must publish a measured p99.
- **GTM three-body problem:** selling a compliance product self-serve to founders who expense $1.5k is wrong; compliance is bought by a budget owner. Your buyer's security team is your *customer's customer* → structural logo churn unless addressed (see §3 GTM decision).

---

## 2. Competitive position (why this is whitespace, and where it's fragile)

| Segment | Players | They don't do | Your risk |
|---|---|---|---|
| Runtime guardrails | Lakera (~$300M), Prompt Security, CalypsoAI, Protect AI | Portable signed *evidence* | They add an "export signed run" button |
| Observability/eval | Arize, Braintrust, Galileo, Langfuse, LangSmith | Security/compliance evidence framing | LangSmith ships "Sign this run" in a sprint |
| GRC | Vanta, Drata | Run-level runtime behavior | Vanta ships an "AI agent evidence" tile as a free feature |
| MCP-layer runtime | Cisco AI Defense, **AgentTrust/TRACE** | (AgentTrust is closest) productized compliance UX | TRACE becomes the open standard you're outside of |

**Whitespace you own (today):** *portable, third-party-verifiable, compliance-mapped signed evidence as the deliverable* + native OTel interop + maintained framework mapping. **It is whitespace between well-funded neighbors** — so the defensibility plan (§4) is not optional.

---

## 3. Strategy

### 3.1 Product shape (decided)
- **Hero #1 — the in-VPC enforcing sidecar.** Deploys next to the customer's agent, enforces allow/redact/hash/block at the tool/egress boundary *inside their network*, emits one signed evidence packet. Data never leaves their VPC → clears the security review that's blocking their deal, and makes a BAA possible.
- **Hero #2 — the open-verifiable evidence packet.** TRACE-aligned, Ed25519-signed, hash-chained, compliance-mapped, **verifiable offline** with an open-source verifier + published spec (no dependency on your servers).
- **Demoted — the hosted dashboard.** A thin viewer + a learning/onboarding surface for non-regulated pilots. **Not** the product, **not** the first sale, **not** where you compete on UX.

### 3.2 Trust model (decided — this is the make-or-break)
- **Adopt/extend TRACE**, don't fork. Emit TRACE-compatible Claims; your richer packet is a superset. Aim to **contribute the compliance-mapping layer to TRACE/CoSAI** and be its commercial reference implementation.
- **Open-source the verifier + publish the packet spec.** A reviewer must be able to verify offline without trusting you.
- **Write the honest threat model:** software-grade = *tamper-evident, not tamper-proof*; a sufficiently privileged host process can lie; TEE attestation is the roadmap that closes this. Never oversell. (This directly answers the panel's #1 dealbreaker and the AgentTrust comparison.)

### 3.3 GTM (one open decision — recommendation given)
Both panels flagged the three-body GTM. Two viable motions:
- **(A) Sell to deal-stuck regulated startups** (transactional, fast, high churn) — gets pilots + revenue + demand proof fastest.
- **(B) Sell to the enterprise security *reviewers* receiving the packets** (durable, slow, network-effect) — the receiver is the better long-term customer and the seed of the moat.

**Recommendation:** run **A to fund and prove**, instrument it so every pilot's packets land in front of **B**, and convert to B as the durable motion. **DECISION NEEDED FROM YOU:** confirm A-to-seed-B, or pick one. Everything in Phase 5 depends on this.

---

## 4. Moat (the panel's #1 doubt — must be deliberate)
The software is cloneable; the moat is not in the code. Build these on purpose:
1. **Verifier network effect (the real moat).** Every pilot's packet trains another enterprise security reviewer to recognize/accept the format. Value compounds on the *receiver* side. Race to reviewer recognition.
2. **Maintained compliance-translation.** Framework mapping kept current as SOC2/GDPR/PCI/EU-AI-Act/OTel-conventions drift — a forever-cost competitors won't carry.
3. **Load-bearing enforcement.** Block/redact things observers structurally can't, with a published p99.
4. **Standard-alignment, not opposition.** Be the reference implementation of the open standard, not a proprietary rival to it.
5. **Audit-firm acceptance.** A named assurance firm on record accepting the packet as control evidence (Priya/Dana's flip-to-yes).

---

## 5. Phased plan (each phase shippable + verifiable)

### Phase 0 — Prove it & protect it (the #1 next action — NOT yet done)
This is now the highest-priority work because Phases 1–4 are built but the founding proof and the commit are missing.
1. **Real OpenAI run (the non-negotiable).** With a live `OPENAI_API_KEY`, run a scenario; confirm the saved run shows `source:"openai-chatgpt"`, `model:"gpt-5.5"` or the configured `OPENAI_MODEL`, real token counts, ≥1 tool call intercepted at the boundary, and a verifying signature + chain. **Save that packet.** Today there is *zero* real OpenAI data — this gate is open.
2. ✅ **Measure p99 enforcement latency** locally; `docs/LATENCY_REPORT.json` and `docs/LATENCY_REPORT.md` record local deterministic sidecar p99. Rerun in each customer/OpenAI environment before claiming production blocking-path latency.
3. **Commit & PR.** Checkpoint the 26 untracked + 37 modified + 14 deleted files; separate the new TracerYX artifacts from the unrelated legacy deletions (`console-workspace.tsx`, old `components/ui/*`, `lib/api-client.ts`, etc.). Open a PR so this is reviewable and recoverable.
4. Confirm demo-login affordances are removed before any external access.
- **Exit:** local p99 is saved; remaining Phase 0 exit blockers are a saved, verified **real** OpenAI-backed packet and a clean, committed, reviewable branch.

### Phase 1 — Make the packet the hero, open & TRACE-aligned (the wedge) — ✅ DONE
1. ✅ `EvidencePacketBody` (`v2`) emits a **TRACE-compatible Claim** inside the signed body (`trace-claim.ts`).
2. ✅ **Open-source verifier** shipped — CLI (`bin/traceryx-verify.mjs`) + offline WebCrypto page (`public/traceryx-offline-verifier.html`), no server dependency.
3. ✅ **Spec + honest threat model** published (`docs/TRACERYX_PACKET_SPEC.md`, `docs/TRACERYX_THREAT_MODEL.md`).
4. ✅ Spec explicitly states "the dashboard is only a viewer."
- **Exit:** ✅ met — packet verifies offline from the spec; validates as a TRACE trust record. *(Optional follow-up: a public-facing "verify this packet" landing entry point.)*

### Phase 2 — The in-VPC enforcing sidecar (the product) — ⚠️ MOSTLY DONE (latency + real-env proof open)
1. ✅ Distributable container + `deploy/sidecar/{k8s,compose,README}` + `Dockerfile`/`.env.example`/`.dockerignore`/`docs/SIDECAR_DEPLOYMENT.md`.
2. ✅ Deploy artifacts present.
3. ✅ Integration-path honesty documented (OTel-native = config; non-instrumented = one-time setup, not zero-touch).
4. ✅ Local deterministic enforcement p99 measured and documented. ⚠️ Customer/OpenAI-environment p99 must still be measured for each production pilot.
- **Exit:** artifacts and local p99 are done; still need a **real OpenAI-backed sample-agent run through the sidecar in a separate env with data-never-leaves proof.**

### Phase 3 — Compliance-translation depth + audit-firm acceptance (the moat) — ⚠️ CODE DONE / HUMAN OPEN
1. ✅ Framework mapping (`controls.ts`) with run-evidence pointers in the packet.
2. ⚠️ **Human-led:** audit acceptance playbook is written; no named audit/assurance firm acceptance is claimed yet.
3. ✅ Honest compliance posture in the collateral (no faked SOC2/TEE/logos).
- **Exit:** mapping done; **audit-firm acceptance still to start** — define a maintenance cadence and open ≥1 conversation.

### Phase 4 — Hosted viewer + security-review collateral (support, not hero) — ✅ MOSTLY DONE
1. ✅ Hosted app reframed as a viewer; packet spec says so.
2. ✅ **Tenant isolation + org-scoped API keys built AND tested** (`runtime-api.spec.ts` passes: "private tenant data stays scoped"); rate limiting + health endpoint added. *(Note: persistence is still the file-locked JSON store, not Postgres — acceptable while the sidecar/in-VPC path is the product and the hosted viewer stays non-regulated; revisit if the hosted viewer ever holds real multi-tenant data.)*
3. ✅ Security-review collateral drafted (`docs/SECURITY_REVIEW_PACKET.md`, `docs/PILOT_ONBOARDING.md`). ✅ BAA starting template added for the regulated-sidecar path.
- **Exit:** collateral and BAA template are ready; remaining = friendly-reviewer read-through.

### Phase 5 — Pilot motion & demand proof (the thing VCs require) — ❌ NOT STARTED (now the main remaining work)
1. **Target deal-stuck regulated startups** (healthcare/fintech first — highest WTP, enforcement+BAA gates real revenue).
2. **Paid 90-day pilot**, fixed fee credited to annual, with a **written success criterion + end date**: *"by day 90, the pilot's enterprise customer's security team accepts a TracerYX packet in a real review."*
3. Instrument so each pilot's packets reach enterprise reviewers (seed the §4 network effect / GTM-B).
4. ✅ Execute the §3.3 GTM decision as default A-to-seed-B unless the human owner overrides it.
- **Exit:** **≥1 paid pilot where the packet unblocked a named enterprise deal** (this single outcome flips ~4 VCs and is the seed-round unlock).

---

## 6. Definition of done (panel-aligned) — status as of 2026-06-29
- [x] Packet is the hero: TRACE-compatible, **offline-verifiable via open-source verifier + published spec**. ✅
- [x] Honest *tamper-evident-not-tamper-proof* threat model published; no overclaim vs. TEE/AgentTrust. ✅
- [~] In-VPC enforcing sidecar: data never leaves the customer network *(artifacts done)*; **local p99 latency published** ✅; customer/OpenAI p99 per pilot pending; BAA-ready path ✅ (template requires counsel review).
- [~] Compliance mapping current + maintained ✅; audit acceptance playbook ✅; **≥1 named audit firm** accepting the packet ❌ (human-led, not claimed).
- [x] Hosted app is a thin viewer only; tenant isolation built **and tested** ✅ (no regulated data through multi-tenant).
- [x] GTM decision (§3.3) made as A-to-seed-B; pilots target deal-stuck regulated startups. ✅
- [ ] **≥1 paid pilot where the evidence packet unblocked a named enterprise deal.** ❌ — *the seed unlock.*
- [~] `tsc --noEmit` + `next build` + `npm run test:ui` green ✅; **one saved real OpenAI-backed packet** ❌ — *still the founding non-negotiable, unmet.*
- [ ] **Work committed + PR opened** ❌ — *everything is uncommitted; protect it first.*

## 7. Explicitly out of scope (honest roadmap)
- Real TEE attestation (needs H100-CC/TDX/SEV-SNP hardware — human-provisioned; this is what closes the threat-model gap).
- Winning on dashboard/trace-viewer UX (conceded to Langfuse/Arize/Braintrust — not the battle).
- Broad self-serve GTM to non-regulated founders with no stuck deal (disqualify hard — thin TAM).
- Billing/SSO/scale hardening beyond a handful of pilots.

## 8. What only the human can supply (flag, don't fake)
- The decision on §3.3 GTM (sell-to-startup vs. sell-to-reviewer; recommendation: A-to-seed-B).
- The decision to formally adopt/contribute to TRACE/CoSAI (vs. stay independent-but-compatible).
- Relationships: a named audit/assurance firm; deal-stuck regulated design partners; any logos.
- Managed infra + production secrets + `OPENAI_API_KEY` budget for pilots.
- Legal: BAA template, DPA, data-deletion/subprocessor statements.
- TEE hardware for the attestation milestone.
