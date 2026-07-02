# TracerYX — Next Steps (dev handoff)

**Audience:** the dev completing pilot-push readiness. This file is self-contained — you don't need the prior conversation.
**State as of 2026-07-02:** branch `codex/traceryx-runtime-cleanup`, clean tree, HEAD `7ebb658`. All gates verified green: `tsc --noEmit` ✅ · `npm run build` ✅ · `npm run test:ui` 8/8 ✅ · `python3 scripts/oss-security-posture-audit.py` ✅ · `python3 scripts/release-readiness-audit.py` ✅.

---

## Already done — do NOT redo

- TracerYX runtime in `agent-capsule-console/`: boundary enforcement (allow/redact/hash/block), tool registry, OTLP emit + ingest, Ed25519-signed hash-chained evidence packets (`traceryx.evidence.v2`), TRACE-compatible trust-record projection (`lib/traceryx/trace-claim.ts`), org API keys, rate limiting, health endpoint, tenant-isolation Playwright test.
- Offline verification: CLI `agent-capsule-console/bin/traceryx-verify.mjs` + static page `public/traceryx-offline-verifier.html` (both now tracked — a `.gitignore` bug that excluded `bin/` was fixed in `831c747`).
- Sidecar packaging: `Dockerfile`, `.dockerignore`, `.env.example`, `deploy/sidecar/{k8s-sidecar.yaml,docker-compose.yml,README.md}`.
- Docs: `docs/TRACERYX_PACKET_SPEC.md`, `docs/TRACERYX_THREAT_MODEL.md`, `docs/SIDECAR_DEPLOYMENT.md`, `docs/PILOT_ONBOARDING.md`, `docs/SECURITY_REVIEW_PACKET.md`, `docs/PILOT_ACCEPTANCE_PLAYBOOK.md`, `docs/PILOT_BAA_TEMPLATE.md`, `docs/REPO_STRUCTURE.md`, `docs/LATENCY_REPORT.json` (measured, local-deterministic).
- Root `README.md` front door rewritten for clients (`7ebb658`). **The legacy Agent Capsule body below the divider must stay intact** — `scripts/release-readiness-audit.py` and `scripts/oss-security-posture-audit.py` enforce exact strings in it.

## Guardrails (read before touching anything)

1. **Never fake evidence.** No synthetic "real runs," no fabricated attestation, no invented latency numbers. If a proof artifact doesn't exist yet, the docs must say so.
2. **Don't edit the legacy README body or `LIMITATIONS.md` wording** without running both audit scripts — they gate exact phrases.
3. **Don't commit secrets.** `.env` is ignored; keep it that way. Signing keys live in the runtime data dir, which is ignored.
4. **Run the full gate before every push** (see "Gate commands" at the bottom).

---

## P0 — before any push to GitHub

### T1. Decide repo visibility & separate internal docs  **[BLOCKED ON FOUNDER DECISION]**
**Why:** These tracked files will be pushed to `github.com/tanayp123/Agent-Capsule` and contain internal strategy (competitive analysis vs. AgentTrust, pricing, reviewer-panel verdicts): `FOUNDER_EVALUATION.md`, `design.md`, `script.md`, `agent-capture-master.md`, `OPERATOR_SEND_GUIDE.md` (and the previous strategy version of `plan.md`, still in git history at `469df02`). If the repo is public, competitors get the playbook.
**Founder decides one of:**
- **(a) Repo stays private for pilots** → no file moves needed; done. (Simplest; recommended for now.)
- **(b) Repo goes public** → git history must not contain the strategy docs. `git rm --cached` is NOT enough — history retains them. Create a fresh public repo (or squash-init a new root commit) containing only the client-facing tree, and move internal docs to a private location first.
**If (b), also:** move `FOUNDER_EVALUATION.md`, `OPERATOR_SEND_GUIDE.md`, `design.md`, `script.md`, `agent-capture-master.md` out, and update the scripts that reference them (`scripts/preflight-founder-evaluation.sh`, `scripts/release-readiness-audit.py`, `scripts/oss-security-posture-audit.py`, `scripts/start-local-evaluation.sh`, and their pytest files) in the same change so CI stays green.
**Acceptance:** founder has chosen (a) or (b); if (b), a public repo exists whose full history contains zero internal strategy docs, and all audit gates pass.

### T2. Capture the first real provider-backed run + ship the sample-packet demo  **[NEEDS `OPENAI_API_KEY` FROM FOUNDER]**
**Why:** Every run ever recorded is the `local-deterministic-loop` fallback. The founding rule ("every number on screen comes from a real agent run") is unproven, and the 60-second reviewer demo needs a real packet.
**How:**
```bash
cd agent-capsule-console
cp .env.example .env   # set TRACERYX_JWT_SECRET (openssl rand -base64 48) and OPENAI_API_KEY; leave TRACERYX_ALLOW_LOCAL_AGENT=0
npm run dev -- --port 3021
# In the UI: signup → run the "prompt-injection" scenario (shows a real block) → download the evidence packet
# Also fetch the public key: curl -s http://127.0.0.1:3021/api/traceryx/trust/public-key
```
Verify the run is real: the packet's `run.source` must be `"openai-chatgpt"` (not `local-deterministic-loop`), with nonzero `gen_ai.usage.*` token counts in the model spans.
Then create the repo demo:
1. Add `examples/verify-demo/` containing the downloaded `sample-packet.json` + `public-key.pem` (**confirm the packet contains no raw payloads** — the spec says it never does; spot-check).
   - Note: root `.gitignore` ignores `*.pem` — add an exception `!examples/verify-demo/public-key.pem` (a public key is not a secret).
2. Add a short `examples/verify-demo/README.md` with the one-liner:
   ```bash
   cd agent-capsule-console && npm ci
   npm run verify:packet -- ../examples/verify-demo/sample-packet.json --public-key ../examples/verify-demo/public-key.pem --json
   ```
3. Link the demo from the root README front section ("Verify a real packet in 60 seconds").
**Acceptance:** a fresh clone can run the verify one-liner and see `"verified": true`; the committed packet's `run.source` is `openai-chatgpt`.

### T3. Reconcile the provider story across docs  **[NEEDS FOUNDER CONFIRMATION]**
**Why:** The committed code runs OpenAI `gpt-5.5` (`lib/traceryx/openai-loop.ts`), but older project docs and the original product goal specify Claude `claude-opus-4-8` via `@anthropic-ai/sdk` as a non-negotiable. A security-minded design partner will notice the contradiction.
**Founder confirms:** OpenAI is the deliberate provider going forward (it was committed in `469df02`), OR revert to Claude.
**Then:** sweep `PRD.md`, `agent.md`, root/console READMEs, pilot docs, and the pitch/landing copy so they all name the same provider; if multi-provider is the story, say "provider-pluggable tool loop (OpenAI today)" everywhere.
**Acceptance:** `grep -ri "claude-opus\|anthropic" --include=*.md .` returns only honest references (e.g., roadmap/history), and no doc claims a provider the code doesn't use.

### T4. Git housekeeping before push
```bash
rm -f .git/gc.log && git prune && git gc
```
**Acceptance:** `git gc` runs clean; push to origin succeeds.

---

## P1 — before the first external pilot

### T5. Sidecar dry-run in a clean environment
**Why:** The deploy templates exist but have never been rehearsed outside the dev machine. The pilot pitch is "runs in your VPC" — prove it once internally.
**How:** On a clean machine/VM (not your laptop): `docker build` the console image, bring up `deploy/sidecar/docker-compose.yml`, run a scenario (real key or explicitly-labeled local mode), download the packet, verify it offline with the CLI from a *different* machine. Fix whatever breaks; update `docs/SIDECAR_DEPLOYMENT.md` with any missing steps.
**Acceptance:** documented start-to-verified-packet walkthrough executed on a machine with no prior repo state.

### T6. Live-provider latency report
**Why:** `docs/LATENCY_REPORT.json` is honest but measures the local-deterministic path only (request p99 ≈ 152ms; boundary overhead ≈ 0–1ms — quote the boundary number, it's genuinely good). The playbook requires a live-provider report per pilot environment.
**How:** with `OPENAI_API_KEY` set, `npm run measure:latency` against a provider-backed instance; save as `docs/LATENCY_REPORT_LIVE.json` with the same honest labeling; reference it from `docs/SIDECAR_DEPLOYMENT.md`.
**Acceptance:** a tracked live-provider report exists and is linked from the deployment doc.

### T7. Update the landing page (separate repo — `traceryx-landing` on Vercel)  **[COORDINATE WITH FOUNDER/TANAY]**
**Why:** It still reads as a pure waitlist for a future sidecar; the sidecar + verifier + pilot kit now exist, so the copy can finally be true.
**What:** keep the waitlist, add: link to the repo quickstart (or private-access instructions per T1), the "verify a packet in 60 seconds" demo (T2), and the pilot playbook framing (90-day paid pilot, fee credited to annual). Remove/soften any claim the product doesn't meet — check "no agent code changes" against `docs/PILOT_ONBOARDING.md` integration-path honesty (OTel-native = config change; non-instrumented = one-time setup).
**Acceptance:** every landing-page claim maps to something in the repo a reviewer can check.

---

## P2 — during pilots (don't block the push on these)

- **T8. Internal-docs restructure** (if T1 = private): move internal working docs to `docs/internal/` and update the 7+ script references — coordinated half-day change; run full gates after.
- **T9. Postgres adapter** (`DATABASE_URL` is already reserved in `.env.example`): only needed if the hosted viewer ever holds real multi-tenant customer data. The file-backed store is fine for single-tenant sidecar pilots.
- **T10. Human/GTM (not dev):** audit-firm packet acceptance, BAA counsel review, design-partner outreach, pricing one-pager from `docs/PILOT_ACCEPTANCE_PLAYBOOK.md`.

---

## Definition of "pilot-pushable" (check all before sharing the repo)

- [ ] T1 decided; no internal strategy in whatever remote clients can see (including history).
- [ ] T2 done: committed sample packet with `run.source: "openai-chatgpt"` + 60-second verify demo works from a fresh clone.
- [ ] T3 done: one consistent provider story across code, docs, landing, pitch.
- [ ] T4 done: clean push to origin.
- [ ] All gates green (below).

## Gate commands (run all before any push)

```bash
cd agent-capsule-console
npx tsc --noEmit && npm run build && npm run test:ui
cd ..
python3 scripts/oss-security-posture-audit.py
python3 scripts/release-readiness-audit.py
```
