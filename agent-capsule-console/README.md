# Agent Capsule Console

Open local console for reviewing AI agent runs, data movement, policy decisions, and customer-safe evidence without exposing plaintext prompts, documents, outputs, tool payloads, secrets, or user identifiers.

This is a developer console README. Founder/customer reviewers should use packet-local `START_HERE.md` or `EVALUATOR_QUICKSTART.md`; do not send this file as the primary handoff.

The console is intended for authenticated local review, not a hosted login flow. `start-local-review.sh` records the real agent run, issues a signed bearer JWT through the loopback-only local review service, and opens the console against that same isolated review session.

## Stack

- Next.js App Router
- TypeScript
- Tailwind CSS
- shadcn/ui-style primitives
- Playwright browser tests

## Run Locally

Requires Node.js 20.9 or newer.

```bash
npm ci
npm run build
npm run start -- --port 3022
```

Open:

```text
http://127.0.0.1:3022
```

Without a private review link, the console opens to a runtime connection state. It will not silently display fixture data as a real workspace.

## TracerYX Runtime SaaS

The authenticated TracerYX product is served under `/runtime`. The `/runtime` entry route redirects directly to signup or the dashboard instead of rendering a landing page. It is separate from the local review console at `/`.

For local evaluation without an LLM provider:

```bash
TRACERYX_ALLOW_LOCAL_AGENT=1 \
TRACERYX_RUNTIME_DATA_NAMESPACE=manual \
TRACERYX_JWT_SECRET=local-runtime-secret \
npm run dev -- --port 3021
```

Open `http://127.0.0.1:3021/runtime/signup`, create a workspace, run a protected agent, inspect the lineage graph, create an external review link, submit a reviewer blocker, download the signed evidence packet, download the reviewer packet, and open the public verify link.

The reviewer packet is available from the dashboard and from:

```text
/api/traceryx/reviewer-packet
```

It is generated from persisted runs, signed evidence hashes, public verification paths, policy settings, captured reviewer blockers, categorized missing-proof themes, and a review-loop snapshot with readiness, next actions, and human-only validation gaps. It intentionally excludes password hashes, private signing keys, raw prompts, and raw tool payloads.

External reviewers can use tokenized links under `/runtime/review/<token>` to inspect safe lineage, egress ledger, boundary decisions, control mapping, public verification links, missing-proof themes, and download the safe reviewer packet JSON without a workspace login. The token is shown only when the link is created; generate a fresh link when you need to send another reviewer.
New external review links require the launch checklist to be clear, including no unresolved critical-priority or blocked-verdict reviewer objections. Closing reviewer feedback requires a resolution note so the packet records what changed or which human-only proof remains outstanding.

For provider-backed tool-loop execution, configure `VERCEL_OIDC_TOKEN` or `AI_GATEWAY_API_KEY`. Set `TRACERYX_MODEL` when you need a specific AI Gateway model. Without provider credentials, hosted production should fail closed instead of silently pretending that an LLM ran.

Runtime data is written under `.traceryx-runtime/<namespace>/` for local evaluation and tests. Use a managed database adapter before hosting multi-tenant enterprise data.

## Connect A Real Local Run

The one-command review path should be launched from the real agent application's working directory, while `AGENT_CAPSULE_CHECKOUT` points back to this repository:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export COMPANY_AGENT_CHECKOUT="$HOME/src/company-agent"
cd "$COMPANY_AGENT_CHECKOUT"

bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- npm run agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent
```

Use the populated command from the generated handoff packet. If you are running directly, use the command that starts the company's real one-shot instrumented agent, for example `npm run agent`, `python agent.py`, `go run ./cmd/agent`, or `cargo run --bin agent`. The command must initialize Agent Capsule and record at least one model/tool call with destination metadata and observed data classes. The start script records into a fresh `.agent-capsule/review-sessions/<session-id>/traces` store and points the private review link at that same store, so prior traces do not appear in a founder or customer review. For manual operation, use two terminals.
Run the launcher from the agent application's working directory when the command uses app-relative paths; the launcher preserves that directory for the agent command while starting the Agent Capsule console and local review service from this checkout.
`customer-pilot-doctor.sh` is the public founder/customer gate. It runs the lower-level `preflight-local-review.sh` helper and writes the customer pilot doctor receipt before the launcher reruns it.

For model/tool/retrieval/HTTP wrapper placement, one-shot service runners, framework adapters, policy patch workflow, and missing private review link diagnosis, see [../docs/real-agent-integration.md](../docs/real-agent-integration.md).

Terminal 1 starts the production console:

```bash
cd agent-capsule-console
npm ci
npm run build
npm run start -- --port 3022
```

Use `npm run dev -- --port 3022` only for local UI development.

Terminal 2 records your real local agent and opens a session-scoped console URL. Run this from the agent application's working directory so app-relative commands still resolve:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export COMPANY_AGENT_CHECKOUT="$HOME/src/company-agent"
cd "$COMPANY_AGENT_CHECKOUT"

source "$AGENT_CAPSULE_CHECKOUT/ci/python-env.sh"
TRACE_DIR="$COMPANY_AGENT_CHECKOUT/.agent-capsule/review-sessions/manual/traces"
PYTHONPATH="$AGENT_CAPSULE_CHECKOUT/cli/src:$PYTHONPATH" python3 -m agent_capsule_cli run --mode observe --trace-dir "$TRACE_DIR" -- \
  npm run agent

PYTHONPATH="$AGENT_CAPSULE_CHECKOUT/cli/src:$PYTHONPATH" python3 -m agent_capsule_cli view \
  --console-url http://127.0.0.1:3022 \
  --trace-dir "$TRACE_DIR" \
  --evaluation-company "Your Company" \
  --keep-alive \
  --no-open
```

Open the printed private review link. It includes a loopback local service URL and a `jwt` query parameter. Review JWTs default to 120 minutes and are capped at 8 hours. After the page loads, the console removes the sensitive JWT parameter from the address bar.

Internal developer source-checkout validation is intentionally separate from this founder/customer path and must not be used for founder or customer scoring.

## Product Flow

1. Connect the runtime from the signed `start-local-review.sh` URL.
2. Review the workspace release verdict.
3. Inspect the connected run from your own local trace store.
4. Inspect run ID, trace ID, spans, findings, data classes, destinations, and policy status.
5. Choose a policy response: allow destination, allow reviewed classes, redact fields, require human approval, or block tool.
6. Click **Complete evidence package** to generate the evidence package, verify its hash, build the customer report, write TRACE and gateway claim JWT evidence artifacts, sign the enterprise trust record, and create the customer return zip for eligible real customer-agent runs.
7. Send the customer return zip and its `.sha256` sidecar for evidence-only proof, or package that console zip with `feedback-form.md` when scored founder/customer feedback is requested.

The connected review path writes encrypted payload sidecars locally and returns only safe trace metadata and privacy maps to the browser. The evidence flow also writes a proposed policy patch artifact, customer report, TRACE claim JWT, gateway claim JWT, signed trust record, and CI command next to the active trace store; it does not commit policy changes for you.

For company agents, the console does not fabricate browser-run scenarios. Record a fresh run with `bash scripts/start-local-review.sh -- npm run agent`, replacing only the command after `--` when needed, then refresh the signed console URL.

## Local Review Service

The console reads the local service URL and `jwt` query parameters from the private review link, stores the JWT in session storage, then removes the sensitive query parameter. Requests use the bearer JWT and call the loopback-only local review service for session metadata, runs, timelines, privacy maps, replay metadata, manifest metadata, evidence packages, verification, and customer reports. The console treats `GET /session` from the local review service as the source of truth for the private local review session; customer proof requires `customer_proof_allowed` from a server-verified external-evaluator JWT with verified session binding. Raw diagnostic sessions can inspect safe metadata but cannot generate customer proof artifacts.

Developer-only source-checkout validation endpoints:

```text
GET /session
POST /live-agents/:agent_id/run
POST /live-agents/:agent_id/scenario-suite
```

These endpoints are for validating the bundled Claims Triage source checkout. They are not the founder/customer path.
The production console always hides bundled source-checkout controls. Developer validation is available only through
`scripts/start-source-checkout-example.sh`, which starts the console in dev mode with
`NEXT_PUBLIC_AGENT_CAPSULE_SOURCE_CHECKOUT_EXAMPLES=1`. If a review session only contains bundled source-checkout
runs, the production console shows a blocking panel and asks for a real `start-local-review.sh -- npm run agent` run, replacing only the command after `--` when needed.

Evidence endpoints:

```text
POST /runs/:run_id/evidence-package
GET /evidence-packages/latest
GET /evidence-packages/:package_id/verify
GET /evidence-packages/:package_id/customer-report
GET /evidence-packages/:package_id/trust-record
```

With `scripts/start-local-review.sh`, generated artifacts are stored next to the isolated review-session trace store:

```text
.agent-capsule/review-sessions/<session-id>/evidence/<package_id>.json
.agent-capsule/review-sessions/<session-id>/evidence/<package_id>.json.sha256
.agent-capsule/review-sessions/<session-id>/policy-patches/<package_id>.policy-patch.yaml
.agent-capsule/review-sessions/<session-id>/policy-patches/<package_id>.policy-patch.yaml.sha256
.agent-capsule/review-sessions/<session-id>/customer-reports/<package_id>.customer-report.json
.agent-capsule/review-sessions/<session-id>/customer-reports/<package_id>.customer-report.json.sha256
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.trace-claim.jwt
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.trace-claim.jwt.sha256
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.gateway-claim.jwt
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.gateway-claim.jwt.sha256
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.enterprise-trust-record.json
.agent-capsule/review-sessions/<session-id>/trust-records/<package_id>.enterprise-trust-record.json.sha256
```

The trust-record endpoint refuses bundled source-checkout evidence and signs only records where `agent_under_test.execution_mode` is `real_agent` and `agent_under_test.evaluation_path` is `customer_real_agent`. Its TRACE and gateway JWTs are verifier-facing claims for external workflows, not claims of third-party TRACE or cMCP certification.

If the local review service is manually pointed at `.agent-capsule/traces`, the same artifact folders are written under `.agent-capsule/evidence/`, `.agent-capsule/policy-patches/`, `.agent-capsule/customer-reports/`, and `.agent-capsule/trust-records/`.

## Privacy Behavior

The console renders safe metadata by default. Founder/customer review hides raw payload reveal controls. Developer
source-checkout validation can expose the local reveal workflow only when the source-checkout examples flag is enabled
and the local review service is started with `--enable-payload-reveal`; local reveal actions are audited by the service.

## Build And Test

```bash
npm run build
npx playwright install chromium
npm run test:ui
```

If the default test port is already in use, set `PLAYWRIGHT_PORT`, `PLAYWRIGHT_HOST`, or `PLAYWRIGHT_BASE_URL`.
