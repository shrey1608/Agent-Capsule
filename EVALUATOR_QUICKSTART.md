# Evaluator Quickstart

Use this guide when you are testing Agent Capsule with your own real local agent. There is no hosted login and no canned workspace on the customer path.

## What You Need

- The reviewed Agent Capsule checkout, tag, or install link provided by the operator.
- The reviewer packet you received, if this is a founder/customer feedback review. It provides evaluator-specific `START_HERE.md`, `handoff.md`, and `feedback-form.md` files for that reviewed Agent Capsule product reference.
- Python 3.10 or newer.
- Node.js 20.9 or newer.
- A real agent command that initializes an Agent Capsule SDK and records at least one model or tool call with destination metadata and observed data classes.

If you received a founder/customer packet, open `START_HERE.md` first from that packet and use the populated command there.

If you do not already have Agent Capsule, the operator should provide the reviewed checkout, tag, or install link separately from the reviewer packet. The packet contains evaluator-specific instructions and return forms for that reviewed product reference.
Acceptable reviewed product references are a Git tag URL, a private repo checkout URL plus exact commit, or a package/install command pinned to the reviewed release.

If the agent is not instrumented yet, give the developer [docs/real-agent-integration.md](docs/real-agent-integration.md). It shows where to wrap model calls, tools, retrieval, HTTP egress, service runners, and policy patch application.

## What You Should See In A Real-Agent Review

The launcher prints a private review link only after it captures a fresh trace from your real instrumented agent with destination metadata and observed data classes. Synthetic examples and source-checkout smoke tests are excluded from customer evidence. The console then binds the visible run id, trace id, review-session id, evidence hashes, TRACE claim, gateway claim, and enterprise trust record to that same session.

Terminology: the private review link is secret local access and must not be shared. TRACE claim JWT and gateway claim JWT files are evidence artifacts; share them only with their `.sha256` sidecars, preferably inside the generated return or buyer zip.

## Run The Review

If you received a packet, run the packet-local command first. Use this local checkout setup only when you are setting up Agent Capsule directly.

From the Agent Capsule checkout, save the checkout path:

```bash
export AGENT_CAPSULE_CHECKOUT="$(pwd)"
```

Before the first run, make sure the real agent app can import the Agent Capsule SDK it uses. For Python source checkouts, install the local Python packages together:

```bash
python3 -m pip install -e "$AGENT_CAPSULE_CHECKOUT/policy-engine" -e "$AGENT_CAPSULE_CHECKOUT/sdk-python" -e "$AGENT_CAPSULE_CHECKOUT/local-api" -e "$AGENT_CAPSULE_CHECKOUT/cli"
```

For TypeScript, Go, Java, or Rust agents, follow the SDK setup in the root `README.md`. The customer pilot doctor checks command shape, app-relative files, package scripts, and production handoff policy; it does not run the agent or prove SDK imports.

Then move to the app checkout that contains the real agent. Run the customer pilot doctor with the same command you plan to review. The doctor runs the lower-level preflight helper, validates the executable, app-relative files, package scripts, and production handoff policy without running the agent, then writes an `agent_capsule.customer_pilot_doctor_receipt`.

```bash
export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"
cd "$COMPANY_AGENT_CHECKOUT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- npm run agent
```

If the doctor passes, run the review launcher from the same app directory. The launcher preserves this working directory for app-relative commands while it starts the Agent Capsule console and local review service from `AGENT_CAPSULE_CHECKOUT`. It also reruns the customer pilot doctor before executing the agent, so direct launcher usage still produces safe doctor/preflight receipts and blocks non-customer command markers.

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent
```

Use a command that performs one reviewable agent run and exits. Do not pass a long-running server/dev command like `npm run dev`, `uvicorn`, or a worker loop. For service agents, create a small runner that invokes one workflow and exits. Use the command that starts your instrumented agent after `--`. For example:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python agent.py
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- node dist/agent.js
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- go run ./cmd/agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- java -cp build/classes com.company.Agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- cargo run --bin agent
```

## What Success Looks Like

The terminal prints a private review link only after the command creates a usable real Agent Capsule trace. The link is scoped to this local review session.

A valid review run must create at least one `model_call` or `tool_call` span, include `destination_id`, record destination metadata, and include observed data classes. Workflow-only traces are rejected.

### Data-Class Classification Contract

The private review link is printed only when the new trace contains non-empty observed data classes. Agent Capsule can infer common names such as `email`, `account_id`, `account_notes`, `medical_context`, and `operational_metadata`, but production integrations should annotate fields explicitly instead of relying only on naming heuristics.

Use the SDK mechanism for your runtime:

| Runtime | Preferred classification path |
| --- | --- |
| Python | Dataclass field metadata `agent_capsule_data_classes`, or SDK classifier helpers around model/tool payload values. |
| TypeScript | `classified(value, ["data_class"])` or Zod-based field annotations. |
| Go | Struct tags for field classification, or structured map keys that match the supported vocabulary. |
| Java | Field annotations for production objects, or structured map keys for simple runners. |
| Rust | Serde JSON fields using supported vocabulary; derive-style annotation is not part of this release. |

After a failed run, inspect the latest trace and confirm each useful model/tool span has data-class metadata:

```bash
TRACE_DIR="$(find "$COMPANY_AGENT_CHECKOUT/.agent-capsule/review-sessions" -maxdepth 2 -type d -name traces | sort | tail -n 1)"
PYTHONPATH="$AGENT_CAPSULE_CHECKOUT/cli/src:$PYTHONPATH" \
  python3 -m agent_capsule_cli trace list --trace-dir "$TRACE_DIR"
```

If the trace has spans but no data classes, wrap the payload fields before the model/tool call and rerun the same `start-local-review.sh -- npm run agent` command, replacing only the command after `--` when your app uses another real one-shot runner.

In the browser:

- The first connected screen shows your real agent name, not a canned workspace.
- No login page appears.
- The address bar no longer shows secret access material after load.
- The run list contains only the isolated review-session traces for this launch.
- Raw prompts, documents, model outputs, and tool payloads are not shown in the browser.
- The proof screen can complete the evidence package, policy patch, customer report, TRACE claim, gateway claim, and enterprise trust record.

## Create Customer-Safe Proof

In the console:

1. Open **Data flow**.
2. Choose the policy response.
3. Click **Confirm selected policy**.
4. Open **Evidence**.
5. Click **Complete evidence package** to generate the customer-safe evidence package, customer report, and customer return zip. Verifier artifacts such as the signed trust record are generated alongside them when the review is eligible.

| Review type | Send back |
| --- | --- |
| Evidence-only review | Share only the generated `.customer-return.zip` file and its `.sha256` sidecar. |
| Scored founder/customer feedback | Generated review return zip and its `.sha256` sidecar after you complete `feedback-form.md` and run the packet return command below. |

For evidence-only review, share only the generated `.customer-return.zip` and its `.sha256` sidecar.

If you received a founder/customer review packet with `feedback-form.md`, fill that form out first. Then use the console `.customer-return.zip` as the evidence input to the packet's return command:

```bash
export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"
export CUSTOMER_RETURN_ZIP="<paste exact path from Customer handoff panel>"
export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py" \
  --feedback-form "$PACKET_DIR/feedback-form.md" \
  --artifact-root "$ARTIFACT_ROOT" \
  --customer-return-zip "$CUSTOMER_RETURN_ZIP"
```

`ARTIFACT_ROOT` is the app checkout that contains `.agent-capsule/review-sessions`. With `--customer-return-zip`, the packager imports the console-generated safe artifacts into that root before binding them to your completed feedback form.

For scored founder/customer feedback, send back only the generated review return zip and its `.sha256` sidecar. The console `.customer-return.zip` is customer-safe evidence, but it does not include your completed feedback form and should not be sent as a second attachment unless the operator explicitly asks for evidence-only proof.

Share only customer-safe artifacts, generated return zips, or verified buyer packets. Do not share review access JWTs, bearer tokens, private review links, raw `.agent-capsule` review-session directories, encrypted payload sidecars, local service logs, secrets, or private keys. TRACE claim JWT and gateway claim JWT files are verifier claim artifacts; they do not grant console access and are share-safe only with their `.sha256` sidecars.

## If No URL Is Printed

Do not switch to the source-checkout example for customer review. Fix the real agent instrumentation first.

Common causes:

- The command exited before creating a trace.
- The agent did not initialize `Capsule`.
- No model or tool wrapper ran.
- Destination metadata was missing.
- Observed data classes were empty.

If a legitimate command uses a path segment or filename that looks like an internal smoke-test, fixture, or example runner, create a neutral wrapper path/name for the review command. Words embedded inside normal business terms are not blocked. The customer path blocks explicit non-customer markers to prevent source-checkout examples from being counted as customer evidence.

Quick check:

```bash
TRACE_DIR="$(find "$COMPANY_AGENT_CHECKOUT/.agent-capsule/review-sessions" -maxdepth 2 -type d -name traces | sort | tail -n 1)"
PYTHONPATH="$AGENT_CAPSULE_CHECKOUT/cli/src:$PYTHONPATH" \
  python3 -m agent_capsule_cli trace list --trace-dir "$TRACE_DIR"
```

If the launcher printed a trace-store path, use that exact `.agent-capsule/review-sessions/<session-id>/traces` path instead.

## No-Login Auth Model

`start-local-review.sh` creates a private review link backed by short-lived local access (`jwt=...` in the launch URL) after a useful real-agent trace exists. Treat the link and JWT as secret local access. The console removes the JWT from the address bar after load and uses it only for the local review service. Rerun `start-local-review.sh` for a fresh link, and press `Ctrl-C` in that terminal to stop the console and local service. This is localhost evaluator access, not SSO/RBAC, production workload identity, or buyer public verification.
