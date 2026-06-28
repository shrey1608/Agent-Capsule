# Customer Pilot Handoff

Operator-only. Do not send this file to evaluators. Send the verified reviewer zip and the message below; evaluators should start with packet-local `START_HERE.md`.

Use this when giving Agent Capsule to a founder, customer engineer, or design partner to test with their own real local agent. This is not a hosted login flow and not a canned workspace. The reviewer runs a real instrumented agent command, receives a private local review link, and returns only customer-safe evidence.

## What To Send

Send the verified handoff bundle:

| Item | When | Notes |
| --- | --- | --- |
| Reviewer-scoped packet zip | Always | Use only the zip printed by `scripts/send-customer-pilot-review.sh` or `scripts/send-customer-pilot-batch.sh`. It contains packet-local `START_HERE.md`, `handoff.md`, `ENTERPRISE_REVIEW_CHECKLIST.md`, `feedback-form.md`, and the verification manifest for that evaluator. |
| Reviewed Agent Capsule checkout, tag, or install link | When the reviewer does not already have Agent Capsule | Give the reviewed product reference separately from the packet zip so they can run the scripts locally. |
| Their own real agent app checkout | Always owned by reviewer/company | Agent Capsule does not ship their agent; the packet tells them how to run their own instrumented app. |

Do not substitute loose docs or draft packets for the verified reviewer zip. "Send only" means send no private session artifacts.

The reviewed Agent Capsule product reference must be one of: a Git tag URL, a private repo checkout URL plus exact commit, or a package/install command pinned to the reviewed release. Put that reference in the send message or the secure channel where you provide repo access; do not replace the reviewer-scoped packet with a generic README link.

Do not send private review links, review access JWTs, bearer tokens, raw `.agent-capsule` review-session directories, encrypted sidecars, local service logs, private keys, or secrets.

## What Comes Back

| Review type | Reviewer sends back | Do not ask for |
| --- | --- | --- |
| Evidence-only review | Generated `.customer-return.zip` plus its `.sha256` sidecar. | Completed feedback form, private review link, review access token, raw traces, encrypted sidecars, or logs. |
| Scored founder/customer feedback | Generated review return zip plus its `.sha256` sidecar after they complete `feedback-form.md` and run the packet return command. | The console `.customer-return.zip` as a separate attachment unless you explicitly ask for evidence-only proof. |

Verify evidence-only returns before storing them:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-customer-return-package.py" \
  reviewer.customer-return.zip \
  --sidecar reviewer.customer-return.zip.sha256 \
  --receipt-output .agent-capsule/customer-return-intake/<reviewer>-receipt.json
```

The verifier writes an `agent_capsule.customer_return_package_verification` receipt and rejects path traversal, private access tokens, encrypted sidecars, logs, missing required artifacts, and hash mismatches.

## Founder Send Card

Send this exact message with the verified zip:

```text
Agent Capsule runs locally against your real instrumented agent. There is no hosted login and no canned workspace.

1. Unzip the attached packet and open START_HERE.md first.
2. Use the command in handoff.md from your agent app checkout.
3. Open the private review link printed by the launcher, choose the policy response, and click Complete evidence package. The console creates the customer return zip as part of completion.
4. For evidence-only review, send back only the generated .customer-return.zip plus its .sha256 sidecar.
5. For scored feedback, complete feedback-form.md, run the packet return command to package the console zip plus feedback, and send back only the generated review return zip plus its .sha256 sidecar.

Do not send private review links, review access JWTs, bearer tokens, raw .agent-capsule directories, encrypted sidecars, local service logs, private keys, or secrets.
```

## Operator Send Commands

### Single Founder Send

Use this when sending one founder or design partner a real-agent customer review packet. Run it from the company agent checkout and send only the zip path printed as `Sendable customer pilot review zip`:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"
cd "$COMPANY_AGENT_CHECKOUT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-review.sh" --company "Company Name" -- npm run agent
```

The send receipt also includes `founder_send_message`, `operator_next_steps`, `return_contract`, and `expected_reviewer_return` so an operator can forward the correct instructions without exposing private review links, JWTs, logs, or raw session directories. Open the generated `agent_capsule.founder_review_send_readiness` report before forwarding the zip; it re-checks the manifest, send receipt, operator briefing, concrete product reference, private-access leakage patterns, and recipient-side packet verification.

Use `npm run agent` only when it is the real one-shot runner for the company app. If the app uses another production runner, replace only the command after `--`; keep the Agent Capsule wrapper and run it from the app checkout.

For a 25-30 reviewer cohort:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-batch.sh" \
  --batch batch-1 \
  --reviewers-file reviewers.csv \
  -- npm run agent
```

Run these from the agent application working directory when the command uses app-relative paths such as `npm run agent`, `go run ./cmd/agent`, or `cargo run --bin agent`.

For batch sends, open the generated `agent_capsule.founder_review_send_readiness` report first, then open the `agent_capsule.founder_review_batch_send_receipt` and follow `reviewer_send_plan`. It lists one exact zip per evaluator, the send message, and the expected return files. Send only those reviewer-scoped zips. Keep raw `.agent-capsule` session directories, private review links, JWTs, encrypted sidecars, local service logs, private keys, signing secrets, and internal draft packets private.

## What They Run

They need the verified packet zip, a reviewed Agent Capsule checkout/tag/install link, their real agent app checkout, Python 3.10 or newer, and Node.js 20.9 or newer. The packet contains evaluator-specific instructions and return forms for that reviewed Agent Capsule product reference. The launcher prepares the local review console automatically, then prints a private review link after the real agent records usable trace metadata.

From the Agent Capsule checkout:

```bash
export AGENT_CAPSULE_CHECKOUT="$(pwd)"
python3 -m pip install -e "$AGENT_CAPSULE_CHECKOUT/policy-engine" -e "$AGENT_CAPSULE_CHECKOUT/sdk-python" -e "$AGENT_CAPSULE_CHECKOUT/local-api" -e "$AGENT_CAPSULE_CHECKOUT/cli"
```

From their real agent app checkout:

```bash
export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"
cd "$COMPANY_AGENT_CHECKOUT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- npm run agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent
```

The command after `--` must be their real one-shot agent runner, perform one reviewable agent run, and exit. Replace `npm run agent` only if their app uses a different real runner. It must record at least one model or tool span with destination metadata and observed data classes. Long-running servers, source-checkout examples, non-customer command markers, and workflow-only traces are rejected.

## What They Do In The Console

1. Open the private review link printed by `start-local-review.sh`.
2. Confirm the console shows their real agent name and review-session run.
3. Open **Data flow**, choose a policy response, and click **Confirm selected policy**.
4. Open **Evidence** and click **Complete evidence package**. This creates the evidence package, customer report, signed trust record, and customer return zip in one flow.

For evidence-only review, they send back only the generated `.customer-return.zip` and `.sha256` sidecar.

For scored founder/customer feedback, they complete `feedback-form.md` and package the console zip:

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

For scored founder/customer feedback, they send back only the generated review return zip and `.sha256` sidecar.

## Enterprise Buyer Packet

Customer review evidence can be ready before enterprise release evidence is ready. The console’s **Enterprise release checklist** shows the gap. Enterprise buyer verification requires signed manifest/build proof, committed policy/CI evidence, signed trust record, buyer packet creation, and recipient verification:

```bash
python3 scripts/verify-enterprise-buyer-packet.py "$ENTERPRISE_BUYER_PACKET_ZIP" \
  --require-public-signature \
  --require-agentrust-public-baseline
```

Agent Capsule does not claim third-party AgentTrust acceptance, TRACE certification, cMCP certification, SLSA/SBOM/AIBOM/CBOM certification, transparency anchoring, hardware attestation, HIPAA, SOC 2, or production authorization unless independent evidence is attached and hash-bound.

## Founder Review Claim

Do not claim broad founder readiness from a single successful review. The strict claim gate requires 25 distinct verified review-session IDs, named reviewers, real-agent evidence, same-session artifact hashes, and resolved repeated feedback themes. Until that gate passes, use the result as customer review evidence, not a market-readiness claim.
