# Operator Send Guide

Use this guide when you are preparing Agent Capsule for a founder, customer engineer, or enterprise reviewer. Evaluators should start with `EVALUATOR_QUICKSTART.md` or the packet-local `START_HERE.md`.

## What To Send

Send the verified handoff bundle: the reviewer-scoped packet zip printed by the send wrapper, plus the reviewed Agent Capsule checkout/tag/install link when the reviewer does not already have Agent Capsule. For one reviewer, forward the single-send receipt's `founder_send_message`. For a cohort, forward the matching `reviewer_send_plan[].send_message` for that evaluator. Tell the reviewer to open packet-local `START_HERE.md` first. Do not attach this operator guide as the primary handoff.

The reviewed Agent Capsule product reference must be one of: a Git tag URL, a private repo checkout URL plus exact commit, or a package/install command pinned to the reviewed release. Include it beside the packet zip in the secure send channel.

"Send only the printed zip" means do not send private session artifacts: private review links, review access JWTs, bearer tokens, raw `.agent-capsule` review-session directories, encrypted sidecars, local service logs, private keys, secrets, internal draft packets, or unredacted readiness receipts.

## Return Contract

| Review type | Reviewer sends back | Operator action |
| --- | --- | --- |
| Evidence-only review | Generated `.customer-return.zip` plus its `.sha256` sidecar. | Run `scripts/verify-customer-return-package.py`, then store the customer-safe evidence; do not score it as founder feedback. |
| Scored founder/customer feedback | Generated review return zip plus its `.sha256` sidecar after `feedback-form.md` is completed and packaged with the console zip. | Run intake, status, and strict scoring commands before counting it. |

## Send One Reviewer Packet

Run the client readiness gate and export a share-safe reviewer zip:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"
cd "$COMPANY_AGENT_CHECKOUT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-review.sh" --company "Company Name" -- npm run agent
```

Run send commands from the agent application working directory when the command uses app-relative paths. Use `npm run agent` only when it is the real one-shot runner for that app; otherwise replace only the command after `--` with the app's real one-shot runner. The wrapper runs Agent Capsule's own checks from `AGENT_CAPSULE_CHECKOUT` and preserves the app directory for the real-agent command.

If the readiness gate already passed for the same command and commit:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-review.sh" \
  --company "Company Name" \
  --readiness-receipt .agent-capsule/readiness-receipts/<receipt>.json \
  -- npm run agent
```

Send only the printed zip plus any reviewed checkout/tag/install link they need. Tell the reviewer to open `START_HERE.md` first.

Open the generated `agent_capsule.founder_review_send_readiness` report before forwarding the zip. It verifies the handoff manifest, single-send receipt, operator briefing, concrete product reference, private-access leakage patterns, and recipient-side packet verification for the outbound zip.

Do not send raw `.agent-capsule` review-session directories, private review links, review access JWTs, bearer tokens, encrypted payload sidecars, local service logs, private keys, secrets, internal draft packets, or readiness receipts that were not redacted into the packet. TRACE claim JWT and gateway claim JWT files are verifier claim artifacts; they do not grant console access and are share-safe only with their `.sha256` sidecars.

Inside the console, **Complete evidence package** creates the sendable customer return zip when the run is eligible. For evidence-only proof, the reviewer can send the `.customer-return.zip` and its `.sha256` sidecar. For scored founder/customer feedback, the reviewer must complete `feedback-form.md`, package it with the console zip using `scripts/package-customer-review-return.py --customer-return-zip`, and send only the generated review return zip plus its `.sha256` sidecar.

## Verify Before Sending

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-founder-review-packet.py" \
  .agent-capsule/founder-review-exports/<packet>.zip
```

The verifier checks the export manifest, packet-local instructions, readiness receipt redaction, reviewer privacy flags, and unsafe token/private-key/payload/log leakage. The send wrappers run this verifier before writing send receipts.

To re-check one generated founder/customer packet and its send receipt together:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-founder-review-send-readiness.py" \
  --manifest .agent-capsule/handoffs/<packet-dir>/manifest.json \
  --send-receipt .agent-capsule/founder-review-send-receipts/<send-receipt>.json \
  --output .agent-capsule/founder-feedback/<packet>-send-readiness.md \
  --receipt-output .agent-capsule/founder-feedback/<packet>-send-readiness.json
```

## Send A Reviewer Cohort

Create or validate a reviewer CSV:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/create-founder-review-batch.py" \
  --write-reviewers-template reviewers.csv

python3 "$AGENT_CAPSULE_CHECKOUT/scripts/create-founder-review-batch.py" \
  --validate-cohort-only \
  --reviewers-file reviewers.csv
```

Sendable batches require 25-30 reviewers, unique packet slots, at least 25 named and distinct evaluator identities, at least 20 unique companies, at least 8 founder/operator reviewers, at least 8 technical-builder reviewers, and at least 3 buyer/security/procurement reviewers. The final claim gate also requires at least 25 distinct verified review-session IDs from returned real-agent evidence; copied forms that point to the same session do not count as 25 reviews.

Create reviewer-scoped zips:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-batch.sh" \
  --batch batch-1 \
  --reviewers-file reviewers.csv \
  -- npm run agent
```

Open the generated `agent_capsule.founder_review_send_readiness` report before sending, then open the `agent_capsule.founder_review_batch_send_receipt`. The send-readiness receipt verifies the batch manifest, batch send receipt, operator briefing, `reviewer_send_plan`, `reviewer_zips`, private-access leakage patterns, and recipient-side packet verification for every outbound zip. The batch receipt's `reviewer_send_plan` has one entry per evaluator with the exact `zip_path`, company, evaluator name, forwardable send message, and expected return files. Send one zip per evaluator. Do not send the full batch manifest to individual reviewers.

To re-check a generated cohort before forwarding it:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-founder-review-send-readiness.py" \
  --batch-manifest .agent-capsule/founder-review-batches/<batch>/manifest.json \
  --send-receipt .agent-capsule/founder-review-send-receipts/<batch-send-receipt>.json \
  --output .agent-capsule/founder-feedback/<batch>-send-readiness.md \
  --receipt-output .agent-capsule/founder-feedback/<batch>-send-readiness.json
```

This is an outbound send audit only. It does not prove any external review happened and is not a founder-readiness claim.

## Intake Returned Evidence

For evidence-only returns, verify the customer-safe return zip and outer `.sha256` sidecar before storing it:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-customer-return-package.py" \
  reviewer.customer-return.zip \
  --sidecar reviewer.customer-return.zip.sha256 \
  --receipt-output .agent-capsule/customer-return-intake/<reviewer>-receipt.json
```

The evidence-only verifier checks the outer zip sidecar, `RETURN_MANIFEST.json`, every packaged artifact hash, every packaged artifact sidecar, the required six artifact kinds, and private-access leakage patterns. It writes an `agent_capsule.customer_return_package_verification` receipt. Evidence-only returns are not founder feedback and must not be counted by the scoring gate.

When a reviewer sends back a scored feedback return package:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/intake-founder-review-return.py" \
  --return-zip reviewer-return.zip \
  --batch batch-1 \
  --artifact-root .
```

Track progress:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/founder-review-status.py" \
  --batch batch-1 \
  --send-receipt .agent-capsule/founder-review-send-receipts/<batch-send-receipt>.json \
  --verify-artifacts \
  --require-verification-summary \
  --output .agent-capsule/founder-feedback/batch-1-status.md \
  --receipt-output .agent-capsule/founder-feedback/batch-1-status-receipt.json
```

The status receipt includes `send_receipt`, `return_contract`, exact per-reviewer `send_zip`, `return_intake`, `verified_return_count`, and per-reviewer `intake_status` fields. If a returned form is not represented by an intake receipt, follow the status next action and run `$AGENT_CAPSULE_CHECKOUT/scripts/intake-founder-review-return.py` before scoring.

It also includes `batch_sendability` and returns `batch_not_sendable` when the manifest is an internal draft, lacks a passed readiness receipt, or has failed cohort quality. Do not send, score, or claim external-review progress from that batch; regenerate it with a passed readiness receipt and passing cohort before collecting returns.

## Score The Cohort

Strict scoring must verify artifact files, `.sha256` sidecars, and real-agent verification-summary binding:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/score-founder-review-batch.sh" --batch batch-1
```

Do not claim founder readiness from status reports, packet receipts, or clone-to-proof receipts. Claim only from an `agent_capsule.founder_readiness_claim_receipt` written by the strict scoring gate.

## Close Repeated Issues

Repeated blocker, confusion, SDK/runtime, or improvement themes must be fixed before the next claim. The fix backlog includes `id`, `theme_fingerprint`, and `source_feedback_digest`.

After fixing a repeated issue, write a hash-verified `agent_capsule.founder_feedback_resolved_backlog` receipt from the generated fix backlog:

```bash
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/write-founder-backlog-resolution.py" \
  --fix-backlog .agent-capsule/founder-feedback/batch-1-fix-backlog.json \
  --theme "security team needs soc2 language before a customer pilot." \
  --resolution-summary "Added buyer-facing SOC2 and security review language to the enterprise handoff." \
  --verification-command "python3 $AGENT_CAPSULE_CHECKOUT/scripts/release-readiness-audit.py" \
  --verification-artifact-path .agent-capsule/founder-feedback/resolutions/soc2-language-verification.json \
  --output .agent-capsule/founder-feedback/batch-1-resolved-backlog.json
```

The verification artifact must exist under `--artifact-root` and have a matching `.sha256` sidecar. The writer copies the current backlog item id, `theme_fingerprint`, and `source_feedback_digest` so stale receipts cannot close changed feedback.

Then rerun scoring:

```bash
bash "$AGENT_CAPSULE_CHECKOUT/scripts/score-founder-review-batch.sh" \
  --batch batch-1 \
  --resolved-backlog .agent-capsule/founder-feedback/batch-1-resolved-backlog.json \
  --verify-backlog-fixes
```

The wrapper passes `.agent-capsule/founder-review-batches/<batch>/manifest.json` to the scorer by default. A founder-readiness claim receipt is refused unless that manifest is `ready_to_send`, has passing `cohort_quality`, has a passed readiness receipt, and lists the feedback forms being counted.

## Enterprise Buyer Packets

For procurement or security review, create a recipient-verifiable buyer packet from a completed trust record. When you call it recipient-verifiable, include an Ed25519 public key and verify the exported packet with `--require-public-signature`; HMAC-only packets are internal/operator-verifiable because they require a private secret.

Prerequisites before using `--require-enterprise-ready`:

- The trust record came from a real customer-agent review session, not a source-checkout example or manual diagnostic trace.
- The enterprise pilot readiness report for that trust record is `enterprise_pilot_ready`.
- A signed manifest and required supply-chain/model/prompt/tool/retrieval/memory/HITL evidence are attached when the buyer expects release evidence.
- Use an Ed25519 public key for enterprise buyers. HMAC-only local verification is not buyer-verifiable without a private secret.

```bash
bash scripts/create-enterprise-buyer-packet.sh \
  --trust-record .agent-capsule/review-sessions/<session-id>/trust-records/<package-id>.enterprise-trust-record.json \
  --ed25519-public-key review-public-key.json \
  --require-enterprise-ready
```

Verify what the recipient will receive:

```bash
python3 scripts/verify-enterprise-buyer-packet.py \
  .agent-capsule/enterprise-buyer-packets/<packet>.zip \
  --require-public-signature
```

Use Ed25519 public-key verification for buyer packets when the reviewer needs public signature verification. HMAC-only local review JWTs are for localhost evaluator access, not public buyer verification.
