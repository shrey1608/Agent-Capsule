#!/usr/bin/env python3
"""Create a founder/customer handoff packet without using bundled examples."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_OUTPUT_ROOT = Path(".agent-capsule/handoffs")
REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from real_agent_command_policy import reject_non_real_agent_command


SHA256_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$")

FEEDBACK_TEMPLATE = """# Founder Evaluation Feedback

Evaluation date:
Evaluator name:
Company: {company}
Role:
Evaluator type: founder / developer / customer engineer / security reviewer
Agent/runtime tested:
Command used after --: {command}
Time from checkout to review console:
## Product/security review
Did the first screen show your real agent? yes/no
Did the private review link open on your real run without Agent Capsule team help? yes/no
Did anything feel canned or disconnected from your real agent? yes/no
Could you explain where data went after 5 minutes? yes/no
Could you identify a policy change to make? yes/no
Could you generate and verify customer evidence? yes/no
Real-agent verification summary path: {verification_summary}
Evidence package path:
Evidence package SHA-256:
Policy patch path:
Policy patch SHA-256:
Customer report path:
Customer report SHA-256:
TRACE claim path:
TRACE claim SHA-256:
Gateway claim path:
Gateway claim SHA-256:
Enterprise trust record path:
Enterprise trust record SHA-256:
What would block using this with a customer?
What confused you?
What felt production-ready enough for customer review?
Security/procurement concern:
Missing SDK/runtime support:
Top 3 requested improvements:
## Optional founder discovery
What would make this sticky enough to use weekly?
Would you pay for this today? no / pilot / yes
Price expectation:
"""


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return slug or "company"


def command_string(parts: list[str]) -> str:
    return " ".join(shlex.quote(part) for part in parts)


def default_product_reference() -> str:
    try:
        commit = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"
    if commit and commit != "unknown":
        return "Agent Capsule checkout at commit %s" % commit
    return "Agent Capsule checkout from the current working tree"


def verification_summary_path(readiness_receipt_payload: dict[str, Any] | None) -> str:
    if readiness_receipt_payload is None:
        return ""
    return str(readiness_receipt_payload.get("real_agent_verification_summary") or "")


def real_agent_verification(readiness_receipt_payload: dict[str, Any] | None) -> dict[str, Any] | None:
    verification = (
        readiness_receipt_payload.get("real_agent_verification")
        if readiness_receipt_payload is not None
        else None
    )
    return verification if isinstance(verification, dict) else None


def verification_artifact_path(
    readiness_receipt_payload: dict[str, Any] | None,
    artifact_key: str,
) -> str:
    verification = real_agent_verification(readiness_receipt_payload)
    artifacts = verification.get("artifacts") if verification is not None else None
    artifact = artifacts.get(artifact_key) if isinstance(artifacts, dict) else None
    return str(artifact.get("relative_path") or "") if isinstance(artifact, dict) else ""


def verification_session_dir(readiness_receipt_payload: dict[str, Any] | None) -> str:
    verification = real_agent_verification(readiness_receipt_payload)
    session_dir = str((verification or {}).get("review_session_dir") or "").strip()
    if session_dir:
        return session_dir
    session_id = str((verification or {}).get("review_session_id") or "").strip()
    return ".agent-capsule/review-sessions/%s" % session_id if session_id else ""


def reject_non_customer_command(parts: list[str]) -> None:
    try:
        reject_non_real_agent_command(parts)
    except ValueError as exc:
        raise SystemExit("Founder handoff packets require a real agent command; %s" % exc) from exc


def validate_real_agent_verification(path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    verification = payload.get("real_agent_verification")
    if not isinstance(verification, dict):
        raise SystemExit("Readiness receipt %s must include real_agent_verification from verify-real-agent-review.sh" % path)
    expected = {
        "summary_type": "agent_capsule.real_agent_readiness_verification",
        "summary_version": 1,
        "status": "passed",
    }
    for key, value in expected.items():
        if verification.get(key) != value:
            raise SystemExit("Readiness receipt %s real_agent_verification must contain %s=%r" % (path, key, value))

    review_session_id = str(verification.get("review_session_id") or "").strip()
    if not review_session_id:
        raise SystemExit("Readiness receipt %s real_agent_verification must include review_session_id" % path)
    session_fragment = ".agent-capsule/review-sessions/%s/" % review_session_id

    for key in ["run_id", "package_id", "trace_dir"]:
        if not str(verification.get(key) or "").strip():
            raise SystemExit("Readiness receipt %s real_agent_verification must include %s" % (path, key))

    ci_command = str(verification.get("ci_command") or "").strip()
    if not ci_command or session_fragment not in ci_command:
        raise SystemExit("Readiness receipt %s real_agent_verification must bind the CI command to %s" % (path, session_fragment))

    artifacts = verification.get("artifacts")
    if not isinstance(artifacts, dict):
        raise SystemExit("Readiness receipt %s real_agent_verification must include artifacts" % path)
    for key in [
        "evidence_package",
        "policy_patch",
        "customer_report",
        "enterprise_trust_record",
        "trace_claim",
        "gateway_claim",
    ]:
        artifact = artifacts.get(key)
        if not isinstance(artifact, dict):
            raise SystemExit("Readiness receipt %s real_agent_verification artifact %s is missing" % (path, key))
        relative_path = str(artifact.get("relative_path") or "")
        sha256 = str(artifact.get("sha256") or "")
        if session_fragment not in relative_path:
            raise SystemExit("Readiness receipt %s artifact %s must be from %s" % (path, key, session_fragment))
        if not SHA256_PATTERN.match(sha256):
            raise SystemExit("Readiness receipt %s artifact %s must include a full sha256:<64 hex> digest" % (path, key))
    return verification


def load_readiness_receipt(
    path: Path,
    command: str,
    command_parts: list[str] | None = None,
) -> dict[str, Any]:
    if not path.exists():
        raise SystemExit("Readiness receipt does not exist: %s" % path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("Readiness receipt is not valid JSON: %s" % path) from exc
    if not isinstance(payload, dict):
        raise SystemExit("Readiness receipt must be a JSON object: %s" % path)

    expected = {
        "receipt_type": "agent_capsule.client_readiness_receipt",
        "receipt_version": 1,
        "gate": "scripts/client-readiness-check.sh",
        "status": "passed",
    }
    for key, value in expected.items():
        if payload.get(key) != value:
            raise SystemExit("Readiness receipt %s must contain %s=%r" % (path, key, value))

    git_commit = str(payload.get("git_commit") or "").strip()
    if not git_commit or git_commit == "unknown":
        raise SystemExit("Readiness receipt %s must include a concrete git_commit" % path)

    receipt_argv = payload.get("agent_command_argv")
    if command_parts is not None and receipt_argv is not None:
        if not isinstance(receipt_argv, list) or any(not isinstance(part, str) for part in receipt_argv):
            raise SystemExit("Readiness receipt %s has invalid agent_command_argv" % path)
        if receipt_argv != command_parts:
            raise SystemExit("Readiness receipt %s was generated for a different agent command" % path)
    elif payload.get("agent_command") != command:
        raise SystemExit("Readiness receipt %s was generated for a different agent command" % path)

    validate_real_agent_verification(path, payload)
    return payload


def render_enterprise_review_checklist(
    company: str,
    command: str,
    created_at: str,
    feedback_path: Path,
    product_reference: str,
    readiness_receipt: Path | None = None,
    readiness_receipt_payload: dict[str, Any] | None = None,
) -> str:
    receipt_text = (
        readiness_receipt.as_posix()
        if readiness_receipt is not None
        else "not attached - internal draft until client readiness passes"
    )
    receipt_status = (
        str(readiness_receipt_payload.get("status"))
        if readiness_receipt_payload is not None
        else "draft_missing_readiness_receipt"
    )
    receipt_commit = (
        str(readiness_receipt_payload.get("git_commit"))
        if readiness_receipt_payload is not None
        else "not attached"
    )
    verification = (
        readiness_receipt_payload.get("real_agent_verification")
        if readiness_receipt_payload is not None and isinstance(readiness_receipt_payload.get("real_agent_verification"), dict)
        else None
    )
    artifacts = verification.get("artifacts") if isinstance(verification, dict) and isinstance(verification.get("artifacts"), dict) else {}
    verified_session = str(verification.get("review_session_id")) if isinstance(verification, dict) else "not attached"
    verified_ci = str(verification.get("ci_command")) if isinstance(verification, dict) else "not attached"
    verified_evidence = str((artifacts.get("evidence_package") or {}).get("relative_path") or "not attached")
    verified_trust_record = str((artifacts.get("enterprise_trust_record") or {}).get("relative_path") or "not attached")
    verified_summary = verification_summary_path(readiness_receipt_payload) or "not attached"
    verified_session_dir = verification_session_dir(readiness_receipt_payload)
    review_session_text = (
        "`%s/`" % verified_session_dir
        if verified_session_dir
        else "the same `.agent-capsule/review-sessions/.../` directory"
    )
    summary_help = (
        "If the summary field is blank, add `--verification-summary %s` to the return-package command."
        % verified_summary
        if verified_summary != "not attached"
        else "If the summary field is blank, ask Agent Capsule for a sendable packet before packaging the return."
    )
    trust_record_check_command = "python3 \"$AGENT_CAPSULE_CHECKOUT/scripts/trust-record-conformance.py\" <enterprise-trust-record-json-from-your-review>"
    return_package_command = (
        'python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py" '
        '--feedback-form "$PACKET_DIR/feedback-form.md" '
        '--artifact-root "$ARTIFACT_ROOT" '
        '--autofill-artifacts'
    )
    customer_return_package_command = (
        'python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py" '
        '--feedback-form "$PACKET_DIR/feedback-form.md" '
        '--artifact-root "$ARTIFACT_ROOT" '
        '--customer-return-zip "$CUSTOMER_RETURN_ZIP"'
    )
    company_env = shlex.quote(company)
    return f"""# Enterprise Review Checklist

Company: {company}
Created: {created_at}
Reviewed Agent Capsule product: {product_reference}
Readiness receipt: {receipt_text}
Receipt status: {receipt_status}
Receipt git commit: {receipt_commit}

This checklist is for a real customer or founder evaluation. It is not a source-checkout example path and it does not create external certification claims by itself.
No Agent Capsule account or hosted login is expected. If a login page appears, stop and file a product bug.

## Review Counts Only If

- The evaluator ran the exact real-agent command after `start-local-review.sh --`.
- The first connected screen shows the evaluator's real agent, run id, trace id, destinations, and policy findings.
- The console generated all six share-safe artifacts: evidence package, policy patch, customer report, TRACE claim, gateway claim, and enterprise trust record.
- The evaluator clicked **Complete evidence package**, which created the customer return zip for eligible real-agent reviews, or used the manual fallback packager if the console zip was unavailable.
- The final scored review return zip contains the completed feedback form plus same-session evidence, and every imported customer-return artifact or fallback artifact passes `.sha256` sidecar verification.
- The evaluator did not use `--example`, a bundled source-checkout agent, a non-customer command marker, or a draft packet.
- No review access JWTs, bearer tokens, private review links, raw payloads, encrypted sidecars, secrets, or local service logs were sent back.

## Launch

Use the exact real-agent command below:

```bash
# In the Agent Capsule checkout
export AGENT_CAPSULE_CHECKOUT="$(pwd)"

# In the instrumented agent app checkout
export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"
cd "$COMPANY_AGENT_CHECKOUT"
AGENT_CAPSULE_EVALUATION_COMPANY={company_env} bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- {command}
AGENT_CAPSULE_EVALUATION_COMPANY={company_env} bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- {command}
```

Run the launch command from the instrumented agent app checkout so app-relative commands like `npm run agent`, `go run ./cmd/agent`, or `cargo run --bin agent` execute against the evaluator's real app, not the Agent Capsule checkout.

The packet should already include a passed readiness receipt from Agent Capsule for the same command and commit. If the first screen shows anything other than the evaluator's real agent, stop and file a product bug.

## Packet Readiness Receipt

These values show the packet was checked against this command and commit before it was sent. They are not the evaluator's return artifacts. Do not paste these paths into the feedback form unless the files were regenerated by your own review run.

- Review session: `{verified_session}`
- Verification summary: `{verified_summary}`
- Evidence package: `{verified_evidence}`
- Enterprise trust record: `{verified_trust_record}`
- CI command: `{verified_ci}`

If any value above says `not attached`, ask Agent Capsule for a sendable packet before continuing. During the evaluation, generate a new evidence package and return the artifacts from your own review session.

## What Must Be True In The UI

- The browser opens through a private review link and removes secret access material from the address bar after startup.
- The workspace opens directly into the review console, not a marketing or landing page.
- The visible agent, run id, trace id, destinations, and findings come from the evaluator's real run.
- Non-bundled agents do not show bundled scenario, source-checkout, or suite controls.
- Raw prompts, documents, model outputs, tool bodies, secrets, local service logs, and user identifiers are not displayed in the browser.
- Evidence, reports, claims, and trust records are written under {review_session_text}.

## Evidence To Return

Return modes:

- Evidence-only return: send the console `.customer-return.zip` plus its `.sha256` sidecar when no scored feedback form is requested.
- Scored founder/customer feedback: complete `feedback-form.md`, then package the console `.customer-return.zip` plus feedback into a scoreable review return zip.

Preferred scored return: click **Complete evidence package** in the console, complete `feedback-form.md`, then package the generated customer return zip plus feedback into a scoreable review return zip:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"
export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"
export CUSTOMER_RETURN_ZIP="<paste exact path from Customer handoff panel>"
{customer_return_package_command}
```

For scored feedback, send back only the generated founder review return zip and its `.sha256` sidecar. The console `.customer-return.zip` is the evidence input to this command, not the final scored founder return by itself.

The zip must contain these share-safe artifacts from the same review session:

- Evidence package JSON and `.sha256`.
- Policy patch YAML and `.sha256`.
- Customer report JSON and `.sha256`.
- TRACE claim JWT and `.sha256`.
- Gateway claim JWT and `.sha256`.
- Enterprise trust record JSON and `.sha256`.
- The exact `capsule ci check ...` command shown in the console.
- Completed feedback form. If you received the exported zip, edit `feedback-form.md` from that zip; in the operator checkout the source path is `{feedback_path.as_posix()}`.

Use the manual artifact autofill packager only if the console cannot create the customer return zip:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"
export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"
{return_package_command}
```

`ARTIFACT_ROOT` is the agent app checkout that contains `.agent-capsule/review-sessions`. With `--customer-return-zip`, the packager imports the console-generated safe artifacts into that root before binding them to the completed feedback form. If you are already in the Agent Capsule checkout, the equivalent command starts with `python3 scripts/package-customer-review-return.py`.

TRACE claim JWT and gateway claim JWT are verifier artifacts and are share-safe only with their `.sha256` sidecars. The manual command fills any blank artifact path and SHA-256 fields from the real-agent verification summary, verifies the feedback form, artifact files, `.sha256` sidecars, and summary binding, then writes a scored review return zip. {summary_help} Send only the generated review return zip and its `.sha256` sidecar back to Agent Capsule.

Check the trust record profile before returning it:

```bash
{trust_record_check_command}
```

This reviewer-safe profile check validates the record shape, same-session artifact binding, sidecar hashes, source-checkout exclusion, and signed-payload hash without requiring the private signing secret. If Agent Capsule included `review-public-key.json` for an Ed25519-signed record, run `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/trust-record-conformance.py" <enterprise-trust-record-json-from-your-review> --ed25519-public-key review-public-key.json` so the public signature verifies before return. Secret-backed HMAC verification is maintainer-only and runs during private intake.

## External Assurance Notes

The generated record is software-local Agent Capsule evidence unless independent `agent_capsule.external_assurance_evidence.v1` evidence was attached before the run. TRACE, cMCP, hardware attestation, A2A delegation, HITL audit, and workload-identity flags must remain false unless those external results are attached and hash-bound by the operator.

## Do Not Share

Do not send review access JWTs, bearer tokens, private review links, encrypted payload sidecars, raw trace payloads, secrets, local service logs, internal screenshots with customer data, or unverified hashes. Do not count feedback that used `--example`, a bundled source-checkout agent, a draft packet, or artifacts from different review sessions.
"""


def handoff_manifest(
    company: str,
    command: str,
    created_at: str,
    product_reference: str,
    start_here_path: Path,
    packet_path: Path,
    checklist_path: Path,
    feedback_path: Path,
    readiness_receipt: Path | None = None,
    readiness_receipt_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "manifest_type": "agent_capsule.founder_handoff_packet",
        "manifest_version": 1,
        "company": company,
        "created": created_at,
        "command": command,
        "reviewed_product_reference": product_reference,
        "send_status": "ready_to_send" if readiness_receipt_payload is not None else "draft_missing_readiness_receipt",
        "readiness_receipt": readiness_receipt.as_posix() if readiness_receipt is not None else None,
        "readiness_receipt_status": readiness_receipt_payload["status"] if readiness_receipt_payload is not None else None,
        "readiness_receipt_git_commit": readiness_receipt_payload["git_commit"] if readiness_receipt_payload is not None else None,
        "readiness_receipt_generated_at": readiness_receipt_payload.get("generated_at") if readiness_receipt_payload is not None else None,
        "real_agent_verification_summary": readiness_receipt_payload.get("real_agent_verification_summary") if readiness_receipt_payload is not None else None,
        "verified_review_session_id": (readiness_receipt_payload.get("real_agent_verification") or {}).get("review_session_id") if readiness_receipt_payload is not None else None,
        "verified_artifacts": (readiness_receipt_payload.get("real_agent_verification") or {}).get("artifacts") if readiness_receipt_payload is not None else None,
        "verified_artifacts_scope": "operator_pre_send_readiness_only_not_evaluator_return_artifacts" if readiness_receipt_payload is not None else None,
        "evaluator_must_generate_own_artifacts": readiness_receipt_payload is not None,
        "start_here": start_here_path.as_posix(),
        "packet": packet_path.as_posix(),
        "enterprise_checklist": checklist_path.as_posix(),
        "feedback_form": feedback_path.as_posix(),
    }


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def render_start_here(
    company: str,
    command: str,
    created_at: str,
    product_reference: str,
    readiness_receipt: Path | None = None,
    readiness_receipt_payload: dict[str, Any] | None = None,
) -> str:
    receipt_text = (
        readiness_receipt.as_posix()
        if readiness_receipt is not None
        else "not attached - internal draft until client readiness passes"
    )
    send_status = "ready_to_send" if readiness_receipt_payload is not None else "draft_missing_readiness_receipt"
    return f"""# Start Here

Company: {company}
Created: {created_at}
Reviewed Agent Capsule product: {product_reference}
Packet status: {send_status}
Readiness receipt: {receipt_text}

This packet is for a real local Agent Capsule review. There is no hosted login, no canned workspace, and no bundled source-checkout validation path.

## Open These Files In Order

1. `handoff.md` - run the populated real-agent command and package the return.
2. `ENTERPRISE_REVIEW_CHECKLIST.md` - check what must be true before this review counts.
3. `feedback-form.md` - complete this only for scored founder/customer feedback.

## Three-Step Review

1. In the Agent Capsule checkout, set `AGENT_CAPSULE_CHECKOUT="$(pwd)"`.
2. In your real agent app checkout, run the customer pilot doctor and launch commands in `handoff.md`. Replace only `<REAL_AGENT_APP_CHECKOUT>` with your local app path.
3. Open the private review link, open **Data flow**, choose and confirm the policy response, and open **Evidence**. Click **Complete evidence package**.

The command after `--` is the reviewed real-agent command:

```text
{command}
```

For evidence-only review, send back only the generated `.customer-return.zip` plus its `.sha256` sidecar. For scored feedback, complete `feedback-form.md`, then run the return command in `handoff.md` with `CUSTOMER_RETURN_ZIP` set to the exact zip path shown by the console.

## Success Criteria

- The first connected screen shows your real agent name, not a landing page, login page, canned workspace, or bundled source-checkout example.
- The visible run id, trace id, destinations, data classes, and policy findings come from your real local run.
- Raw prompts, documents, model outputs, tool bodies, secrets, and user identifiers are not shown in the browser.
- **Complete evidence package** creates the evidence package, policy patch, customer report, TRACE claim, gateway claim, enterprise trust record, and customer return zip for eligible real-agent reviews.

Do not send private review links, review access JWTs, bearer tokens, raw `.agent-capsule` directories, encrypted sidecars, local service logs, private keys, or secrets.
"""


def render_packet(
    company: str,
    command: str,
    created_at: str,
    feedback_path: Path,
    product_reference: str,
    readiness_receipt: Path | None = None,
    readiness_receipt_payload: dict[str, Any] | None = None,
    enterprise_checklist_path: Path | None = None,
    include_operator_presend: bool = False,
) -> str:
    receipt_text = (
        readiness_receipt.as_posix()
        if readiness_receipt is not None
        else "not attached - draft packet; run prepare-founder-handoff.sh before sending"
    )
    checklist_text = (
        enterprise_checklist_path.as_posix()
        if enterprise_checklist_path is not None
        else "ENTERPRISE_REVIEW_CHECKLIST.md"
    )
    verified_session_root = verification_session_dir(readiness_receipt_payload)
    verified_summary = verification_summary_path(readiness_receipt_payload)
    verified_trust_record = verification_artifact_path(readiness_receipt_payload, "enterprise_trust_record")
    review_session_text = (
        "`%s/`" % verified_session_root
        if verified_session_root
        else "the current `.agent-capsule/review-sessions/.../` directory"
    )
    summary_help = (
        "If the summary path is also blank, add `--verification-summary %s`."
        % verified_summary
        if verified_summary
        else "If the summary path is blank, ask Agent Capsule for a sendable packet before packaging the return."
    )
    trust_record_check_command = (
        "python3 \"$AGENT_CAPSULE_CHECKOUT/scripts/trust-record-conformance.py\" <enterprise-trust-record-json-from-your-review>"
    )
    return_package_command = (
        'python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py" '
        '--feedback-form "$PACKET_DIR/feedback-form.md" '
        '--artifact-root "$ARTIFACT_ROOT" '
        '--autofill-artifacts'
    )
    customer_return_package_command = (
        'python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py" '
        '--feedback-form "$PACKET_DIR/feedback-form.md" '
        '--artifact-root "$ARTIFACT_ROOT" '
        '--customer-return-zip "$CUSTOMER_RETURN_ZIP"'
    )
    operator_presend_section = (
        "\n## Operator Pre-Send Readiness\n\n"
        "This batch handoff was generated from a client-readiness receipt for this exact command and commit. "
        "Do not send it if the receipt, command, or checkout commit no longer matches the evaluator packet.\n"
        if include_operator_presend
        else ""
    )
    company_env = shlex.quote(company)
    return f"""# Agent Capsule Review Handoff

Company: {company}
Created: {created_at}
Reviewed Agent Capsule product: {product_reference}

This packet is for a real local agent evaluation. It is not the bundled source-checkout validation path.
No Agent Capsule account or hosted login is expected. If a login page appears, stop and file a product bug.

## Run This Review

Run these commands on the same machine that has the instrumented agent. The first path is the Agent Capsule checkout; the second path is the application checkout that contains the real agent command.

```bash
# In the Agent Capsule checkout
export AGENT_CAPSULE_CHECKOUT="$(pwd)"

# In the instrumented agent app checkout
export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"
cd "$COMPANY_AGENT_CHECKOUT"
AGENT_CAPSULE_EVALUATION_COMPANY={company_env} bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- {command}
AGENT_CAPSULE_EVALUATION_COMPANY={company_env} bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- {command}
```

Replace `<REAL_AGENT_APP_CHECKOUT>` with the evaluator's app checkout. Keep the real command after `--` exactly as populated unless the evaluator's startup command is intentionally different.

Open the private review link printed by `start-local-review.sh` on the same machine. The link is short-lived, secret local access; the console removes the JWT from the address bar after load. Do not share the link or JWT.

## Five-Minute Success Criteria

Within five minutes of opening the private review link, the evaluator should be able to confirm:

- The first screen is the local review console, not a landing page, login page, canned workspace, or bundled source-checkout example.
- The visible agent name, run id, trace id, destinations, data classes, and findings come from their real local run.
- Raw prompts, documents, model outputs, tool bodies, secrets, and user identifiers are not exposed in the browser.
- The policy response is understandable enough to choose an allow, redact, approval, or block action.
- **Complete evidence package** produces the evidence package, policy patch, customer report, TRACE claim, gateway claim, enterprise trust record, and customer return zip for eligible real-agent reviews in the same review session.

Open the enterprise review checklist while evaluating.

Enterprise review checklist:

```text
{checklist_text}
```

The normal founder/customer launch builds the console and runs it with `next start` on localhost before starting the local review service. Set `AGENT_CAPSULE_CONSOLE_MODE=dev` only for local UI development, and set `AGENT_CAPSULE_REUSE_CONSOLE=1` only when deliberately reusing an already-running console.

For manifest-bound release review, ask the operator to regenerate this packet after setting `AGENT_CAPSULE_MANIFEST` for the same real agent command. First local product tests can proceed without a manifest, but configured manifests must validate and be signed before enterprise release review.

## Packet Readiness Receipt

Readiness receipt: {receipt_text}

Agent Capsule checked this exact command and commit before creating the packet. Any readiness receipt, verification summary, or artifact path already shown in this packet proves the packet was safe to send; it is not a substitute for the evaluator's own generated evidence package, policy patch, customer report, TRACE claim, gateway claim, or enterprise trust record.
{operator_presend_section}

## What They Should See

- The first connected screen uses their real agent name from the captured trace.
- The run list contains only the isolated review-session traces for this launch.
- Non-bundled agents do not show bundled scenario or suite buttons.
- Raw prompts, documents, model outputs, tool bodies, secrets, and user identifiers are not shown in the browser.
- Evidence writes under {review_session_text}.

Stop the evaluation and file a product bug if the first connected screen looks like a canned workspace, old trace, marketing page, or bundled source-checkout example.

## Review Path

1. Run the customer pilot doctor.
2. Start the real agent command with `start-local-review.sh --`.
3. Open the private review link printed by the script.
4. Confirm agent name, run id, trace id, destinations, and findings are real.
5. Open **Data flow**.
6. Inspect data classes and destination risk.
7. Choose the policy response and click **Confirm selected policy**.
8. Open **Evidence**. Click **Complete evidence package**.
9. Confirm the console generated the `.customer-return.zip` file and `.sha256` sidecar.
10. Copy the generated CI command and confirm it points at the current review-session trace directory.

## Customer Return Artifacts

Return modes:

- Evidence-only return: send the console `.customer-return.zip` plus its `.sha256` sidecar when no scored feedback form is requested.
- Scored founder/customer feedback: complete `feedback-form.md`, then package the console `.customer-return.zip` plus feedback into a scoreable review return zip.

Preferred scored return: use the console-generated `.customer-return.zip` as the evidence input, complete `feedback-form.md`, then package both into a scoreable review return zip:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"
export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"
export CUSTOMER_RETURN_ZIP="<paste exact path from Customer handoff panel>"
{customer_return_package_command}
```

Send back only the generated scored review return zip and its `.sha256` sidecar. Do not send the console `.customer-return.zip` by itself because it does not contain the completed feedback form.

The final scored review return zip should contain the completed feedback form plus these share-safe evidence artifacts from the same review session:

- Evidence package JSON plus `.sha256`.
- Policy patch YAML plus `.sha256`.
- Customer report JSON plus `.sha256`.
- TRACE claim JWT plus `.sha256`.
- Gateway claim JWT plus `.sha256`.
- Enterprise trust record JSON plus `.sha256`, including the signed-manifest hash/status when `AGENT_CAPSULE_MANIFEST` was set.
- The exact `capsule ci check ...` command shown in the console.
- Completed feedback form. If you received the exported zip, edit `feedback-form.md` from that zip; in the operator checkout the source path is `{feedback_path.as_posix()}`.

Use the manual artifact autofill packager only if the console cannot create the customer return zip:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"
export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"
{return_package_command}
```

`ARTIFACT_ROOT` is the agent app checkout that contains `.agent-capsule/review-sessions`. With `--customer-return-zip`, the packager imports the console-generated safe artifacts into that root before binding them to the completed feedback form. If you are already in the Agent Capsule checkout, the equivalent command starts with `python3 scripts/package-customer-review-return.py`.

TRACE claim JWT and gateway claim JWT are verifier artifacts and are share-safe only with their `.sha256` sidecars. The manual command fills any blank artifact path and SHA-256 fields from the real-agent verification summary, verifies the feedback form, artifact files, `.sha256` sidecars, and summary binding, then writes an `agent_capsule.founder_review_return_packet` zip for compatibility. {summary_help} Send only the generated scored review return zip and its `.sha256` sidecar back to Agent Capsule.

You can validate the trust record profile without receiving the private signing secret:

```bash
{trust_record_check_command}
```

This command checks the public profile, same-session artifact binding, and signed-payload hash shape. If Agent Capsule included `review-public-key.json` for an Ed25519-signed record, add `--ed25519-public-key review-public-key.json` so the public signature verifies before return. Agent Capsule maintainers run private signing-secret verification during intake. Do not send review access JWTs, bearer tokens, private review links, encrypted payload sidecars, raw trace payloads, secrets, private keys, or local service logs.

## Feedback

Use the generated feedback form:

```text
feedback-form.md
```

Preferred return: use the customer return zip created by **Complete evidence package**, then package the completed return with `{customer_return_package_command}` and send back only the generated founder review return zip plus its `.sha256` sidecar. If the console zip is unavailable, use the manual fallback command `{return_package_command}`.
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a real-agent founder/customer handoff packet.")
    parser.add_argument("--company", required=True, help="Company or evaluator name.")
    parser.add_argument("--output-root", default=str(DEFAULT_OUTPUT_ROOT), help="Directory for generated handoff packets.")
    parser.add_argument("--feedback-batch", default="batch-1", help="Founder feedback batch directory name.")
    parser.add_argument("--feedback-id", default=None, help="Feedback form id, for example founder-001.")
    parser.add_argument("--readiness-receipt", default=None, help="JSON receipt from client-readiness-check for this exact command and commit.")
    parser.add_argument(
        "--product-reference",
        default=None,
        help="Reviewed Agent Capsule checkout/tag/install reference to show evaluators.",
    )
    parser.add_argument("--internal-draft", action="store_true", help="Allow an internal draft packet without a readiness receipt. Do not send drafts to founders or customers.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Use -- followed by the real agent command.")
    args = parser.parse_args()

    command_parts = list(args.command)
    if command_parts and command_parts[0] == "--":
        command_parts = command_parts[1:]
    if not command_parts:
        raise SystemExit("Missing real agent command after --")
    reject_non_customer_command(command_parts)

    created = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    company_slug = slugify(args.company)
    output_dir = Path(args.output_root) / f"{created}-{company_slug}"
    output_dir.mkdir(parents=True, exist_ok=True)

    feedback_id = args.feedback_id or f"{company_slug}-001"
    feedback_path = Path(".agent-capsule/founder-feedback") / args.feedback_batch / f"{feedback_id}.md"
    feedback_path.parent.mkdir(parents=True, exist_ok=True)
    rendered_command = command_string(command_parts)
    product_reference = (args.product_reference or "").strip() or default_product_reference()
    readiness_receipt = Path(args.readiness_receipt) if args.readiness_receipt else None
    readiness_receipt_payload = None
    if readiness_receipt is not None:
        readiness_receipt_payload = load_readiness_receipt(readiness_receipt, rendered_command, command_parts)
    elif not args.internal_draft:
        raise SystemExit("Founder/customer handoff packets require --readiness-receipt. Use --internal-draft only for internal packet drafts.")

    feedback_path.write_text(
        FEEDBACK_TEMPLATE.format(
            company=args.company,
            command=rendered_command,
            verification_summary=verification_summary_path(readiness_receipt_payload),
        ),
        encoding="utf-8",
    )

    start_here_path = output_dir / "START_HERE.md"
    packet_path = output_dir / "handoff.md"
    checklist_path = output_dir / "ENTERPRISE_REVIEW_CHECKLIST.md"
    manifest_path = output_dir / "manifest.json"
    start_here_path.write_text(
        render_start_here(
            company=args.company,
            command=rendered_command,
            created_at=created,
            product_reference=product_reference,
            readiness_receipt=readiness_receipt,
            readiness_receipt_payload=readiness_receipt_payload,
        ),
        encoding="utf-8",
    )
    checklist_path.write_text(
        render_enterprise_review_checklist(
            company=args.company,
            command=rendered_command,
            created_at=created,
            feedback_path=feedback_path,
            product_reference=product_reference,
            readiness_receipt=readiness_receipt,
            readiness_receipt_payload=readiness_receipt_payload,
        ),
        encoding="utf-8",
    )
    packet_path.write_text(
        render_packet(
            company=args.company,
            command=rendered_command,
            created_at=created,
            feedback_path=feedback_path,
            product_reference=product_reference,
            readiness_receipt=readiness_receipt,
            readiness_receipt_payload=readiness_receipt_payload,
            enterprise_checklist_path=checklist_path,
        ),
        encoding="utf-8",
    )
    write_json(
        manifest_path,
        handoff_manifest(
            company=args.company,
            command=rendered_command,
            created_at=created,
            product_reference=product_reference,
            start_here_path=start_here_path,
            packet_path=packet_path,
            checklist_path=checklist_path,
            feedback_path=feedback_path,
            readiness_receipt=readiness_receipt,
            readiness_receipt_payload=readiness_receipt_payload,
        ),
    )

    print("Founder handoff packet created.")
    print("Start here: %s" % start_here_path)
    print("Packet: %s" % packet_path)
    print("Enterprise checklist: %s" % checklist_path)
    print("Manifest: %s" % manifest_path)
    print("Feedback form: %s" % feedback_path)
    print("Readiness gate:")
    print("bash scripts/client-readiness-check.sh -- %s" % rendered_command)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
