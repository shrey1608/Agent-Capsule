#!/usr/bin/env python3
"""Export sendable founder/customer review packets without local secrets."""

from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_OUTPUT_ROOT = Path(".agent-capsule/founder-review-exports")
ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_CONTENT_PATTERNS = [
    (re.compile(r"jwt=", re.IGNORECASE), "private review link or JWT query parameter"),
    (re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "bearer token"),
    (re.compile(r"evaluation_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "evaluation token"),
    (re.compile(r"session_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "session token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
]
FORBIDDEN_SUFFIXES = {".enc", ".log"}
REQUIRED_SINGLE_KEYS = ("packet", "enterprise_checklist", "feedback_form")
REDACTED_READINESS_RECEIPT = "operator-verified-readiness-receipt-not-included"
START_HERE = "START_HERE.md"
LIMITATIONS = "LIMITATIONS.md"
CUSTOMER_PILOT_HANDOFF = "CUSTOMER_PILOT_HANDOFF.md"


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return slug or "reviewer"


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("Invalid JSON: %s" % path) from exc
    if not isinstance(payload, dict):
        raise SystemExit("JSON file must contain an object: %s" % path)
    return payload


def resolve_packet_path(path_value: str, manifest_path: Path) -> Path:
    path = Path(path_value)
    if path.is_absolute():
        return path
    cwd_path = Path.cwd() / path
    if cwd_path.exists():
        return cwd_path
    sibling_path = manifest_path.parent / path
    if sibling_path.exists():
        return sibling_path
    return cwd_path


def ensure_safe_file(path: Path) -> None:
    if not path.exists() or not path.is_file():
        raise SystemExit("Export file does not exist: %s" % path)
    if path.suffix in FORBIDDEN_SUFFIXES:
        raise SystemExit("Refusing to export forbidden local artifact type: %s" % path)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit("Refusing to export non-text artifact: %s" % path) from exc
    ensure_safe_text(path.as_posix(), text)


def ensure_safe_text(label: str, text: str) -> None:
    for pattern, reason in FORBIDDEN_CONTENT_PATTERNS:
        if pattern.search(text):
            raise SystemExit("Refusing to export %s because it contains %s" % (label, reason))


def render_packet_limitations() -> str:
    path = ROOT / LIMITATIONS
    if not path.exists():
        raise SystemExit("Missing required packet limitations file: %s" % path)
    text = path.read_text(encoding="utf-8")
    if "Explicit Non-Claims" not in text or "Founder-Readiness Claim" not in text:
        raise SystemExit("Packet limitations file is missing required non-claim sections: %s" % path)
    return text


def render_customer_pilot_handoff() -> str:
    path = ROOT / CUSTOMER_PILOT_HANDOFF
    if not path.exists():
        raise SystemExit("Missing required customer pilot handoff file: %s" % path)
    text = path.read_text(encoding="utf-8")
    required = [
        "not a hosted login flow and not a canned workspace",
        "Complete evidence package",
        "customer return zip",
        "Evidence-only review",
        "package-customer-review-return.py",
        "verify-enterprise-buyer-packet.py",
    ]
    missing = [snippet for snippet in required if snippet not in text]
    if missing:
        raise SystemExit("Customer pilot handoff file is missing required sections: %s" % ", ".join(missing))
    return text


def replace_text_values(text: str, replacements: dict[str, str]) -> str:
    portable = text
    for source, replacement in sorted(replacements.items(), key=lambda item: len(item[0]), reverse=True):
        if source:
            portable = portable.replace(source, replacement)
    return portable


def portable_file_entries(
    files: list[tuple[Path, str]],
    replacements: dict[str, str],
) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for source, archive_name in files:
        try:
            text = source.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise SystemExit("Refusing to export non-text artifact: %s" % source) from exc
        content = replace_text_values(text, replacements)
        ensure_safe_text(archive_name, content)
        entries.append((archive_name, content))
    return entries


def portable_export_manifest(payload: dict[str, Any]) -> dict[str, Any]:
    portable = dict(payload)
    if "source_manifest" in portable:
        portable["source_manifest"] = "manifest.json"
    if "zip_path" in portable:
        portable["zip_path"] = Path(str(portable["zip_path"])).name
    if "operator_send_briefing_path" in portable:
        portable["operator_send_briefing_path"] = Path(str(portable["operator_send_briefing_path"])).name
    return portable


def render_single_start_here(export_manifest: dict[str, Any]) -> str:
    return """# Start Here

This is the sendable Agent Capsule founder/customer review packet for {company}.

## Required Checkout

Use this reviewed Agent Capsule product reference on the same machine as the agent app: `{product_reference}`. Match the reviewed commit recorded in `manifest.json`: `{checkout_commit}`. This zip contains the evaluator-specific instructions, manifest, checklist, and feedback form for that reviewed Agent Capsule product reference.

## Three-Step Review

1. Open `handoff.md` and run the populated command from the evaluator's real agent app checkout.
2. Open the private review link printed by the launcher and confirm the console shows the evaluator's real agent/run, not a landing page, login page, canned workspace, or bundled source-checkout example.
3. Click **Complete evidence package**. For evidence-only review, send back only the generated `.customer-return.zip` plus its `.sha256` sidecar. If scored feedback is requested, complete `feedback-form.md`, then run the return command in `handoff.md` to package the generated customer return zip plus feedback into a scoreable review return zip.

## What This Is

- A real local-agent evaluation packet.
- No Agent Capsule account or hosted login is expected.
- The console opens through a private local review link backed by short-lived local access.
- Raw prompts, documents, model outputs, tool payload bodies, secrets, encrypted sidecars, local service logs, and private review links are not part of this packet.
- This is a real-run packet: command policy rejects non-customer/example markers, the private review link prints only after a new useful model/tool trace, and evidence hashes bind to the same review session.
- Read packet-local `LIMITATIONS.md` before making founder-readiness, enterprise-readiness, AgentTrust, TRACE, cMCP, hardware-attestation, or hosted-production claims.

## Open These Files In Order

1. `handoff.md` - exact local review path for this evaluator.
2. `ENTERPRISE_REVIEW_CHECKLIST.md` - what must be true before the review counts.
3. `feedback-form.md` - complete this after running the review.
4. `CUSTOMER_PILOT_HANDOFF.md` - one-page send/return guidance for founders and customer engineers.
5. `manifest.json` - machine-readable packet metadata.
6. `EXPORT_MANIFEST.json` - export safety receipt.

## Success Criteria

- The command in `handoff.md` starts the evaluator's real instrumented agent.
- The first screen is the local review console, not a landing page, login page, canned workspace, or bundled source-checkout example.
- The visible agent name, run id, trace id, destinations, and findings match the evaluator's real local run.
- **Complete evidence package** creates all six share-safe artifacts for one review session: evidence package, policy patch, customer report, TRACE claim, gateway claim, and enterprise trust record, plus the customer return zip.
- The return packet verifies same-session artifact paths and `.sha256` sidecars before the review is counted.

## Review Flow

In the Agent Capsule checkout, set `AGENT_CAPSULE_CHECKOUT="$(pwd)"`. Then move to the evaluator's app checkout and run the customer pilot doctor and launch commands in `handoff.md`. Open the private review link it prints, confirm the real agent and run identifiers, choose and confirm the policy response, then click **Complete evidence package**.

That single action should generate the evidence package, policy patch, customer report, TRACE claim, gateway claim, enterprise trust record, and customer return zip. For evidence-only review, send only the generated `.customer-return.zip` and its `.sha256` sidecar. For scored feedback, complete `feedback-form.md`, then package the generated customer return zip plus feedback with the command shown in `handoff.md`.

## Stop If

- You see a login page.
- The first screen is a marketing page instead of the local review console.
- The agent name or run id does not match your real local agent run.
- The UI shows developer validation controls in the normal review path.
- Any packet or support message asks you to share review access JWTs, bearer tokens, private review links, raw payloads, encrypted sidecars, secrets, or local service logs. TRACE claim JWT and gateway claim JWT files are verifier artifacts and are share-safe only with their `.sha256` sidecars.

Founder validation is not claimed by this packet. It is counted only after the completed return packet is verified with same-session artifact hashes and the 25-30 external-review strict gate passes.
""".format(
        company=export_manifest.get("company") or "this reviewer",
        product_reference=export_manifest.get("reviewed_product_reference") or "use the checkout, tag, or install link provided by the operator",
        checkout_commit=export_manifest.get("readiness_receipt_git_commit") or "see manifest.json",
    )


def render_reviewer_start_here(export_manifest: dict[str, Any]) -> str:
    return """# Start Here

This is your reviewer-scoped Agent Capsule packet for {company}.

## Required Checkout

Use this reviewed Agent Capsule product reference on the same machine as your agent app: `{product_reference}`. Match the reviewed commit recorded in `reviewer-manifest.json`: `{checkout_commit}`. This zip contains your evaluator-specific instructions, manifest, checklist, and feedback form for that reviewed Agent Capsule product reference.

## Three-Step Review

1. Open `handoff.md` and run the populated command from your real agent app checkout.
2. Open the private review link printed by the launcher and confirm the console shows your real agent/run, not a landing page, login page, canned workspace, or bundled source-checkout example.
3. Click **Complete evidence package**. For evidence-only review, send back only the generated `.customer-return.zip` plus its `.sha256` sidecar. If scored feedback is requested, complete `feedback-form.md`, then run the return command in `handoff.md` to package the generated customer return zip plus feedback into a scoreable review return zip.

## What This Is

- A real local-agent evaluation packet for one evaluator.
- No Agent Capsule account or hosted login is expected.
- The console opens through a private local review link backed by short-lived local access.
- This zip intentionally excludes the full batch manifest and other reviewers' packets.
- This is a real-run packet: command policy rejects non-customer/example markers, the private review link prints only after a new useful model/tool trace, and evidence hashes bind to the same review session.
- Read packet-local `LIMITATIONS.md` before making founder-readiness, enterprise-readiness, AgentTrust, TRACE, cMCP, hardware-attestation, or hosted-production claims.

## Open These Files In Order

1. `handoff.md` - exact local review path for your assigned evaluation.
2. `ENTERPRISE_REVIEW_CHECKLIST.md` - what must be true before your review counts.
3. `feedback-form.md` - complete this after running the review.
4. `CUSTOMER_PILOT_HANDOFF.md` - one-page send/return guidance for founders and customer engineers.
5. `reviewer-manifest.json` - reviewer-scoped packet metadata.
6. `EXPORT_MANIFEST.json` - export safety receipt.

## Success Criteria

- The command in `handoff.md` starts your real instrumented agent.
- The first screen is the local review console, not a landing page, login page, canned workspace, or bundled source-checkout example.
- The visible agent name, run id, trace id, destinations, and findings match your real local run.
- **Complete evidence package** creates all six share-safe artifacts for one review session: evidence package, policy patch, customer report, TRACE claim, gateway claim, and enterprise trust record, plus the customer return zip.
- The return packet verifies same-session artifact paths and `.sha256` sidecars before the review is counted.

In the Agent Capsule checkout, set `AGENT_CAPSULE_CHECKOUT="$(pwd)"`. Then move to your app checkout and run the customer pilot doctor and launch commands in `handoff.md`. Open the private review link it prints, confirm the real agent/run identifiers, choose and confirm the policy response, then click **Complete evidence package**. For evidence-only review, send only the generated `.customer-return.zip` and its `.sha256` sidecar. For scored feedback, complete `feedback-form.md`, then package the generated customer return zip plus feedback with the command shown in `handoff.md`.

Do not share review access JWTs, bearer tokens, private review links, raw payloads, encrypted sidecars, secrets, local service logs, or another evaluator's packet. TRACE claim JWT and gateway claim JWT files are verifier artifacts and are share-safe only with their `.sha256` sidecars.
""".format(
        company=export_manifest.get("company") or export_manifest.get("slot") or "this reviewer",
        product_reference=export_manifest.get("reviewed_product_reference") or "use the checkout, tag, or install link provided by the operator",
        checkout_commit=export_manifest.get("readiness_receipt_git_commit") or "see reviewer-manifest.json",
    )


def portable_single_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    portable = dict(manifest)
    portable["packet"] = "handoff.md"
    portable["enterprise_checklist"] = "ENTERPRISE_REVIEW_CHECKLIST.md"
    portable["feedback_form"] = "feedback-form.md"
    if portable.get("readiness_receipt"):
        portable["readiness_receipt"] = REDACTED_READINESS_RECEIPT
    if portable.get("verified_artifacts_scope") is None and portable.get("verified_artifacts"):
        portable["verified_artifacts_scope"] = "operator_pre_send_readiness_only_not_evaluator_return_artifacts"
    if portable.get("evaluator_must_generate_own_artifacts") is None:
        portable["evaluator_must_generate_own_artifacts"] = True
    return portable


def single_replacements(
    manifest_path: Path,
    manifest: dict[str, Any],
    files: list[tuple[Path, str]],
) -> dict[str, str]:
    replacements = {
        (Path.cwd() / ".agent-capsule").resolve().as_posix(): ".agent-capsule",
        manifest_path.as_posix(): "manifest.json",
    }
    for source, archive_name in files:
        replacements[source.as_posix()] = archive_name
    for key, archive_name in {
        "packet": "handoff.md",
        "enterprise_checklist": "ENTERPRISE_REVIEW_CHECKLIST.md",
        "feedback_form": "feedback-form.md",
    }.items():
        value = manifest.get(key)
        if isinstance(value, str):
            replacements[value] = archive_name
    readiness_receipt = manifest.get("readiness_receipt")
    if isinstance(readiness_receipt, str):
        replacements[readiness_receipt] = REDACTED_READINESS_RECEIPT
    return replacements


def batch_replacements(
    manifest_path: Path,
    manifest: dict[str, Any],
    reviewer: dict[str, Any],
    files: list[tuple[Path, str]],
) -> dict[str, str]:
    replacements = {
        (Path.cwd() / ".agent-capsule").resolve().as_posix(): ".agent-capsule",
        manifest_path.as_posix(): "reviewer-manifest.json",
    }
    for source, archive_name in files:
        replacements[source.as_posix()] = archive_name
    for key, archive_name in {
        "handoff": "handoff.md",
        "enterprise_checklist": "ENTERPRISE_REVIEW_CHECKLIST.md",
        "feedback": "feedback-form.md",
    }.items():
        value = reviewer.get(key)
        if isinstance(value, str):
            replacements[value] = archive_name
    readiness_receipt = manifest.get("readiness_receipt")
    if isinstance(readiness_receipt, str):
        replacements[readiness_receipt] = REDACTED_READINESS_RECEIPT
    return replacements


def validate_single_manifest(manifest_path: Path) -> dict[str, Any]:
    manifest = load_json(manifest_path)
    if manifest.get("manifest_type") != "agent_capsule.founder_handoff_packet":
        raise SystemExit("Not a founder handoff manifest: %s" % manifest_path)
    if manifest.get("send_status") != "ready_to_send":
        raise SystemExit("Founder handoff manifest is not ready_to_send: %s" % manifest_path)
    if manifest.get("readiness_receipt_status") != "passed":
        raise SystemExit("Founder handoff manifest does not have a passed readiness receipt: %s" % manifest_path)
    if not manifest.get("verified_review_session_id") or not isinstance(manifest.get("verified_artifacts"), dict):
        raise SystemExit("Founder handoff manifest is missing verified real-agent artifacts: %s" % manifest_path)
    for key in REQUIRED_SINGLE_KEYS:
        if not manifest.get(key):
            raise SystemExit("Founder handoff manifest is missing %s" % key)
    return manifest


def single_packet_files(manifest_path: Path, manifest: dict[str, Any]) -> list[tuple[Path, str]]:
    files = [
        (resolve_packet_path(str(manifest["packet"]), manifest_path), "handoff.md"),
        (resolve_packet_path(str(manifest["enterprise_checklist"]), manifest_path), "ENTERPRISE_REVIEW_CHECKLIST.md"),
        (manifest_path, "manifest.json"),
        (resolve_packet_path(str(manifest["feedback_form"]), manifest_path), "feedback-form.md"),
    ]
    for source, _archive_name in files:
        ensure_safe_file(source)
    return files


def write_zip(
    output_path: Path,
    root_name: str,
    files: list[tuple[Path, str]],
    export_manifest: dict[str, Any],
    generated_files: list[tuple[str, str]] | None = None,
    embedded_export_manifest: dict[str, Any] | None = None,
) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for source, archive_name in files:
            archive.write(source, "%s/%s" % (root_name, archive_name))
        for archive_name, content in generated_files or []:
            ensure_safe_text(archive_name, content)
            archive.writestr("%s/%s" % (root_name, archive_name), content)
        archive.writestr(
            "%s/EXPORT_MANIFEST.json" % root_name,
            json.dumps(embedded_export_manifest or export_manifest, indent=2, sort_keys=True) + "\n",
        )


def write_operator_briefing(path: Path, content: str) -> None:
    ensure_safe_text(path.as_posix(), content)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def render_single_operator_briefing(export_manifest: dict[str, Any]) -> str:
    return """# Founder Review Send Briefing

Status: ready_to_send_zip_export_created
Company: {company}
Verified review session: {session_id}
Reviewed product reference: {product_reference}

## Send Exactly This

- `{zip_path}`

Send the zip only. The zip contains `START_HERE.md`, `CUSTOMER_PILOT_HANDOFF.md`, `handoff.md`, `ENTERPRISE_REVIEW_CHECKLIST.md`, `feedback-form.md`, `manifest.json`, and `EXPORT_MANIFEST.json`.

## Do Not Send

- Private review links.
- Review access JWTs, bearer tokens, evaluation tokens, or session tokens.
- Raw `.agent-capsule` review-session directories.
- Encrypted payload sidecars.
- Local service logs.
- Internal draft packets.

## Return Contract

| Review type | Reviewer sends back | Operator action |
| --- | --- | --- |
| Evidence-only review | Generated `.customer-return.zip` plus its `.sha256` sidecar. | Run `scripts/verify-customer-return-package.py`, then store as customer-safe evidence. Do not score it as founder feedback. |
| Scored founder/customer feedback | Generated review return zip plus its `.sha256` sidecar after `feedback-form.md` is completed and packaged with the console zip. | Run intake, status, and strict scoring before counting it. |

## Return Intake

For evidence-only returns, run `python3 scripts/verify-customer-return-package.py <customer-return.zip> --sidecar <customer-return.zip.sha256>` before storing the customer-safe evidence. For scored feedback, ask the evaluator to run the return-package command from `handoff.md` and send back the generated review return zip plus `.sha256` sidecar only. After receiving it, run `python3 scripts/intake-founder-review-return.py --return-zip <return.zip> --batch <batch> --artifact-root .` so the completed feedback form and same-session artifacts are imported only after manifest, safety, artifact-hash, and real-agent summary checks pass.

## Private Operator Verification

Start with the reviewer-safe conformance check:

```bash
python3 scripts/trust-record-conformance.py <enterprise-trust-record.json>
```

Run secret-backed trust-record verification only in a private maintainer or mutually approved security channel. Do not put the signing secret in reviewer packets, public issues, or support threads:

```bash
python3 scripts/trust-record-conformance.py <enterprise-trust-record.json> \
  --signing-secret "$AGENT_CAPSULE_TRUST_RECORD_SECRET"
```

For buyer or procurement review, create operator-packaged evidence after intake:

```bash
bash scripts/create-enterprise-buyer-packet.sh \
  --trust-record <enterprise-trust-record.json>
```

Run status before strict scoring:

```bash
python3 scripts/founder-review-status.py --batch <batch>
bash scripts/score-founder-review-batch.sh --batch <batch>
```

Founder validation is not claimed by this export. Claim only from an `agent_capsule.founder_readiness_claim_receipt` after 25-30 distinct external reviews pass the strict gate with verified same-session artifacts and zero repeated unresolved issue themes.
""".format(
        company=export_manifest.get("company"),
        session_id=export_manifest.get("verified_review_session_id"),
        product_reference=export_manifest.get("reviewed_product_reference") or "use the checkout, tag, or install link provided by the operator",
        zip_path=export_manifest.get("zip_path"),
    )


def render_batch_operator_briefing(summary: dict[str, Any]) -> str:
    lines = [
        "# Founder Review Batch Send Briefing",
        "",
        "Status: ready_to_send_reviewer_zip_exports_created",
        "Batch: %s" % summary.get("batch"),
        "Reviewer count: %s" % summary.get("reviewer_count"),
        "Reviewed product reference: %s" % (
            ((summary.get("exports") or [{}])[0].get("reviewed_product_reference"))
            or "use the checkout, tag, or install link provided by the operator"
        ),
        "",
        "## Send Exactly These",
        "",
    ]
    for item in summary.get("exports") or []:
        lines.append("- `%s` `%s`: `%s`" % (
            item.get("slot"),
            item.get("company"),
            item.get("zip_path"),
        ))
    lines.extend([
        "",
        "Send one reviewer-scoped zip to each evaluator. Do not send `EXPORTS.json`, the full batch manifest, another evaluator's packet, or the output directory as a whole.",
        "",
        "## Do Not Send",
        "",
        "- Private review links.",
        "- Review access JWTs, bearer tokens, evaluation tokens, or session tokens.",
        "- Raw `.agent-capsule` review-session directories.",
        "- Encrypted payload sidecars.",
        "- Local service logs.",
        "- Internal draft packets.",
        "- Full batch manifest to individual reviewers.",
        "",
        "## Return Contract",
        "",
        "| Review type | Reviewer sends back | Operator action |",
        "| --- | --- | --- |",
        "| Evidence-only review | Generated `.customer-return.zip` plus its `.sha256` sidecar. | Run `scripts/verify-customer-return-package.py`, then store as customer-safe evidence. Do not score it as founder feedback. |",
        "| Scored founder/customer feedback | Generated review return zip plus its `.sha256` sidecar after `feedback-form.md` is completed and packaged with the console zip. | Run intake, status, and strict scoring before counting it. |",
        "",
        "## Return Intake",
        "",
        "For evidence-only returns, run `python3 scripts/verify-customer-return-package.py <customer-return.zip> --sidecar <customer-return.zip.sha256>` before storing the customer-safe evidence. For scored feedback, ask each evaluator to run the return-package command from their `handoff.md` and send back the generated review return zip plus `.sha256` sidecar only. After receiving it, run `python3 scripts/intake-founder-review-return.py --return-zip <return.zip> --batch %s --artifact-root .` so the completed feedback form and same-session artifacts are imported only after manifest, safety, artifact-hash, and real-agent summary checks pass." % summary.get("batch"),
        "",
        "## Private Operator Verification",
        "",
        "Start with the reviewer-safe conformance check:",
        "",
        "```bash",
        "python3 scripts/trust-record-conformance.py <enterprise-trust-record.json>",
        "```",
        "",
        "Run secret-backed trust-record verification only in a private maintainer or mutually approved security channel. Do not put the signing secret in reviewer packets, public issues, or support threads:",
        "",
        "```bash",
        "python3 scripts/trust-record-conformance.py <enterprise-trust-record.json> \\",
        "  --signing-secret \"$AGENT_CAPSULE_TRUST_RECORD_SECRET\"",
        "```",
        "",
        "For buyer or procurement review, create operator-packaged evidence after intake:",
        "",
        "```bash",
        "bash scripts/create-enterprise-buyer-packet.sh \\",
        "  --trust-record <enterprise-trust-record.json>",
        "python3 scripts/create-agentrust-integration-packet.py <enterprise-trust-record.json>",
        "python3 scripts/enterprise-pilot-readiness-report.py <enterprise-trust-record.json> --markdown",
        "```",
        "",
        "Run status before strict scoring:",
        "",
        "```bash",
        "python3 scripts/founder-review-status.py --batch %s" % summary.get("batch"),
        "bash scripts/score-founder-review-batch.sh --batch %s" % summary.get("batch"),
        "```",
        "",
        "Fix any repeated issue theme that appears in two or more reviews. Close fixed themes only with an `agent_capsule.founder_feedback_resolved_backlog` receipt and rerun scoring with `--verify-backlog-fixes`.",
        "",
        "Founder validation is not claimed by this export. Claim only from an `agent_capsule.founder_readiness_claim_receipt` after 25-30 distinct external reviews pass the strict gate with verified same-session artifacts and zero repeated unresolved issue themes.",
        "",
    ])
    return "\n".join(lines)


def export_single(manifest_path: Path, output_root: Path) -> dict[str, Any]:
    manifest = validate_single_manifest(manifest_path)
    company = str(manifest.get("company") or "company")
    session_id = str(manifest.get("verified_review_session_id") or "session")
    created = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root_name = "agent-capsule-founder-review-%s" % slugify(company)
    output_path = output_root / ("%s-%s-%s.zip" % (created, slugify(company), slugify(session_id)))
    briefing_path = output_root / ("%s-%s-%s-OPERATOR_SEND_BRIEFING.md" % (created, slugify(company), slugify(session_id)))
    files = single_packet_files(manifest_path, manifest)
    replacements = single_replacements(manifest_path, manifest, files)
    generated_files = portable_file_entries(
        [(source, archive_name) for source, archive_name in files if archive_name != "manifest.json"],
        replacements,
    )
    portable_manifest_text = replace_text_values(
        json.dumps(portable_single_manifest(manifest), indent=2, sort_keys=True) + "\n",
        replacements,
    )
    generated_files.append(("manifest.json", portable_manifest_text))
    export_manifest = {
        "export_type": "agent_capsule.founder_review_packet_export",
        "export_version": 1,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "company": company,
        "source_manifest": manifest_path.as_posix(),
        "send_status": manifest["send_status"],
        "reviewed_product_reference": manifest.get("reviewed_product_reference"),
        "readiness_receipt_status": manifest["readiness_receipt_status"],
        "readiness_receipt_git_commit": manifest.get("readiness_receipt_git_commit"),
        "verified_review_session_id": session_id,
        "zip_path": output_path.as_posix(),
        "operator_send_briefing_path": briefing_path.as_posix(),
        "included_files": [START_HERE, LIMITATIONS, CUSTOMER_PILOT_HANDOFF] + [archive_name for _source, archive_name in files],
        "safety": {
            "forbidden_suffixes": sorted(FORBIDDEN_SUFFIXES),
            "signed_urls_and_tokens_scanned": True,
            "raw_payload_sidecars_included": False,
        },
    }
    generated_files.insert(0, (START_HERE, render_single_start_here(export_manifest)))
    generated_files.insert(1, (LIMITATIONS, render_packet_limitations()))
    generated_files.insert(2, (CUSTOMER_PILOT_HANDOFF, render_customer_pilot_handoff()))
    write_zip(
        output_path,
        root_name,
        [],
        export_manifest,
        generated_files,
        embedded_export_manifest=portable_export_manifest(export_manifest),
    )
    write_operator_briefing(briefing_path, render_single_operator_briefing(export_manifest))
    return export_manifest


def validate_batch_manifest(manifest_path: Path) -> dict[str, Any]:
    manifest = load_json(manifest_path)
    if manifest.get("send_status") != "ready_to_send":
        raise SystemExit("Founder review batch manifest is not ready_to_send: %s" % manifest_path)
    if manifest.get("readiness_receipt_status") != "passed":
        raise SystemExit("Founder review batch manifest does not have a passed readiness receipt: %s" % manifest_path)
    reviewers = manifest.get("reviewers")
    if not isinstance(reviewers, list) or len(reviewers) < 25 or len(reviewers) > 30:
        raise SystemExit("Founder review batch must contain 25-30 reviewer entries: %s" % manifest_path)
    if int(manifest.get("reviewer_count") or 0) != len(reviewers):
        raise SystemExit("Founder review batch reviewer_count does not match reviewers list: %s" % manifest_path)
    return manifest


def batch_reviewer_files(manifest_path: Path, reviewer: dict[str, Any]) -> list[tuple[Path, str]]:
    required = {
        "handoff": "handoff.md",
        "enterprise_checklist": "ENTERPRISE_REVIEW_CHECKLIST.md",
        "feedback": "feedback-form.md",
    }
    files = []
    for key, archive_name in required.items():
        value = reviewer.get(key)
        if not isinstance(value, str) or not value:
            raise SystemExit("Reviewer entry is missing %s" % key)
        files.append((resolve_packet_path(value, manifest_path), archive_name))
    for source, _archive_name in files:
        ensure_safe_file(source)
    return files


def reviewer_export_manifest(
    batch: str,
    reviewer_count: int,
    reviewer: dict[str, Any],
    checkout_commit: str | None = None,
    product_reference: str | None = None,
) -> dict[str, Any]:
    return {
        "manifest_type": "agent_capsule.founder_review_reviewer_packet",
        "manifest_version": 1,
        "batch": batch,
        "reviewer_count": reviewer_count,
        "required_checkout_commit": checkout_commit,
        "reviewed_product_reference": product_reference,
        "slot": reviewer.get("slot"),
        "company": reviewer.get("company"),
        "included_files": [
            START_HERE,
            LIMITATIONS,
            CUSTOMER_PILOT_HANDOFF,
            "handoff.md",
            "ENTERPRISE_REVIEW_CHECKLIST.md",
            "feedback-form.md",
            "reviewer-manifest.json",
            "EXPORT_MANIFEST.json",
        ],
        "privacy": {
            "full_batch_manifest_included": False,
            "other_reviewer_entries_included": False,
        },
    }


def export_batch(manifest_path: Path, output_root: Path) -> dict[str, Any]:
    manifest = validate_batch_manifest(manifest_path)
    batch = str(manifest.get("batch") or "batch")
    product_reference = manifest.get("reviewed_product_reference")
    created = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    batch_output_dir = output_root / ("%s-%s" % (created, slugify(batch)))
    exports = []
    for reviewer in manifest["reviewers"]:
        if not isinstance(reviewer, dict):
            raise SystemExit("Reviewer entry must be an object")
        company = str(reviewer.get("company") or reviewer.get("slot") or "reviewer")
        slot = str(reviewer.get("slot") or slugify(company))
        root_name = "agent-capsule-founder-review-%s" % slugify(slot)
        output_path = batch_output_dir / ("%s-%s.zip" % (slugify(slot), slugify(company)))
        files = batch_reviewer_files(manifest_path, reviewer)
        replacements = batch_replacements(manifest_path, manifest, reviewer, files)
        generated_files = portable_file_entries(files, replacements)
        reviewer_manifest_text = json.dumps(
            reviewer_export_manifest(
                batch,
                len(manifest["reviewers"]),
                reviewer,
                manifest.get("readiness_receipt_git_commit"),
                product_reference,
            ),
            indent=2,
            sort_keys=True,
        ) + "\n"
        export_manifest = {
            "export_type": "agent_capsule.founder_review_packet_export",
            "export_version": 1,
            "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "batch": batch,
            "slot": slot,
            "company": company,
            "source_manifest": manifest_path.as_posix(),
            "send_status": manifest["send_status"],
            "reviewed_product_reference": product_reference,
            "readiness_receipt_status": manifest["readiness_receipt_status"],
            "readiness_receipt_git_commit": manifest.get("readiness_receipt_git_commit"),
            "verified_review_session_id": manifest.get("readiness_receipt_verified_review_session_id"),
            "zip_path": output_path.as_posix(),
            "included_files": [START_HERE, LIMITATIONS, CUSTOMER_PILOT_HANDOFF] + [archive_name for _source, archive_name in files],
            "safety": {
                "forbidden_suffixes": sorted(FORBIDDEN_SUFFIXES),
                "signed_urls_and_tokens_scanned": True,
                "raw_payload_sidecars_included": False,
            },
        }
        generated_files.insert(0, (START_HERE, render_reviewer_start_here(export_manifest)))
        generated_files.insert(1, (LIMITATIONS, render_packet_limitations()))
        generated_files.insert(2, (CUSTOMER_PILOT_HANDOFF, render_customer_pilot_handoff()))
        generated_files.append(("reviewer-manifest.json", reviewer_manifest_text))
        write_zip(
            output_path,
            root_name,
            [],
            export_manifest,
            generated_files,
            embedded_export_manifest=portable_export_manifest(export_manifest),
        )
        exports.append(export_manifest)
    summary = {
        "export_type": "agent_capsule.founder_review_batch_export",
        "export_version": 1,
        "batch": batch,
        "source_manifest": manifest_path.as_posix(),
        "reviewer_count": len(exports),
        "output_dir": batch_output_dir.as_posix(),
        "operator_send_briefing_path": (batch_output_dir / "OPERATOR_SEND_BRIEFING.md").as_posix(),
        "exports": exports,
    }
    batch_output_dir.mkdir(parents=True, exist_ok=True)
    (batch_output_dir / "EXPORTS.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_operator_briefing(batch_output_dir / "OPERATOR_SEND_BRIEFING.md", render_batch_operator_briefing(summary))
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export safe founder/customer review packet zip files.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--manifest", help="Path to a single founder handoff manifest.json.")
    group.add_argument("--batch-manifest", help="Path to a founder review batch manifest.json.")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_ROOT), help="Directory for zip exports.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable export metadata.")
    args = parser.parse_args(argv)

    output_root = Path(args.output_dir)
    if args.manifest:
        result = export_single(Path(args.manifest), output_root)
    else:
        result = export_batch(Path(args.batch_manifest), output_root)

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        if result["export_type"] == "agent_capsule.founder_review_packet_export":
            print("Founder review packet export created.")
            print("Zip: %s" % result["zip_path"])
        else:
            print("Founder review batch export created.")
            print("Reviewers: %s" % result["reviewer_count"])
            print("Output: %s" % result["output_dir"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
