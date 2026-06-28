#!/usr/bin/env python3
"""Create a 25-30 evaluator founder/developer review batch."""

from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
HANDOFF_SCRIPT = ROOT / "scripts" / "create-founder-handoff-packet.py"
DEFAULT_BATCH_ROOT = Path(".agent-capsule/founder-review-batches")
DEFAULT_HANDOFF_ROOT = Path(".agent-capsule/handoffs")
DEFAULT_FEEDBACK_ROOT = Path(".agent-capsule/founder-feedback")
COHORT_THRESHOLDS = {
    "named_reviewers": 25,
    "unique_evaluators": 25,
    "unique_companies": 20,
    "founder_operator_reviewers": 8,
    "technical_builder_reviewers": 8,
    "buyer_security_reviewers": 3,
}


@dataclass(frozen=True)
class Reviewer:
    slot: str
    company: str
    evaluator_name: str = ""
    role: str = ""
    evaluator_type: str = ""


def load_handoff_module() -> Any:
    spec = importlib.util.spec_from_file_location("founder_handoff_packet", HANDOFF_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load %s" % HANDOFF_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return slug or "reviewer"


def normalize(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip()).lower()


def evaluator_identity(reviewer: Reviewer) -> str:
    company = normalize(reviewer.company)
    name = normalize(reviewer.evaluator_name)
    return "%s::%s" % (company, name) if company and name else ""


def cohort_categories(reviewer: Reviewer) -> set[str]:
    combined = normalize(" ".join([reviewer.evaluator_type, reviewer.role]))
    categories: set[str] = set()
    if any(keyword in combined for keyword in ("founder", "co-founder", "ceo", "cto", "owner", "operator")):
        categories.add("founder_operator_reviewers")
    if any(keyword in combined for keyword in ("developer", "engineer", "engineering", "platform", "architect", "ml", "ai", "infra")):
        categories.add("technical_builder_reviewers")
    if any(keyword in combined for keyword in ("customer", "security", "procurement", "compliance", "risk", "buyer", "ciso", "cio", "enterprise")):
        categories.add("buyer_security_reviewers")
    return categories


def cohort_profile(reviewers: list[Reviewer]) -> dict[str, Any]:
    slot_values = [slugify(reviewer.slot) for reviewer in reviewers]
    evaluator_identities = {
        identity
        for reviewer in reviewers
        for identity in [evaluator_identity(reviewer)]
        if identity
    }
    thresholds = {
        **COHORT_THRESHOLDS,
        "unique_slots": len(reviewers),
    }
    counts = {
        "reviewer_count": len(reviewers),
        "unique_slots": len(set(slot_values)),
        "named_reviewers": sum(1 for reviewer in reviewers if reviewer.evaluator_name.strip()),
        "unique_evaluators": len(evaluator_identities),
        "unique_companies": len({normalize(reviewer.company) for reviewer in reviewers if reviewer.company.strip()}),
        "founder_operator_reviewers": 0,
        "technical_builder_reviewers": 0,
        "buyer_security_reviewers": 0,
    }
    for reviewer in reviewers:
        for category in cohort_categories(reviewer):
            counts[category] += 1
    gates = {
        key: counts[key] >= threshold
        for key, threshold in thresholds.items()
    }
    issues = [
        "%s=%s below required %s" % (key, counts[key], threshold)
        for key, threshold in thresholds.items()
        if not gates[key]
    ]
    return {
        "status": "passed" if not issues else "failed",
        "thresholds": thresholds,
        "metrics": counts,
        "gates": gates,
        "issues": issues,
    }


def require_sendable_cohort(reviewers: list[Reviewer]) -> dict[str, Any]:
    profile = cohort_profile(reviewers)
    if profile["status"] != "passed":
        raise SystemExit(
            "sendable founder review batches require a named, balanced external cohort: %s"
            % "; ".join(profile["issues"])
        )
    return profile


def parse_reviewer_file(path: Path) -> list[Reviewer]:
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return []
    if path.suffix.lower() == ".csv":
        return parse_reviewer_csv(text)
    reviewers: list[Reviewer] = []
    for index, raw_line in enumerate(text.splitlines(), start=1):
        company = raw_line.strip()
        if not company or company.startswith("#"):
            continue
        reviewers.append(Reviewer(slot="founder-%03d" % index, company=company))
    return reviewers


def parse_reviewer_csv(text: str) -> list[Reviewer]:
    reader = csv.DictReader(text.splitlines())
    if not reader.fieldnames or "company" not in {field.strip().lower() for field in reader.fieldnames}:
        raise SystemExit("CSV reviewer file must include a company column")
    reviewers: list[Reviewer] = []
    for index, row in enumerate(reader, start=1):
        normalized = {key.strip().lower(): (value or "").strip() for key, value in row.items() if key}
        company = normalized.get("company", "")
        if not company:
            continue
        slot = normalized.get("slot") or "founder-%03d" % index
        reviewers.append(
            Reviewer(
                slot=slugify(slot),
                company=company,
                evaluator_name=normalized.get("evaluator_name", ""),
                role=normalized.get("role", ""),
                evaluator_type=normalized.get("evaluator_type", ""),
            )
        )
    return reviewers


def blank_reviewers(count: int) -> list[Reviewer]:
    return [
        Reviewer(slot="founder-%03d" % index, company="Founder review slot %03d" % index)
        for index in range(1, count + 1)
    ]


def merge_reviewers(file_reviewers: list[Reviewer], companies: list[str], count: int) -> list[Reviewer]:
    reviewers = list(file_reviewers)
    start = len(reviewers) + 1
    for offset, company in enumerate(companies):
        reviewers.append(Reviewer(slot="founder-%03d" % (start + offset), company=company))
    if reviewers:
        return reviewers
    return blank_reviewers(count)


def reviewer_template_rows() -> list[Reviewer]:
    rows: list[Reviewer] = []
    for index in range(1, 26):
        if index <= 10:
            role = "Founder CEO"
            evaluator_type = "founder"
        elif index <= 20:
            role = "Platform engineer"
            evaluator_type = "developer"
        else:
            role = "Customer security buyer"
            evaluator_type = "security reviewer"
        rows.append(
            Reviewer(
                slot="founder-%03d" % index,
                company="",
                evaluator_name="",
                role=role,
                evaluator_type=evaluator_type,
            )
        )
    return rows


def render_reviewers_template() -> str:
    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=["slot", "company", "evaluator_name", "role", "evaluator_type"], lineterminator="\n")
    writer.writeheader()
    for reviewer in reviewer_template_rows():
        writer.writerow({
            "slot": reviewer.slot,
            "company": reviewer.company,
            "evaluator_name": reviewer.evaluator_name,
            "role": reviewer.role,
            "evaluator_type": reviewer.evaluator_type,
        })
    return output.getvalue()


def write_reviewers_template(path: Path) -> None:
    if path.exists():
        raise SystemExit("Refusing to overwrite existing reviewers template: %s" % path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_reviewers_template(), encoding="utf-8")


def render_feedback_form(template: str, reviewer: Reviewer, command: str, verification_summary: str = "") -> str:
    content = template.format(company=reviewer.company, command=command, verification_summary=verification_summary)
    replacements = {
        "Evaluator name:": "Evaluator name: %s" % reviewer.evaluator_name if reviewer.evaluator_name else "Evaluator name:",
        "Role:": "Role: %s" % reviewer.role if reviewer.role else "Role:",
        "Evaluator type: founder / developer / customer engineer / security reviewer": (
            "Evaluator type: %s" % reviewer.evaluator_type
            if reviewer.evaluator_type
            else "Evaluator type: founder / developer / customer engineer / security reviewer"
        ),
    }
    for old, new in replacements.items():
        content = content.replace(old, new, 1)
    return content


def render_tracker(
    batch: str,
    created: str,
    command: str,
    reviewers: list[Reviewer],
    cohort: dict[str, Any],
    product_reference: str,
    readiness_receipt: Path | None = None,
    readiness_receipt_payload: dict[str, Any] | None = None,
) -> str:
    receipt_text = (
        readiness_receipt.as_posix()
        if readiness_receipt is not None
        else "not attached - explicit --internal-draft planning batch until a client readiness receipt is attached"
    )
    lines = [
        "# Founder Review Batch Tracker",
        "",
        "Batch: `%s`" % batch,
        "Created: `%s`" % created,
        "Reviewed Agent Capsule product: `%s`" % product_reference,
        "Readiness receipt: `%s`" % receipt_text,
        "Receipt status: `%s`" % readiness_receipt_payload["status"] if readiness_receipt_payload is not None else "Receipt status: `draft_missing_readiness_receipt`",
        "Receipt git commit: `%s`" % readiness_receipt_payload["git_commit"] if readiness_receipt_payload is not None else "Receipt git commit: `not attached`",
        "Real-agent command:",
        "",
        "```bash",
        "bash scripts/start-local-review.sh -- %s" % command,
        "```",
        "",
        "This tracker is for real external founder/developer/customer evaluations only. Do not count source-checkout example output, internal-only walkthroughs, draft handoff packets, or feedback forms without same-session evidence package, policy patch, customer report, TRACE claim, gateway claim, and enterprise trust record hashes.",
        "",
        "## Cohort Quality",
        "",
        "Status: `%s`" % cohort["status"],
        "",
        "| Gate | Actual | Required | Status |",
        "| --- | ---: | ---: | --- |",
    ]
    for key, threshold in cohort["thresholds"].items():
        actual = cohort["metrics"][key]
        lines.append(
            "| `%s` | %s | %s | %s |"
            % (key, actual, threshold, "pass" if cohort["gates"][key] else "review")
        )
    if cohort["issues"]:
        lines.extend(["", "Cohort issues:"])
        lines.extend("- %s" % issue for issue in cohort["issues"])
    lines.extend([
        "",
        "## Batch Gate",
        "",
        "```bash",
        "python3 scripts/founder-feedback-summary.py --input-dir .agent-capsule/founder-feedback/%s --output .agent-capsule/founder-feedback/%s-summary.md" % (batch, batch),
        "python3 scripts/founder-feedback-summary.py --input-dir .agent-capsule/founder-feedback/%s --backlog-output .agent-capsule/founder-feedback/%s-fix-backlog.json" % (batch, batch),
        "bash scripts/score-founder-review-batch.sh --batch %s" % batch,
        "```",
        "",
        "## Reviewers",
        "",
        "| Slot | Company | Evaluator | Type | Handoff | Checklist | Feedback | Status | Next action |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for reviewer in reviewers:
        slot = slugify(reviewer.slot)
        handoff_path = ".agent-capsule/handoffs/%s/%s/handoff.md" % (batch, slot)
        checklist_path = ".agent-capsule/handoffs/%s/%s/ENTERPRISE_REVIEW_CHECKLIST.md" % (batch, slot)
        feedback_path = ".agent-capsule/founder-feedback/%s/%s.md" % (batch, slot)
        lines.append(
            "| `%s` | %s | %s | %s | `%s` | `%s` | `%s` | invited | collect real-agent artifacts |"
            % (
                slot,
                reviewer.company,
                reviewer.evaluator_name or "",
                reviewer.evaluator_type or "",
                handoff_path,
                checklist_path,
                feedback_path,
            )
        )
    lines.extend([
        "",
        "## Fix Loop",
        "",
        "After every five completed forms, run the batch gate and write the fix backlog. Fix any blocker/confusion/SDK/improvement theme that appears in two or more reviews, then continue the next five. Do not claim founder readiness until the strict gate passes across real external reviews and the fix backlog has no open repeated themes.",
        "",
    ])
    return "\n".join(lines)


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create a real-agent founder/developer review batch.")
    parser.add_argument("--batch", default="batch-1", help="Batch id, for example batch-1.")
    parser.add_argument("--count", type=int, default=30, help="Number of blank reviewer slots when no reviewers are provided.")
    parser.add_argument("--company", action="append", default=[], help="Company name to add to the batch. Can be repeated.")
    parser.add_argument("--reviewers-file", help="CSV or newline file of reviewer companies. CSV supports slot,company,evaluator_name,role,evaluator_type.")
    parser.add_argument("--batch-root", default=str(DEFAULT_BATCH_ROOT), help="Directory for batch tracker metadata.")
    parser.add_argument("--handoff-root", default=str(DEFAULT_HANDOFF_ROOT), help="Directory for handoff packets.")
    parser.add_argument("--feedback-root", default=str(DEFAULT_FEEDBACK_ROOT), help="Directory for feedback forms.")
    parser.add_argument("--readiness-receipt", default=None, help="JSON receipt from client-readiness-check for this exact command and commit.")
    parser.add_argument("--product-reference", default=None, help="Reviewed Agent Capsule checkout/tag/install reference to show evaluators.")
    parser.add_argument("--internal-draft", action="store_true", help="Allow draft handoffs without a readiness receipt. Do not send drafts to founders or customers.")
    parser.add_argument("--validate-cohort-only", action="store_true", help="Validate the reviewer cohort and exit before generating packets or requiring a readiness receipt.")
    parser.add_argument("--write-reviewers-template", help="Write a non-sendable reviewers.csv starter with cohort roles prefilled and blank company/evaluator names.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Use -- followed by the real agent command.")
    args = parser.parse_args(argv)

    if args.write_reviewers_template:
        template_path = Path(args.write_reviewers_template)
        write_reviewers_template(template_path)
        print(json.dumps({
            "template_type": "agent_capsule.founder_reviewers_csv_template",
            "template_version": 1,
            "status": "written",
            "path": template_path.as_posix(),
            "reviewer_count": 25,
            "sendable": False,
            "next_action": "Fill company and evaluator_name with real external reviewers, then run --validate-cohort-only.",
        }, indent=2, sort_keys=True))
        return 0

    if args.count < 25 or args.count > 30:
        raise SystemExit("--count must be between 25 and 30")
    file_reviewers = parse_reviewer_file(Path(args.reviewers_file)) if args.reviewers_file else []
    reviewers = merge_reviewers(file_reviewers, args.company, args.count)
    if len(reviewers) < 25 or len(reviewers) > 30:
        raise SystemExit("review batch must contain 25-30 reviewers; got %d" % len(reviewers))
    if args.validate_cohort_only:
        cohort = require_sendable_cohort(reviewers)
        print(json.dumps({
            "validation_type": "agent_capsule.founder_review_cohort_validation",
            "validation_version": 1,
            "status": "passed",
            "reviewer_count": len(reviewers),
            "cohort_quality": cohort,
        }, indent=2, sort_keys=True))
        return 0

    command_parts = list(args.command)
    if command_parts and command_parts[0] == "--":
        command_parts = command_parts[1:]
    if not command_parts:
        raise SystemExit("Missing real agent command after --")

    handoff = load_handoff_module()
    handoff.reject_non_customer_command(command_parts)
    rendered_command = handoff.command_string(command_parts)
    product_reference = (args.product_reference or "").strip() or handoff.default_product_reference()
    readiness_receipt = Path(args.readiness_receipt) if args.readiness_receipt else None
    readiness_receipt_payload = (
        handoff.load_readiness_receipt(readiness_receipt, rendered_command, command_parts)
        if readiness_receipt is not None
        else None
    )
    if readiness_receipt is None and not args.internal_draft:
        raise SystemExit("Founder review batches require --readiness-receipt. Use --internal-draft only for internal planning drafts.")

    cohort = require_sendable_cohort(reviewers) if readiness_receipt is not None else cohort_profile(reviewers)

    created = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    batch = slugify(args.batch)
    batch_dir = Path(args.batch_root) / batch
    handoff_root = Path(args.handoff_root) / batch
    feedback_root = Path(args.feedback_root) / batch
    batch_dir.mkdir(parents=True, exist_ok=True)
    handoff_root.mkdir(parents=True, exist_ok=True)
    feedback_root.mkdir(parents=True, exist_ok=True)

    manifest = {
        "batch": batch,
        "created": created,
        "command": rendered_command,
        "reviewed_product_reference": product_reference,
        "readiness_receipt": readiness_receipt.as_posix() if readiness_receipt is not None else None,
        "readiness_receipt_status": readiness_receipt_payload["status"] if readiness_receipt_payload is not None else None,
        "readiness_receipt_git_commit": readiness_receipt_payload["git_commit"] if readiness_receipt_payload is not None else None,
        "readiness_receipt_generated_at": readiness_receipt_payload.get("generated_at") if readiness_receipt_payload is not None else None,
        "readiness_receipt_verified_review_session_id": (readiness_receipt_payload.get("real_agent_verification") or {}).get("review_session_id") if readiness_receipt_payload is not None else None,
        "readiness_receipt_verified_artifacts": (readiness_receipt_payload.get("real_agent_verification") or {}).get("artifacts") if readiness_receipt_payload is not None else None,
        "send_status": "ready_to_send" if readiness_receipt is not None else "draft_missing_readiness_receipt",
        "reviewer_count": len(reviewers),
        "cohort_quality": cohort,
        "reviewers": [],
    }
    for reviewer in reviewers:
        slot = slugify(reviewer.slot)
        packet_dir = handoff_root / slot
        packet_dir.mkdir(parents=True, exist_ok=True)
        feedback_path = feedback_root / ("%s.md" % slot)
        packet_path = packet_dir / "handoff.md"
        checklist_path = packet_dir / "ENTERPRISE_REVIEW_CHECKLIST.md"
        feedback_path.write_text(
            render_feedback_form(
                handoff.FEEDBACK_TEMPLATE,
                reviewer,
                rendered_command,
                handoff.verification_summary_path(readiness_receipt_payload),
            ),
            encoding="utf-8",
        )
        checklist_path.write_text(
            handoff.render_enterprise_review_checklist(
                company=reviewer.company,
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
            handoff.render_packet(
                company=reviewer.company,
                command=rendered_command,
                created_at=created,
                feedback_path=feedback_path,
                product_reference=product_reference,
                readiness_receipt=readiness_receipt,
                readiness_receipt_payload=readiness_receipt_payload,
                enterprise_checklist_path=checklist_path,
                include_operator_presend=True,
            ),
            encoding="utf-8",
        )
        manifest["reviewers"].append({
            "slot": slot,
            "company": reviewer.company,
            "evaluator_name": reviewer.evaluator_name,
            "role": reviewer.role,
            "evaluator_type": reviewer.evaluator_type,
            "cohort_categories": sorted(cohort_categories(reviewer)),
            "handoff": str(packet_path),
            "enterprise_checklist": str(checklist_path),
            "feedback": str(feedback_path),
        })

    tracker_path = batch_dir / "TRACKER.md"
    tracker_path.write_text(
        render_tracker(
            batch,
            created,
            rendered_command,
            reviewers,
            cohort,
            product_reference,
            readiness_receipt,
            readiness_receipt_payload,
        ),
        encoding="utf-8",
    )
    write_json(batch_dir / "manifest.json", manifest)

    print("Founder review batch created.")
    print("Batch: %s" % batch)
    print("Reviewers: %d" % len(reviewers))
    print("Cohort quality: %s" % cohort["status"])
    print("Tracker: %s" % tracker_path)
    print("Handoffs: %s" % handoff_root)
    print("Feedback forms: %s" % feedback_root)
    print("Strict gate:")
    print("python3 scripts/founder-feedback-summary.py --input-dir %s --backlog-output .agent-capsule/founder-feedback/%s-fix-backlog.json" % (feedback_root, batch))
    print("bash scripts/score-founder-review-batch.sh --batch %s" % batch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
