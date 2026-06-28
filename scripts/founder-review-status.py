#!/usr/bin/env python3
"""Show operational status for a founder/developer review batch."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SCORER_SCRIPT = ROOT / "scripts" / "founder-feedback-summary.py"
DEFAULT_BATCH_ROOT = Path(".agent-capsule/founder-review-batches")
DEFAULT_FEEDBACK_ROOT = Path(".agent-capsule/founder-feedback")
DEFAULT_INTAKE_ROOT = Path(".agent-capsule/founder-review-intake")
COHORT_METRICS = (
    "unique_evaluators",
    "unique_companies",
    "founder_operator_reviewers",
    "technical_builder_reviewers",
    "buyer_security_reviewers",
)


def load_scorer() -> Any:
    spec = importlib.util.spec_from_file_location("founder_feedback_summary_for_status", SCORER_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load %s" % SCORER_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["founder_feedback_summary_for_status"] = module
    spec.loader.exec_module(module)
    return module


scorer = load_scorer()


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return slug or "batch"


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("%s is not valid JSON: %s" % (path, exc)) from exc
    if not isinstance(payload, dict):
        raise SystemExit("%s must contain a JSON object" % path)
    return payload


def resolved_local_path(value: str) -> str:
    path = Path(value)
    if not path.is_absolute():
        path = Path.cwd() / path
    return path.resolve().as_posix()


def load_intake_receipts(intake_root: Path, batch: str) -> dict[str, Any]:
    receipts: list[dict[str, Any]] = []
    by_feedback: dict[str, dict[str, Any]] = {}
    issues: list[str] = []
    if not intake_root.exists():
        return {
            "root": intake_root.as_posix(),
            "status": "not_found",
            "count": 0,
            "verified_count": 0,
            "receipts": receipts,
            "by_feedback": by_feedback,
            "issues": issues,
        }
    for receipt_path in sorted(intake_root.rglob("INTAKE_RECEIPT.json")):
        try:
            payload = load_json(receipt_path)
        except SystemExit as exc:
            issues.append("%s: %s" % (receipt_path.as_posix(), exc))
            continue
        if payload.get("receipt_type") != "agent_capsule.founder_review_return_intake_receipt":
            issues.append("%s: wrong receipt_type" % receipt_path.as_posix())
            continue
        if str(payload.get("batch") or "") != batch:
            continue
        status = str(payload.get("status") or "")
        feedback_form = str(payload.get("feedback_form") or "")
        entry = {
            "path": receipt_path.as_posix(),
            "status": status,
            "return_zip": payload.get("return_zip"),
            "company": payload.get("company"),
            "evaluator_name": payload.get("evaluator_name"),
            "review_session_id": payload.get("review_session_id"),
            "feedback_form": feedback_form,
            "artifact_files_verified": bool(payload.get("artifact_files_verified")),
            "real_agent_verification_summary_bound": bool(payload.get("real_agent_verification_summary_bound")),
        }
        receipts.append(entry)
        if status == "intaked_verified_return" and feedback_form:
            feedback_key = resolved_local_path(feedback_form)
            if feedback_key in by_feedback:
                issues.append("multiple intake receipts point to %s" % feedback_form)
            by_feedback[feedback_key] = entry
    verified_count = sum(1 for item in receipts if item.get("status") == "intaked_verified_return")
    return {
        "root": intake_root.as_posix(),
        "status": "loaded" if receipts else "empty",
        "count": len(receipts),
        "verified_count": verified_count,
        "receipts": receipts,
        "by_feedback": by_feedback,
        "issues": issues,
    }


def load_send_receipt(send_receipt: Path | None, batch: str) -> dict[str, Any]:
    if send_receipt is None:
        return {
            "status": "not_attached",
            "path": None,
            "reviewer_send_plan_count": 0,
            "return_contract": [],
            "by_slot": {},
            "issues": [],
        }
    if not send_receipt.exists():
        raise SystemExit("Batch send receipt does not exist: %s" % send_receipt)
    payload = load_json(send_receipt)
    issues: list[str] = []
    if payload.get("receipt_type") != "agent_capsule.founder_review_batch_send_receipt":
        issues.append("receipt_type is %s" % (payload.get("receipt_type") or "missing"))
    if str(payload.get("batch") or "") != batch:
        issues.append("receipt batch is %s, not %s" % (payload.get("batch") or "missing", batch))
    reviewer_send_plan = payload.get("reviewer_send_plan")
    if not isinstance(reviewer_send_plan, list):
        issues.append("reviewer_send_plan is missing or not a list")
        reviewer_send_plan = []
    return_contract = payload.get("return_contract")
    if not isinstance(return_contract, list):
        issues.append("return_contract is missing or not a list")
        return_contract = []
    by_slot: dict[str, dict[str, Any]] = {}
    for item in reviewer_send_plan:
        if not isinstance(item, dict):
            issues.append("reviewer_send_plan contains a non-object entry")
            continue
        slot = str(item.get("slot") or "").strip()
        if not slot:
            issues.append("reviewer_send_plan entry is missing slot")
            continue
        if slot in by_slot:
            issues.append("reviewer_send_plan contains duplicate slot %s" % slot)
        by_slot[slot] = item
    return {
        "status": "loaded" if not issues else "invalid",
        "path": send_receipt.as_posix(),
        "reviewer_send_plan_count": len(by_slot),
        "return_contract": return_contract,
        "by_slot": by_slot,
        "issues": issues,
    }


def form_was_returned(fields: dict[str, str]) -> bool:
    yes_no_fields = [
        "Did the first screen show your real agent?",
        "Did the private review link open on your real run without Agent Capsule team help?",
        "Did anything feel canned or disconnected from your real agent?",
        "Could you explain where data went after 5 minutes?",
        "Could you identify a policy change to make?",
        "Could you generate and verify customer evidence?",
    ]
    open_fields = [
        "Evaluation date",
        "Time from checkout to review console",
        "Evidence package path",
        "Policy patch path",
        "Customer report path",
        "TRACE claim path",
        "Gateway claim path",
        "Enterprise trust record path",
        "What would block using this with a customer?",
        "What would make this sticky enough to use weekly?",
        "What confused you?",
        "What felt production-ready enough for customer review?",
        "Price expectation",
        "Security/procurement concern",
        "Missing SDK/runtime support",
        "Top 3 requested improvements",
    ]
    pay_value = fields.get("Would you pay for this today?", "")
    if not scorer.is_placeholder(pay_value) and (scorer.pay_signal(pay_value) or scorer.is_no(pay_value)):
        return True
    return any(scorer.is_yes(fields.get(field, "")) or scorer.is_no(fields.get(field, "")) for field in yes_no_fields) or any(
        not scorer.is_placeholder(fields.get(field, "")) for field in open_fields
    )


def reviewer_status(review: dict[str, Any] | None, returned: bool, feedback_exists: bool, verified_mode: bool) -> str:
    if not feedback_exists:
        return "missing_feedback_form"
    if not returned:
        return "awaiting_return"
    if review is None:
        return "returned_unscored"
    if review.get("used_example"):
        return "invalid_used_example"
    if review.get("canned_or_disconnected_reported") or review.get("demo_reported"):
        return "invalid_canned_or_disconnected_reported"
    if review.get("artifact_verification_issues") or review.get("real_agent_verification_summary_issues"):
        return "returned_artifact_verification_failed"
    if review.get("completed_real_evaluation"):
        return "countable_real_evaluation" if verified_mode else "returned_real_agent_form_unverified"
    return "returned_not_countable"


def status_from_summary(summary: dict[str, Any], returned_count: int, verified_mode: bool) -> str:
    metrics = summary.get("metrics", {})
    if summary.get("ok_to_claim_founder_readiness"):
        return "verified_founder_ready"
    if metrics.get("repeated_unresolved_issue_themes", 0):
        return "fixes_required_before_next_batch"
    if returned_count == 0:
        return "awaiting_first_returns"
    if metrics.get("completed_real_evaluations", 0) < summary.get("thresholds", {}).get("completed_real_evaluations", 25):
        return "more_reviews_required"
    if not verified_mode:
        return "run_strict_artifact_verification"
    return "not_claimable"


def manifest_sendability(manifest: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    send_status = str(manifest.get("send_status") or "")
    if send_status != "ready_to_send":
        issues.append("batch manifest send_status is %s, not ready_to_send" % (send_status or "missing"))
    reviewer_count = int(manifest.get("reviewer_count") or 0)
    if reviewer_count < 25 or reviewer_count > 30:
        issues.append("batch manifest reviewer_count=%s outside required 25-30" % reviewer_count)
    cohort_quality = manifest.get("cohort_quality")
    if not isinstance(cohort_quality, dict):
        issues.append("batch manifest is missing cohort_quality")
    elif cohort_quality.get("status") != "passed":
        issues.append("batch manifest cohort_quality status is %s" % (cohort_quality.get("status") or "missing"))
    return {
        "status": "sendable" if not issues else "not_sendable",
        "send_status": send_status or "missing",
        "reviewer_count": reviewer_count,
        "cohort_quality_status": (
            str(cohort_quality.get("status") or "missing")
            if isinstance(cohort_quality, dict)
            else "missing"
        ),
        "issues": issues,
    }


def build_cohort_progress(summary: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    metrics = summary.get("metrics", {})
    thresholds = summary.get("thresholds", {})
    progress_metrics = {key: int(metrics.get(key) or 0) for key in COHORT_METRICS}
    progress_thresholds = {key: int(thresholds.get(key) or 0) for key in COHORT_METRICS}
    gates = {
        key: progress_metrics[key] >= progress_thresholds[key]
        for key in COHORT_METRICS
    }
    remaining = {
        key: max(progress_thresholds[key] - progress_metrics[key], 0)
        for key in COHORT_METRICS
    }
    return {
        "status": "passed" if all(gates.values()) else "incomplete",
        "metrics": progress_metrics,
        "thresholds": progress_thresholds,
        "gates": gates,
        "remaining": remaining,
        "send_cohort_quality": manifest.get("cohort_quality"),
    }


def cohort_next_action(cohort_progress: dict[str, Any]) -> str:
    labels = {
        "unique_evaluators": "distinct qualified reviewers",
        "unique_companies": "unique companies",
        "founder_operator_reviewers": "founder/operator reviews",
        "technical_builder_reviewers": "technical-builder reviews",
        "buyer_security_reviewers": "buyer/security reviews",
    }
    missing = [
        "%s %s" % (count, labels[key])
        for key, count in cohort_progress.get("remaining", {}).items()
        if count
    ]
    if not missing:
        return ""
    return "Target remaining qualified returns to satisfy cohort mix: %s." % ", ".join(missing)


def build_status(
    *,
    batch: str,
    manifest_path: Path,
    feedback_dir: Path,
    artifact_root: Path,
    intake_root: Path,
    send_receipt: Path | None,
    verify_artifacts: bool,
    require_verification_summary: bool,
) -> dict[str, Any]:
    manifest = load_json(manifest_path)
    reviewers = manifest.get("reviewers")
    if not isinstance(reviewers, list) or not all(isinstance(item, dict) for item in reviewers):
        raise SystemExit("%s must include a reviewers array" % manifest_path)

    feedback_paths = scorer.discover_feedback(feedback_dir)
    summary = scorer.score_feedback(
        feedback_paths,
        verify_artifacts=verify_artifacts,
        require_verification_summary=require_verification_summary,
        artifact_root=artifact_root,
    )
    verified_mode = bool(verify_artifacts and require_verification_summary)
    reviews_by_path = {
        Path(str(review["path"])).resolve(): review
        for review in summary.get("reviews", [])
        if isinstance(review, dict) and review.get("path")
    }
    intake_index = load_intake_receipts(intake_root, batch)
    send_receipt_index = load_send_receipt(send_receipt, batch)
    send_plan_by_slot = send_receipt_index["by_slot"]

    reviewer_rows = []
    status_counts: dict[str, int] = {}
    returned_count = 0
    for item in reviewers:
        slot = str(item.get("slot") or "")
        send_plan = send_plan_by_slot.get(slot)
        feedback_value = str(item.get("feedback") or "")
        feedback_path = Path(feedback_value)
        if not feedback_path.is_absolute():
            feedback_path = (Path.cwd() / feedback_path).resolve()
        feedback_exists = feedback_path.exists()
        fields = scorer.parse_feedback(feedback_path) if feedback_exists else {field: "" for field in scorer.FIELDS}
        returned = feedback_exists and form_was_returned(fields)
        returned_count += int(returned)
        review = reviews_by_path.get(feedback_path.resolve())
        intake_receipt = intake_index["by_feedback"].get(feedback_path.resolve().as_posix())
        status = reviewer_status(review, returned, feedback_exists, verified_mode)
        status_counts[status] = status_counts.get(status, 0) + 1
        reviewer_rows.append({
            "slot": slot,
            "company": item.get("company"),
            "feedback": feedback_value,
            "handoff": item.get("handoff"),
            "enterprise_checklist": item.get("enterprise_checklist"),
            "send_zip": send_plan.get("zip_path") if send_plan else None,
            "send_message": send_plan.get("send_message") if send_plan else None,
            "expected_return": send_plan.get("expected_return") if send_plan else [],
            "send_plan_status": "planned" if send_plan else ("not_attached" if send_receipt_index["status"] == "not_attached" else "missing_from_send_receipt"),
            "returned": returned,
            "status": status,
            "completed_real_evaluation": bool(review and review.get("completed_real_evaluation")),
            "used_example": bool(review and review.get("used_example")),
            "canned_or_disconnected_reported": bool(
                review and (review.get("canned_or_disconnected_reported") or review.get("demo_reported"))
            ),
            "artifact_verification_issues": review.get("artifact_verification_issues") if review else [],
            "real_agent_verification_summary_issues": review.get("real_agent_verification_summary_issues") if review else [],
            "intake_receipt": intake_receipt.get("path") if intake_receipt else None,
            "intake_status": intake_receipt.get("status") if intake_receipt else None,
            "return_zip": intake_receipt.get("return_zip") if intake_receipt else None,
        })

    status = status_from_summary(summary, returned_count, verified_mode)
    sendability = manifest_sendability(manifest)
    if sendability["status"] != "sendable":
        status = "batch_not_sendable"
    manifest_slots = {str(item.get("slot") or "") for item in reviewers}
    extra_send_slots = sorted(slot for slot in send_plan_by_slot if slot not in manifest_slots)
    missing_send_slots = sorted(slot for slot in manifest_slots if send_receipt_index["status"] == "loaded" and slot not in send_plan_by_slot)
    if extra_send_slots:
        send_receipt_index["issues"].append("send receipt has slots not present in manifest: %s" % ", ".join(extra_send_slots))
    if missing_send_slots:
        send_receipt_index["issues"].append("send receipt is missing manifest slots: %s" % ", ".join(missing_send_slots))
    if send_receipt_index["status"] == "loaded" and send_receipt_index["issues"]:
        send_receipt_index["status"] = "invalid"
    cohort_progress = build_cohort_progress(summary, manifest)
    cohort_progress["verification_mode"] = "artifact_verified" if verified_mode else "forms_only_unverified_artifacts"
    cohort_progress["metric_label"] = (
        "verified countable real evaluations"
        if verified_mode
        else "returned real-agent forms with unverified artifacts"
    )
    missing_reviewers = [
        row for row in reviewer_rows
        if row["status"] in {
            "missing_feedback_form",
            "awaiting_return",
            "returned_not_countable",
            "returned_artifact_verification_failed",
            "invalid_used_example",
            "invalid_canned_or_disconnected_reported",
        }
    ]
    next_actions = []
    if sendability["status"] != "sendable":
        next_actions.append("Regenerate this batch with a passed readiness receipt and passing cohort_quality before sending or scoring external reviews.")
    if send_receipt_index["status"] == "invalid":
        next_actions.append("Resolve batch send receipt mismatches before using reviewer_send_plan for follow-up.")
    if status == "awaiting_first_returns":
        next_actions.append("Collect returned feedback forms from the 25-30 reviewers; do not claim founder readiness.")
    if missing_reviewers:
        next_actions.append("Follow up with missing or non-countable reviewers listed in reviewer_status.")
    if returned_count and intake_index["verified_count"] < returned_count:
        next_actions.append("Run scripts/intake-founder-review-return.py for returned packets not represented by a verified INTAKE_RECEIPT.json.")
    if summary.get("fix_backlog"):
        next_actions.append("Fix repeated issue themes before counting the next batch.")
    cohort_action = cohort_next_action(cohort_progress)
    if cohort_action:
        next_actions.append(cohort_action)
    if not verified_mode:
        next_actions.append("Run with --verify-artifacts --require-verification-summary or use scripts/score-founder-review-batch.sh before any readiness claim.")
    next_actions.append("Strict scoring command: bash scripts/score-founder-review-batch.sh --batch %s" % batch)

    return {
        "receipt_type": "agent_capsule.founder_review_status",
        "receipt_version": 1,
        "generated_at": now_iso(),
        "batch": batch,
        "status": status,
        "manifest": str(manifest_path),
        "feedback_dir": str(feedback_dir),
        "artifact_root": str(artifact_root),
        "intake_root": str(intake_root),
        "send_status": manifest.get("send_status"),
        "batch_sendability": sendability,
        "reviewer_count": len(reviewers),
        "feedback_forms_found": len(feedback_paths),
        "returned_feedback_count": returned_count,
        "status_counts": status_counts,
        "verification_mode": "artifact_verified" if verified_mode else "forms_only_unverified_artifacts",
        "returned_real_agent_forms_unverified": (
            0
            if verified_mode
            else int(summary.get("metrics", {}).get("completed_real_evaluations") or 0)
        ),
        "verified_countable_real_evaluations": (
            int(summary.get("metrics", {}).get("completed_real_evaluations") or 0)
            if verified_mode
            else 0
        ),
        "metrics": summary.get("metrics", {}),
        "gates": summary.get("gates", {}),
        "cohort_progress": cohort_progress,
        "return_intake": {
            "root": intake_index["root"],
            "status": intake_index["status"],
            "receipt_count": intake_index["count"],
            "verified_return_count": intake_index["verified_count"],
            "issues": intake_index["issues"],
        },
        "send_receipt": {
            "status": send_receipt_index["status"],
            "path": send_receipt_index["path"],
            "reviewer_send_plan_count": send_receipt_index["reviewer_send_plan_count"],
            "return_contract": send_receipt_index["return_contract"],
            "issues": send_receipt_index["issues"],
        },
        "claim_readiness_blockers": summary.get("claim_readiness_blockers", []),
        "open_repeated_issue_count": len(summary.get("fix_backlog", [])),
        "reviewer_status": reviewer_rows,
        "next_actions": next_actions,
        "ok_to_claim_founder_readiness": bool(summary.get("ok_to_claim_founder_readiness")),
        "not_a_claim": [
            "This status receipt is an operational tracker, not a founder-readiness claim.",
            "Founder readiness is claimable only from agent_capsule.founder_readiness_claim_receipt after strict artifact verification.",
        ],
    }


def render_markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# Founder Review Status",
        "",
        "Batch: `%s`" % payload["batch"],
        "Status: `%s`" % payload["status"],
        "Reviewers: `%s`" % payload["reviewer_count"],
        "Returned feedback: `%s`" % payload["returned_feedback_count"],
        "Verified intake receipts: `%s`" % payload.get("return_intake", {}).get("verified_return_count", 0),
        (
            "Verified countable real evaluations: `%s`" % payload.get("verified_countable_real_evaluations", 0)
            if payload.get("verification_mode") == "artifact_verified"
            else "Returned real-agent forms, artifacts unverified: `%s`" % payload.get("returned_real_agent_forms_unverified", 0)
        ),
        "",
        "## Send Receipt",
        "",
        "Status: `%s`" % payload.get("send_receipt", {}).get("status", "not_attached"),
        "Receipt: `%s`" % (payload.get("send_receipt", {}).get("path") or ""),
        "Reviewer send plan entries: `%s`" % payload.get("send_receipt", {}).get("reviewer_send_plan_count", 0),
        "",
    ]
    return_contract = payload.get("send_receipt", {}).get("return_contract") or []
    if return_contract:
        lines.extend([
            "| Review type | Expected files | Operator action |",
            "| --- | --- | --- |",
        ])
        for item in return_contract:
            if not isinstance(item, dict):
                continue
            expected_files = ", ".join(str(value) for value in item.get("expected_files", []) if value)
            lines.append("| `%s` | %s | %s |" % (
                item.get("review_type") or "",
                expected_files,
                item.get("operator_action") or "",
            ))
        lines.append("")
    if payload.get("send_receipt", {}).get("issues"):
        lines.append("Send receipt issues:")
        for issue in payload["send_receipt"]["issues"]:
            lines.append("- %s" % issue)
        lines.append("")
    lines.extend([
        "## Cohort Progress",
        "",
        "| Gate | Returns | Required | Remaining | Status |",
        "| --- | ---: | ---: | ---: | --- |",
    ])
    cohort_progress = payload.get("cohort_progress", {})
    for key in COHORT_METRICS:
        lines.append("| `%s` | %s | %s | %s | %s |" % (
            key,
            cohort_progress.get("metrics", {}).get(key, 0),
            cohort_progress.get("thresholds", {}).get(key, 0),
            cohort_progress.get("remaining", {}).get(key, 0),
            "pass" if cohort_progress.get("gates", {}).get(key) else "review",
        ))
    lines.extend([
        "",
        "## Gates",
        "",
    ])
    for key, passed in payload.get("gates", {}).items():
        lines.append("- `%s`: %s" % (key, "pass" if passed else "review"))
    lines.extend(["", "## Reviewer Status", "", "| Slot | Company | Status | Send zip | Intake | Feedback |", "| --- | --- | --- | --- | --- | --- |"])
    for row in payload["reviewer_status"]:
        lines.append("| `%s` | %s | `%s` | `%s` | `%s` | `%s` |" % (
            row.get("slot") or "",
            row.get("company") or "",
            row.get("status") or "",
            row.get("send_zip") or "",
            row.get("intake_status") or "",
            row.get("feedback") or "",
        ))
    lines.extend(["", "## Next Actions", ""])
    for action in payload["next_actions"]:
        lines.append("- %s" % action)
    lines.extend(["", "## Non-Claim", ""])
    for item in payload["not_a_claim"]:
        lines.append("- %s" % item)
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Show operational status for a founder/developer review batch.")
    parser.add_argument("--batch", default="batch-1", help="Batch id. Defaults to batch-1.")
    parser.add_argument("--manifest", help="Batch manifest path. Defaults under .agent-capsule/founder-review-batches/<batch>/manifest.json.")
    parser.add_argument("--feedback-dir", help="Feedback form directory. Defaults under .agent-capsule/founder-feedback/<batch>.")
    parser.add_argument("--artifact-root", default=".", help="Root used to resolve artifact paths when verifying artifacts.")
    parser.add_argument("--intake-root", default=str(DEFAULT_INTAKE_ROOT), help="Root containing INTAKE_RECEIPT.json files from returned packets.")
    parser.add_argument("--send-receipt", help="Batch send receipt from send-customer-pilot-batch.sh. Adds reviewer zip and return-contract tracking.")
    parser.add_argument("--verify-artifacts", action="store_true", help="Verify referenced artifact files and .sha256 sidecars before counting evidence.")
    parser.add_argument("--require-verification-summary", action="store_true", help="Require real-agent verification summary binding for referenced artifacts.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable status JSON.")
    parser.add_argument("--output", help="Write markdown status report.")
    parser.add_argument("--receipt-output", help="Write machine-readable status receipt JSON.")
    args = parser.parse_args(argv)

    batch = slugify(args.batch)
    manifest_path = Path(args.manifest) if args.manifest else DEFAULT_BATCH_ROOT / batch / "manifest.json"
    feedback_dir = Path(args.feedback_dir) if args.feedback_dir else DEFAULT_FEEDBACK_ROOT / batch
    artifact_root = Path(args.artifact_root)
    if not manifest_path.exists():
        raise SystemExit("Batch manifest does not exist: %s" % manifest_path)

    payload = build_status(
        batch=batch,
        manifest_path=manifest_path,
        feedback_dir=feedback_dir,
        artifact_root=artifact_root,
        intake_root=Path(args.intake_root),
        send_receipt=Path(args.send_receipt) if args.send_receipt else None,
        verify_artifacts=args.verify_artifacts,
        require_verification_summary=args.require_verification_summary,
    )
    if args.receipt_output:
        receipt_path = Path(args.receipt_output)
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(render_markdown(payload), encoding="utf-8")
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("Founder review status")
        print("Batch: %s" % payload["batch"])
        print("Status: %s" % payload["status"])
        print("Reviewers: %s" % payload["reviewer_count"])
        print("Returned feedback: %s" % payload["returned_feedback_count"])
        print("Verified intake receipts: %s" % payload["return_intake"]["verified_return_count"])
        print("Send receipt: %s" % payload["send_receipt"]["status"])
        if payload.get("verification_mode") == "artifact_verified":
            print("Verified countable real evaluations: %s" % payload.get("verified_countable_real_evaluations", 0))
        else:
            print("Returned real-agent forms, artifacts unverified: %s" % payload.get("returned_real_agent_forms_unverified", 0))
        print("Cohort progress: %s" % payload["cohort_progress"]["status"])
        print("Next action: %s" % payload["next_actions"][0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
