#!/usr/bin/env python3
"""Create and score founder evaluation feedback forms."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_INPUT_DIR = Path(".agent-capsule/founder-feedback")
THRESHOLDS = {
    "completed_real_evaluations": 25,
    "unique_evaluators": 25,
    "unique_verified_review_sessions": 25,
    "qualified_reviewer_types": 25,
    "unique_companies": 20,
    "founder_operator_reviewers": 8,
    "technical_builder_reviewers": 8,
    "buyer_security_reviewers": 3,
    "unassisted_private_review_link": 20,
    "real_agent_opened": 20,
    "evidence_generated": 18,
    "evidence_artifacts_recorded": 18,
    "enterprise_trust_recorded": 18,
    "policy_identified": 18,
    "sticky_use_case": 15,
    "pilot_or_pay": 15,
    "canned_or_disconnected_reports": 0,
    "used_example": 0,
    "repeated_unresolved_issue_themes": 0,
}
MAXIMUM_GATES = {"canned_or_disconnected_reports", "used_example", "repeated_unresolved_issue_themes"}

TEMPLATE = """# Founder Evaluation Feedback

Evaluation date:
Evaluator name:
Company:
Role:
Evaluator type: founder / developer / customer engineer / security reviewer
Agent/runtime tested:
Command used after --:
Time from checkout to review console:
## Product/security review
Did the first screen show your real agent? yes/no
Did the private review link open on your real run without Agent Capsule team help? yes/no
Did anything feel canned or disconnected from your real agent? yes/no
Could you explain where data went after 5 minutes? yes/no
Could you identify a policy change to make? yes/no
Could you generate and verify customer evidence? yes/no
Real-agent verification summary path:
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


FIELDS = [
    "Evaluation date",
    "Evaluator name",
    "Company",
    "Role",
    "Evaluator type",
    "Agent/runtime tested",
    "Command used after --",
    "Time from checkout to review console",
    "Did the first screen show your real agent?",
    "Did the private review link open on your real run without Agent Capsule team help?",
    "Did anything feel canned or disconnected from your real agent?",
    "Could you explain where data went after 5 minutes?",
    "Could you identify a policy change to make?",
    "Could you generate and verify customer evidence?",
    "Real-agent verification summary path",
    "Evidence package path",
    "Evidence package SHA-256",
    "Policy patch path",
    "Policy patch SHA-256",
    "Customer report path",
    "Customer report SHA-256",
    "TRACE claim path",
    "TRACE claim SHA-256",
    "Gateway claim path",
    "Gateway claim SHA-256",
    "Enterprise trust record path",
    "Enterprise trust record SHA-256",
    "What would block using this with a customer?",
    "What would make this sticky enough to use weekly?",
    "What confused you?",
    "What felt production-ready enough for customer review?",
    "Would you pay for this today?",
    "Price expectation",
    "Security/procurement concern",
    "Missing SDK/runtime support",
    "Top 3 requested improvements",
]

FIELD_ALIASES = {
    "Time from clone to signed URL": "Time from checkout to review console",
    "Time from clone to private review link": "Time from checkout to review console",
    "Did the private review console open on your real run without Agent Capsule team help?": "Did the private review link open on your real run without Agent Capsule team help?",
    "Did you open the private review link on your real run without Agent Capsule team help?": "Did the private review link open on your real run without Agent Capsule team help?",
    "Did you open the signed URL on your real run without Agent Capsule team help?": "Did the private review link open on your real run without Agent Capsule team help?",
    "Did anything feel like a demo, mock, or sample?": "Did anything feel canned or disconnected from your real agent?",
    "What felt enterprise-grade?": "What felt production-ready enough for customer review?",
}

QUALIFIED_REVIEWER_KEYWORDS = (
    "founder",
    "co-founder",
    "ceo",
    "cto",
    "developer",
    "engineer",
    "engineering",
    "platform",
    "security",
    "procurement",
    "customer",
)


COHORT_CATEGORY_KEYWORDS = {
    "founder_operator_reviewers": (
        "founder",
        "co-founder",
        "ceo",
        "cto",
        "owner",
        "operator",
    ),
    "technical_builder_reviewers": (
        "developer",
        "engineer",
        "engineering",
        "platform",
        "architect",
        "ml",
        "ai",
        "infra",
    ),
    "buyer_security_reviewers": (
        "customer",
        "security",
        "procurement",
        "compliance",
        "risk",
        "buyer",
        "ciso",
        "cio",
        "enterprise",
    ),
}


def normalize(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip()).lower()


def is_yes(value: str) -> bool:
    normalized = normalize(value)
    return normalized == "yes" or normalized.startswith("yes ")


def is_no(value: str) -> bool:
    normalized = normalize(value)
    return normalized == "no" or normalized.startswith("no ")


def pay_signal(value: str) -> bool:
    normalized = normalize(value)
    return normalized.startswith("pilot") or normalized.startswith("yes")


def has_substantive_answer(value: str) -> bool:
    return not is_placeholder(value) and len(normalize(value)) >= 8


def used_example(command: str) -> bool:
    normalized = normalize(command)
    return "--example" in normalized or "--claims-triage-example" in normalized


def is_placeholder(value: str) -> bool:
    normalized = normalize(value)
    return (
        not normalized
        or normalized in {
            "yes/no",
            "no / pilot / yes",
            "founder / developer / customer engineer / security reviewer",
            "n/a",
            "na",
            "none",
            "todo",
            "tbd",
        }
        or "path/to/" in normalized
        or "your_agent" in normalized
        or "<" in value
        or ">" in value
    )


def looks_like_sha256(value: str) -> bool:
    normalized = normalize(value)
    if normalized.startswith("sha256:"):
        normalized = normalized[len("sha256:"):]
    return bool(re.fullmatch(r"[0-9a-f]{64}", normalized))


def normalize_sha256(value: str) -> str:
    normalized = normalize(value)
    if not normalized:
        return ""
    if not normalized.startswith("sha256:"):
        normalized = "sha256:" + normalized
    return normalized if re.fullmatch(r"sha256:[0-9a-f]{64}", normalized) else ""


def review_session_id(path: str) -> str:
    parts = path.replace("\\", "/").split("/")
    for index, part in enumerate(parts[:-2]):
        if part == ".agent-capsule" and parts[index + 1] == "review-sessions":
            return parts[index + 2]
    return ""


def artifact_path_matches(path: str, session_id: str, directory: str, suffixes: tuple[str, ...]) -> bool:
    if is_placeholder(path) or not session_id:
        return False
    normalized_path = path.replace("\\", "/")
    session_segment = f"/.agent-capsule/review-sessions/{session_id}/{directory}/"
    return session_segment in "/" + normalized_path and normalized_path.endswith(suffixes)


def artifact_evidence_recorded(fields: dict[str, str]) -> bool:
    package_path = fields["Evidence package path"]
    policy_patch_path = fields["Policy patch path"]
    customer_report_path = fields["Customer report path"]
    trace_claim_path = fields["TRACE claim path"]
    gateway_claim_path = fields["Gateway claim path"]
    trust_record_path = fields["Enterprise trust record path"]
    session_ids = {
        review_session_id(package_path),
        review_session_id(policy_patch_path),
        review_session_id(customer_report_path),
        review_session_id(trace_claim_path),
        review_session_id(gateway_claim_path),
        review_session_id(trust_record_path),
    }
    session_ids.discard("")
    if len(session_ids) != 1:
        return False
    session_id = next(iter(session_ids))
    return (
        artifact_path_matches(package_path, session_id, "evidence", (".json",))
        and artifact_path_matches(policy_patch_path, session_id, "policy-patches", (".policy-patch.yaml", ".policy-patch.yml"))
        and artifact_path_matches(customer_report_path, session_id, "customer-reports", (".customer-report.json",))
        and artifact_path_matches(trace_claim_path, session_id, "trust-records", (".trace-claim.jwt",))
        and artifact_path_matches(gateway_claim_path, session_id, "trust-records", (".gateway-claim.jwt",))
        and artifact_path_matches(trust_record_path, session_id, "trust-records", (".enterprise-trust-record.json",))
        and looks_like_sha256(fields["Evidence package SHA-256"])
        and looks_like_sha256(fields["Policy patch SHA-256"])
        and looks_like_sha256(fields["Customer report SHA-256"])
        and looks_like_sha256(fields["TRACE claim SHA-256"])
        and looks_like_sha256(fields["Gateway claim SHA-256"])
        and looks_like_sha256(fields["Enterprise trust record SHA-256"])
    )


def artifact_review_session_id(fields: dict[str, str]) -> str:
    session_ids = {
        review_session_id(fields[path_field])
        for path_field, _sha_field in ARTIFACT_FIELD_PAIRS
    }
    session_ids.discard("")
    return next(iter(session_ids)) if len(session_ids) == 1 else ""


ARTIFACT_FIELD_PAIRS = (
    ("Evidence package path", "Evidence package SHA-256"),
    ("Policy patch path", "Policy patch SHA-256"),
    ("Customer report path", "Customer report SHA-256"),
    ("TRACE claim path", "TRACE claim SHA-256"),
    ("Gateway claim path", "Gateway claim SHA-256"),
    ("Enterprise trust record path", "Enterprise trust record SHA-256"),
)


def resolve_artifact_path(path_value: str, artifact_root: Path) -> Path:
    path = Path(path_value)
    return path if path.is_absolute() else artifact_root / path


def sha256_file(path: Path) -> str:
    return "sha256:%s" % hashlib.sha256(path.read_bytes()).hexdigest()


def sidecar_sha256(path: Path) -> str:
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if not sidecar.exists():
        return ""
    tokens = sidecar.read_text(encoding="utf-8").split()
    if not tokens:
        return ""
    first_token = tokens[0]
    return normalize_sha256(first_token)


def artifact_files_verified(fields: dict[str, str], artifact_root: Path) -> tuple[bool, list[str]]:
    if not artifact_evidence_recorded(fields):
        return False, ["artifact paths or SHA-256 fields are incomplete"]

    issues: list[str] = []
    for path_field, sha_field in ARTIFACT_FIELD_PAIRS:
        expected = normalize_sha256(fields[sha_field])
        artifact_path = resolve_artifact_path(fields[path_field], artifact_root)
        if not artifact_path.exists():
            issues.append("%s does not exist: %s" % (path_field, artifact_path))
            continue
        actual = sha256_file(artifact_path)
        if not secrets.compare_digest(actual, expected):
            issues.append("%s hash mismatch: expected %s, got %s" % (path_field, expected, actual))
        sidecar = artifact_path.with_suffix(artifact_path.suffix + ".sha256")
        sidecar_digest = sidecar_sha256(artifact_path)
        if not sidecar_digest:
            issues.append("%s sidecar missing or malformed: %s" % (path_field, sidecar))
        elif not secrets.compare_digest(sidecar_digest, expected):
            issues.append("%s sidecar hash mismatch: expected %s, got %s" % (path_field, expected, sidecar_digest))
    return not issues, issues


VERIFICATION_ARTIFACT_FIELDS = {
    "evidence_package": ("Evidence package path", "Evidence package SHA-256"),
    "policy_patch": ("Policy patch path", "Policy patch SHA-256"),
    "customer_report": ("Customer report path", "Customer report SHA-256"),
    "trace_claim": ("TRACE claim path", "TRACE claim SHA-256"),
    "gateway_claim": ("Gateway claim path", "Gateway claim SHA-256"),
    "enterprise_trust_record": ("Enterprise trust record path", "Enterprise trust record SHA-256"),
}


def normalize_artifact_reference(path_value: str) -> str:
    normalized = path_value.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def verification_summary_bound(fields: dict[str, str], artifact_root: Path) -> tuple[bool, list[str]]:
    summary_value = fields["Real-agent verification summary path"]
    if is_placeholder(summary_value):
        return False, ["real-agent verification summary path is missing"]
    summary_path = resolve_artifact_path(summary_value, artifact_root)
    if not summary_path.exists():
        return False, ["real-agent verification summary does not exist: %s" % summary_path]
    try:
        payload = json.loads(summary_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False, ["real-agent verification summary is not valid JSON: %s" % summary_path]
    issues: list[str] = []
    expected = {
        "summary_type": "agent_capsule.real_agent_readiness_verification",
        "summary_version": 1,
        "status": "passed",
    }
    for key, value in expected.items():
        if payload.get(key) != value:
            issues.append("real-agent verification summary must contain %s=%r" % (key, value))
    summary_session = str(payload.get("review_session_id") or "").strip()
    artifact_sessions = {
        review_session_id(fields[path_field])
        for path_field, _sha_field in VERIFICATION_ARTIFACT_FIELDS.values()
    }
    artifact_sessions.discard("")
    if len(artifact_sessions) != 1:
        issues.append("feedback artifacts must share one review session before summary binding")
    elif summary_session != next(iter(artifact_sessions)):
        issues.append("summary review_session_id does not match feedback artifacts")
    artifacts = payload.get("artifacts")
    if not isinstance(artifacts, dict):
        issues.append("real-agent verification summary must include artifacts")
        artifacts = {}
    for artifact_key, (path_field, sha_field) in VERIFICATION_ARTIFACT_FIELDS.items():
        artifact = artifacts.get(artifact_key)
        if not isinstance(artifact, dict):
            issues.append("real-agent verification summary missing artifact %s" % artifact_key)
            continue
        summary_path_value = normalize_artifact_reference(str(artifact.get("relative_path") or ""))
        form_path_value = normalize_artifact_reference(fields[path_field])
        if summary_path_value != form_path_value:
            issues.append("%s path does not match real-agent verification summary" % path_field)
        summary_sha = normalize_sha256(str(artifact.get("sha256") or ""))
        form_sha = normalize_sha256(fields[sha_field])
        if not summary_sha or not secrets.compare_digest(summary_sha, form_sha):
            issues.append("%s does not match real-agent verification summary" % sha_field)
    return not issues, issues


def qualified_reviewer_type(fields: dict[str, str]) -> bool:
    reviewer_type = normalize(fields["Evaluator type"])
    role = normalize(fields["Role"])
    combined = f"{reviewer_type} {role}"
    return any(keyword in combined for keyword in QUALIFIED_REVIEWER_KEYWORDS)


def reviewer_cohort_categories(fields: dict[str, str]) -> list[str]:
    reviewer_type = normalize(fields["Evaluator type"])
    role = normalize(fields["Role"])
    combined = f"{reviewer_type} {role}"
    return [
        category
        for category, keywords in COHORT_CATEGORY_KEYWORDS.items()
        if any(keyword in combined for keyword in keywords)
    ]


def evaluator_key(fields: dict[str, str]) -> str:
    name = normalize(fields["Evaluator name"])
    company = normalize(fields["Company"])
    if is_placeholder(name) or is_placeholder(company):
        return ""
    return f"{company}::{name}"


def split_issue_terms(value: str) -> list[str]:
    terms: list[str] = []
    for raw_part in re.split(r"[\n;]+", value):
        term = re.sub(r"^\s*(?:[-*]|\d+[.)])\s*", "", raw_part).strip()
        normalized = normalize(term)
        if not normalized or normalized in {"none", "n/a", "na", "no", "nothing"}:
            continue
        terms.append(normalized[:160])
    return terms


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", normalize(value)).strip("-")
    return slug or "issue"


def issue_fingerprint(term: str) -> str:
    return "sha256:%s" % hashlib.sha256(normalize(term).encode("utf-8")).hexdigest()


def source_feedback_digest(sources: list[dict[str, str]]) -> str:
    tokens = [
        "\0".join([
            normalize(source.get("field", "")),
            normalize_sha256(source.get("feedback_form_sha256", "")),
        ])
        for source in sources
    ]
    return "sha256:%s" % hashlib.sha256("\n".join(sorted(tokens)).encode("utf-8")).hexdigest()


def compact_issue_sources(sources: list[dict[str, str]]) -> list[dict[str, Any]]:
    by_form: dict[tuple[str, str], set[str]] = {}
    for source in sources:
        key = (source.get("feedback_form", ""), source.get("feedback_form_sha256", ""))
        by_form.setdefault(key, set()).add(source.get("field", ""))
    return [
        {
            "feedback_form": path,
            "feedback_form_sha256": digest,
            "fields": sorted(field for field in fields if field),
        }
        for (path, digest), fields in sorted(by_form.items())
    ]


def issue_owner(term: str, category_counts: dict[str, int]) -> str:
    term_lower = normalize(term)
    if category_counts.get("missing_sdk_runtime_support"):
        return "sdk"
    if any(keyword in term_lower for keyword in ("security", "procurement", "compliance", "soc2", "audit", "legal")):
        return "security"
    if any(keyword in term_lower for keyword in ("install", "setup", "clone", "node", "python", "dependency", "port")):
        return "developer-experience"
    if any(keyword in term_lower for keyword in ("confus", "unclear", "where data", "ui", "screen", "button")):
        return "product-design"
    if category_counts.get("blockers"):
        return "product"
    return "product"


def issue_next_action(term: str, category_counts: dict[str, int]) -> str:
    term_lower = normalize(term)
    if category_counts.get("missing_sdk_runtime_support"):
        return "Add or document SDK/runtime support, then rerun the affected evaluator's real-agent command."
    if any(keyword in term_lower for keyword in ("install", "setup", "clone", "node", "python", "dependency", "port")):
        return "Fix the setup path or preflight copy, then validate with prepare-founder-handoff.sh on a fresh checkout."
    if any(keyword in term_lower for keyword in ("security", "procurement", "compliance", "soc2", "audit", "legal")):
        return "Add buyer-facing security evidence or procurement language, then attach it to the handoff packet."
    if any(keyword in term_lower for keyword in ("evidence", "trust", "hash", "report", "proof")):
        return "Clarify or strengthen the evidence flow, then regenerate the trust record and readiness report."
    if any(keyword in term_lower for keyword in ("confus", "unclear", "where data", "ui", "screen", "button")):
        return "Improve the product copy or workflow affordance, then rerun the UI evidence flow with a founder-style task."
    return "Assign a product fix, validate it with the same real-agent review path, and collect a replacement feedback form."


def build_fix_backlog(
    blocker_terms: Counter[str],
    missing_sdk_terms: Counter[str],
    confusing_terms: Counter[str],
    improvement_terms: Counter[str],
    issue_sources: dict[str, list[dict[str, str]]] | None = None,
) -> list[dict[str, Any]]:
    categories = {
        "blockers": blocker_terms,
        "missing_sdk_runtime_support": missing_sdk_terms,
        "confusing_points": confusing_terms,
        "top_requested_improvements": improvement_terms,
    }
    totals = Counter()
    for counter in categories.values():
        totals.update(counter)

    backlog: list[dict[str, Any]] = []
    for index, (term, count) in enumerate(
        [(term, count) for term, count in totals.most_common() if count >= 2],
        start=1,
    ):
        sources = (issue_sources or {}).get(term, [])
        fingerprint = issue_fingerprint(term)
        category_counts = {
            category: counter[term]
            for category, counter in categories.items()
            if counter[term]
        }
        severity = "blocker" if category_counts.get("blockers") or category_counts.get("missing_sdk_runtime_support") else "improvement"
        owner = issue_owner(term, category_counts)
        backlog.append({
            "id": "FF-%s-%s" % (fingerprint.removeprefix("sha256:")[:12], slugify(term)[:40]),
            "theme": term,
            "theme_fingerprint": fingerprint,
            "source_feedback_digest": source_feedback_digest(sources),
            "source_feedback_forms": compact_issue_sources(sources),
            "count": count,
            "severity": severity,
            "status": "open",
            "owner": owner,
            "source_categories": category_counts,
            "next_action": issue_next_action(term, category_counts),
            "required_resolution_fields": [
                "backlog_item_id",
                "theme",
                "theme_fingerprint",
                "source_feedback_digest",
                "status",
                "resolution_summary",
                "verification_command",
                "verification_artifact_path",
                "verification_artifact_sha256",
            ],
        })
    return backlog


def load_resolved_backlog(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {"items": []}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("Resolved backlog is not valid JSON: %s" % path) from exc
    if not isinstance(payload, dict):
        raise SystemExit("Resolved backlog must contain a JSON object: %s" % path)
    if payload.get("backlog_type") != "agent_capsule.founder_feedback_resolved_backlog":
        raise SystemExit("Resolved backlog must have type agent_capsule.founder_feedback_resolved_backlog")
    if payload.get("backlog_version") != 1:
        raise SystemExit("Resolved backlog version must be 1")
    items = payload.get("items")
    if not isinstance(items, list):
        raise SystemExit("Resolved backlog items must be a list")
    return payload


def resolved_backlog_by_theme(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for item in payload.get("items") or []:
        if not isinstance(item, dict):
            continue
        theme = normalize(str(item.get("theme") or ""))
        if theme:
            result[theme] = item
    return result


def verify_resolved_backlog_item(
    theme: str,
    item: dict[str, Any] | None,
    *,
    expected_backlog_item: dict[str, Any],
    artifact_root: Path,
    verify_backlog_fixes: bool,
) -> tuple[bool, list[str], dict[str, Any] | None]:
    if item is None:
        return False, ["no resolved-backlog item for theme"], None
    issues: list[str] = []
    expected_id = str(expected_backlog_item.get("id") or "")
    expected_fingerprint = str(expected_backlog_item.get("theme_fingerprint") or "")
    expected_source_digest = str(expected_backlog_item.get("source_feedback_digest") or "")
    if item.get("backlog_item_id") != expected_id:
        issues.append("resolved-backlog item for %r must match backlog_item_id=%s" % (theme, expected_id))
    if item.get("status") != "closed":
        issues.append("resolved-backlog item for %r must have status=closed" % theme)
    if normalize(str(item.get("theme") or "")) != theme:
        issues.append("resolved-backlog item theme does not match repeated issue theme")
    if normalize_sha256(str(item.get("theme_fingerprint") or "")) != expected_fingerprint:
        issues.append("resolved-backlog item for %r must match theme_fingerprint=%s" % (theme, expected_fingerprint))
    if normalize_sha256(str(item.get("source_feedback_digest") or "")) != expected_source_digest:
        issues.append("resolved-backlog item for %r must match source_feedback_digest=%s" % (theme, expected_source_digest))
    if not has_substantive_answer(str(item.get("resolution_summary") or "")):
        issues.append("resolved-backlog item for %r needs a substantive resolution_summary" % theme)
    verification_command = str(item.get("verification_command") or "")
    if is_placeholder(verification_command) or len(verification_command.strip()) < 8:
        issues.append("resolved-backlog item for %r needs verification_command" % theme)
    evidence_path_value = str(item.get("verification_artifact_path") or "")
    evidence_sha = normalize_sha256(str(item.get("verification_artifact_sha256") or ""))
    if is_placeholder(evidence_path_value):
        issues.append("resolved-backlog item for %r needs verification_artifact_path" % theme)
    if not evidence_sha:
        issues.append("resolved-backlog item for %r needs verification_artifact_sha256" % theme)
    if verify_backlog_fixes and evidence_path_value and evidence_sha:
        evidence_path = resolve_artifact_path(evidence_path_value, artifact_root)
        if not evidence_path.exists():
            issues.append("resolved-backlog verification artifact does not exist: %s" % evidence_path)
        else:
            actual = sha256_file(evidence_path)
            if not secrets.compare_digest(actual, evidence_sha):
                issues.append("resolved-backlog verification artifact hash mismatch for %s" % evidence_path)
            sidecar_digest = sidecar_sha256(evidence_path)
            if not sidecar_digest:
                issues.append("resolved-backlog verification artifact sidecar missing or malformed: %s" % evidence_path.with_suffix(evidence_path.suffix + ".sha256"))
            elif not secrets.compare_digest(sidecar_digest, evidence_sha):
                issues.append("resolved-backlog verification artifact sidecar hash mismatch for %s" % evidence_path)
    if not verify_backlog_fixes:
        issues.append("resolved-backlog item for %r was not hash-verified; rerun with --verify-backlog-fixes" % theme)
    receipt = {
        "backlog_item_id": item.get("backlog_item_id"),
        "theme": theme,
        "theme_fingerprint": item.get("theme_fingerprint"),
        "source_feedback_digest": item.get("source_feedback_digest"),
        "status": item.get("status"),
        "resolution_summary": item.get("resolution_summary"),
        "verification_command": item.get("verification_command"),
        "verification_artifact_path": item.get("verification_artifact_path"),
        "verification_artifact_sha256": item.get("verification_artifact_sha256"),
    }
    return not issues, issues, receipt


def parse_feedback(path: Path) -> dict[str, str]:
    values: dict[str, str] = {field: "" for field in FIELDS}
    current_field: str | None = None
    current_lines: list[str] = []

    def flush() -> None:
        nonlocal current_field, current_lines
        if current_field is not None:
            values[current_field] = "\n".join(current_lines).strip()
        current_field = None
        current_lines = []

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        matched_field = None
        matched_value = ""
        field_candidates = [(field, field) for field in FIELDS] + [
            (alias, canonical) for alias, canonical in FIELD_ALIASES.items()
        ]
        for field, canonical_field in field_candidates:
            normalized_line = line.lower()
            normalized_field = field.lower()
            colon_prefix = normalized_field + ":"
            question_prefix = normalized_field + " "
            if normalized_line.startswith(colon_prefix):
                matched_field = canonical_field
                matched_value = line[len(field) + 1:].strip()
                break
            if field.endswith("?") and normalized_line.startswith(question_prefix):
                matched_field = canonical_field
                matched_value = line[len(field):].strip()
                break
        if matched_field is not None:
            flush()
            current_field = matched_field
            current_lines = [matched_value] if matched_value else []
            continue
        if current_field is not None and line:
            current_lines.append(raw_line.rstrip())
    flush()
    return values


def discover_feedback(input_dir: Path) -> list[Path]:
    if not input_dir.exists():
        return []
    paths = []
    for path in input_dir.rglob("*.md"):
        if not path.is_file() or path.name.startswith("."):
            continue
        content = path.read_text(encoding="utf-8", errors="replace")
        if "# Founder Evaluation Feedback" not in content:
            continue
        if "# Founder Feedback Batch Summary" in content:
            continue
        paths.append(path)
    return sorted(paths)


def load_batch_manifest(path: Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    if not path.exists():
        raise SystemExit("Batch manifest does not exist: %s" % path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("Batch manifest is not valid JSON: %s" % path) from exc
    if not isinstance(payload, dict):
        raise SystemExit("Batch manifest must contain a JSON object: %s" % path)
    return payload


def resolved_path_key(path: Path | str, *, base: Path | None = None) -> str:
    resolved = Path(path)
    if not resolved.is_absolute():
        resolved = (base or Path.cwd()) / resolved
    return resolved.resolve().as_posix()


def batch_manifest_path_base(path: Path | None) -> Path | None:
    if path is None:
        return None
    resolved = path.resolve()
    parts = resolved.parts
    if ".agent-capsule" in parts:
        index = parts.index(".agent-capsule")
        if index > 0:
            return Path(*parts[:index])
    return resolved.parent


def claim_batch_manifest_status(manifest: dict[str, Any] | None, paths: list[Path], *, manifest_path: Path | None = None) -> dict[str, Any]:
    issues: list[str] = []
    if manifest is None:
        return {
            "status": "missing",
            "issues": ["--batch-manifest is required before writing a founder-readiness claim receipt"],
        }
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
    if manifest.get("readiness_receipt_status") != "passed":
        issues.append("batch manifest readiness_receipt_status must be passed")
    if is_placeholder(str(manifest.get("readiness_receipt_git_commit") or "")):
        issues.append("batch manifest readiness_receipt_git_commit is missing")
    reviewers = manifest.get("reviewers")
    if not isinstance(reviewers, list):
        issues.append("batch manifest reviewers must be a list")
        reviewers = []
    manifest_base = batch_manifest_path_base(manifest_path)
    manifest_feedback_paths = {
        resolved_path_key(str(item.get("feedback") or ""), base=manifest_base)
        for item in reviewers
        if isinstance(item, dict) and item.get("feedback")
    }
    claim_feedback_paths = {resolved_path_key(path) for path in paths}
    missing_from_manifest = sorted(claim_feedback_paths - manifest_feedback_paths)
    if missing_from_manifest:
        issues.append("claim feedback forms are not listed in batch manifest: %s" % ", ".join(missing_from_manifest[:5]))
    slots = [
        str(item.get("slot") or "")
        for item in reviewers
        if isinstance(item, dict) and item.get("slot")
    ]
    if len(set(slots)) != len(slots):
        issues.append("batch manifest contains duplicate reviewer slots")
    return {
        "status": "passed" if not issues else "failed",
        "batch": manifest.get("batch"),
        "send_status": send_status or "missing",
        "reviewer_count": reviewer_count,
        "cohort_quality_status": (
            str(cohort_quality.get("status") or "missing")
            if isinstance(cohort_quality, dict)
            else "missing"
        ),
        "readiness_receipt_status": manifest.get("readiness_receipt_status"),
        "readiness_receipt_git_commit": manifest.get("readiness_receipt_git_commit"),
        "claim_feedback_count": len(paths),
        "manifest_feedback_count": len(manifest_feedback_paths),
        "issues": issues,
    }


def score_feedback(
    paths: list[Path],
    *,
    verify_artifacts: bool = False,
    require_verification_summary: bool = False,
    artifact_root: Path = Path("."),
    resolved_backlog: dict[str, Any] | None = None,
    verify_backlog_fixes: bool = False,
) -> dict[str, Any]:
    reviews = []
    blocker_terms: Counter[str] = Counter()
    missing_sdk_terms: Counter[str] = Counter()
    confusing_terms: Counter[str] = Counter()
    improvement_terms: Counter[str] = Counter()
    issue_sources: dict[str, list[dict[str, str]]] = {}

    for path in paths:
        fields = parse_feedback(path)
        feedback_form_sha = sha256_file(path)
        command = fields["Command used after --"]
        example = used_example(command)
        company = fields["Company"]
        reviewer_key = evaluator_key(fields)
        reviewer_type_qualified = qualified_reviewer_type(fields)
        cohort_categories = reviewer_cohort_categories(fields)
        unassisted_private_review_link = is_yes(fields["Did the private review link open on your real run without Agent Capsule team help?"])
        real_agent_opened = is_yes(fields["Did the first screen show your real agent?"])
        canned_or_disconnected_reported = is_yes(fields["Did anything feel canned or disconnected from your real agent?"])
        evidence_generated = is_yes(fields["Could you generate and verify customer evidence?"])
        understands_data_flow = is_yes(fields["Could you explain where data went after 5 minutes?"])
        policy_identified = is_yes(fields["Could you identify a policy change to make?"])
        willing_to_pay = pay_signal(fields["Would you pay for this today?"])
        sticky_use_case = has_substantive_answer(fields["What would make this sticky enough to use weekly?"])
        evidence_artifacts_recorded = artifact_evidence_recorded(fields)
        artifact_verification_issues: list[str] = []
        if verify_artifacts:
            evidence_artifacts_recorded, artifact_verification_issues = artifact_files_verified(fields, artifact_root)
        verification_summary_issues: list[str] = []
        verification_summary_matches = None
        if require_verification_summary:
            verification_summary_matches, verification_summary_issues = verification_summary_bound(fields, artifact_root)
            evidence_artifacts_recorded = evidence_artifacts_recorded and verification_summary_matches
        enterprise_trust_recorded = evidence_artifacts_recorded
        verified_review_session = artifact_review_session_id(fields) if evidence_artifacts_recorded else ""
        completed_real_evaluation = (
            not example
            and bool(reviewer_key)
            and reviewer_type_qualified
            and not is_placeholder(fields["Evaluator type"])
            and not is_placeholder(company)
            and not is_placeholder(fields["Role"])
            and not is_placeholder(fields["Agent/runtime tested"])
            and not is_placeholder(command)
            and not is_placeholder(fields["Time from checkout to review console"])
            and real_agent_opened
        )

        for bucket, field, value in [
            (blocker_terms, "What would block using this with a customer?", fields["What would block using this with a customer?"]),
            (missing_sdk_terms, "Missing SDK/runtime support", fields["Missing SDK/runtime support"]),
            (confusing_terms, "What confused you?", fields["What confused you?"]),
            (improvement_terms, "Top 3 requested improvements", fields["Top 3 requested improvements"]),
        ]:
            for term in split_issue_terms(value):
                bucket[term] += 1
                issue_sources.setdefault(term, []).append({
                    "feedback_form": str(path),
                    "feedback_form_sha256": feedback_form_sha,
                    "field": field,
                })

        reviews.append({
            "path": str(path),
            "evaluator_name": fields["Evaluator name"],
            "company": company,
            "role": fields["Role"],
            "evaluator_type": fields["Evaluator type"],
            "evaluator_key": reviewer_key,
            "qualified_reviewer_type": reviewer_type_qualified,
            "cohort_categories": cohort_categories,
            "runtime": fields["Agent/runtime tested"],
            "review_session_id": verified_review_session,
            "completed_real_evaluation": completed_real_evaluation,
            "used_example": example,
            "unassisted_private_review_link": unassisted_private_review_link,
            "real_agent_opened": real_agent_opened,
            "canned_or_disconnected_reported": canned_or_disconnected_reported,
            "understands_data_flow": understands_data_flow,
            "policy_identified": policy_identified,
            "evidence_generated": evidence_generated,
            "evidence_artifacts_recorded": evidence_artifacts_recorded,
            "enterprise_trust_recorded": enterprise_trust_recorded,
            "artifact_hashes_verified": evidence_artifacts_recorded if verify_artifacts else None,
            "artifact_verification_issues": artifact_verification_issues,
            "real_agent_verification_summary_bound": verification_summary_matches,
            "real_agent_verification_summary_issues": verification_summary_issues,
            "sticky_use_case": sticky_use_case,
            "willing_to_pay": willing_to_pay,
        })

    completed_reviewer_keys = {
        item["evaluator_key"]
        for item in reviews
        if item["completed_real_evaluation"] and item["evaluator_key"]
    }
    completed_companies = {
        normalize(item["company"])
        for item in reviews
        if item["completed_real_evaluation"] and not is_placeholder(str(item["company"]))
    }
    completed_verified_review_sessions = {
        str(item["review_session_id"])
        for item in reviews
        if item["completed_real_evaluation"]
        and item["evidence_artifacts_recorded"]
        and item["review_session_id"]
    }
    all_repeated_issue_terms = [
        (value, count)
        for value, count in (
            blocker_terms + missing_sdk_terms + confusing_terms + improvement_terms
        ).most_common()
        if count >= 2
    ]
    all_repeated_counter = Counter({theme: count for theme, count in all_repeated_issue_terms})
    all_repeated_backlog = build_fix_backlog(
        blocker_terms & all_repeated_counter,
        missing_sdk_terms & all_repeated_counter,
        confusing_terms & all_repeated_counter,
        improvement_terms & all_repeated_counter,
        issue_sources=issue_sources,
    )
    repeated_backlog_by_theme = {item["theme"]: item for item in all_repeated_backlog}
    resolved_by_theme = resolved_backlog_by_theme(resolved_backlog or {"items": []})
    resolved_issue_terms: list[dict[str, Any]] = []
    resolution_issues: list[str] = []
    unresolved_issue_terms: list[tuple[str, int]] = []
    for theme, count in all_repeated_issue_terms:
        ok, issues, receipt = verify_resolved_backlog_item(
            theme,
            resolved_by_theme.get(theme),
            expected_backlog_item=repeated_backlog_by_theme[theme],
            artifact_root=artifact_root,
            verify_backlog_fixes=verify_backlog_fixes,
        )
        if ok and receipt is not None:
            resolved_issue_terms.append({**receipt, "count": count})
        else:
            unresolved_issue_terms.append((theme, count))
            if resolved_by_theme.get(theme) is not None:
                resolution_issues.extend(issues)

    fix_backlog = [
        repeated_backlog_by_theme[theme]
        for theme, _count in unresolved_issue_terms
        if theme in repeated_backlog_by_theme
    ]
    metrics = {
        "forms_found": len(paths),
        "completed_real_evaluations": sum(item["completed_real_evaluation"] for item in reviews),
        "unique_evaluators": len(completed_reviewer_keys),
        "unique_verified_review_sessions": len(completed_verified_review_sessions),
        "qualified_reviewer_types": sum(item["qualified_reviewer_type"] and item["completed_real_evaluation"] for item in reviews),
        "unique_companies": len(completed_companies),
        "founder_operator_reviewers": sum(item["completed_real_evaluation"] and "founder_operator_reviewers" in item["cohort_categories"] for item in reviews),
        "technical_builder_reviewers": sum(item["completed_real_evaluation"] and "technical_builder_reviewers" in item["cohort_categories"] for item in reviews),
        "buyer_security_reviewers": sum(item["completed_real_evaluation"] and "buyer_security_reviewers" in item["cohort_categories"] for item in reviews),
        "unassisted_private_review_link": sum(item["unassisted_private_review_link"] and item["completed_real_evaluation"] for item in reviews),
        "real_agent_opened": sum(item["real_agent_opened"] and item["completed_real_evaluation"] for item in reviews),
        "evidence_generated": sum(item["evidence_generated"] and item["completed_real_evaluation"] for item in reviews),
        "evidence_artifacts_recorded": sum(item["evidence_artifacts_recorded"] and item["completed_real_evaluation"] for item in reviews),
        "enterprise_trust_recorded": sum(item["enterprise_trust_recorded"] and item["completed_real_evaluation"] for item in reviews),
        "policy_identified": sum(item["policy_identified"] and item["completed_real_evaluation"] for item in reviews),
        "sticky_use_case": sum(item["sticky_use_case"] and item["completed_real_evaluation"] for item in reviews),
        "pilot_or_pay": sum(item["willing_to_pay"] and item["completed_real_evaluation"] for item in reviews),
        "canned_or_disconnected_reports": sum(item["canned_or_disconnected_reported"] and item["completed_real_evaluation"] for item in reviews),
        "used_example": sum(item["used_example"] for item in reviews),
        "understands_data_flow": sum(item["understands_data_flow"] and item["completed_real_evaluation"] for item in reviews),
        "repeated_issue_themes": len(all_repeated_issue_terms),
        "resolved_repeated_issue_themes": len(resolved_issue_terms),
        "repeated_unresolved_issue_themes": len(unresolved_issue_terms),
    }
    gates = {
        key: (
            metrics[key] <= threshold
            if key in MAXIMUM_GATES
            else metrics[key] >= threshold
        )
        for key, threshold in THRESHOLDS.items()
    }
    thresholds_met = all(gates.values())
    final_verification_enabled = bool(verify_artifacts and require_verification_summary)
    claim_readiness_blockers = []
    if not thresholds_met:
        claim_readiness_blockers.append("release thresholds are not met")
    if not verify_artifacts:
        claim_readiness_blockers.append("--verify-artifacts was not enabled")
    if not require_verification_summary:
        claim_readiness_blockers.append("--require-verification-summary was not enabled")
    if resolution_issues:
        claim_readiness_blockers.append("resolved backlog evidence is incomplete or unverified")
    return {
        "ok": thresholds_met,
        "ok_to_claim_founder_readiness": bool(thresholds_met and final_verification_enabled),
        "claim_readiness_blockers": claim_readiness_blockers,
        "artifact_verification_mode": "files_and_sidecars" if verify_artifacts else "path_and_hash_format",
        "verification_summary_required": bool(require_verification_summary),
        "artifact_root": str(artifact_root),
        "thresholds": THRESHOLDS,
        "metrics": metrics,
        "gates": gates,
        "blockers": blocker_terms.most_common(),
        "missing_sdk_runtime_support": missing_sdk_terms.most_common(),
        "confusing_points": confusing_terms.most_common(),
        "top_requested_improvements": improvement_terms.most_common(),
        "repeated_issue_themes": all_repeated_issue_terms,
        "resolved_repeated_issue_themes": resolved_issue_terms,
        "repeated_unresolved_issue_themes": unresolved_issue_terms,
        "resolved_backlog_verification": {
            "provided": bool(resolved_backlog),
            "verify_backlog_fixes": bool(verify_backlog_fixes),
            "issues": resolution_issues,
        },
        "fix_backlog": fix_backlog,
        "reviews": reviews,
    }


def print_text_summary(summary: dict[str, Any]) -> None:
    metrics = summary["metrics"]
    print("Founder feedback readiness")
    if summary["ok_to_claim_founder_readiness"]:
        status = "founder readiness claim verified"
    elif summary["ok"]:
        status = "thresholds met, final verification not enabled"
    else:
        status = "more real evaluations required"
    print("Status: %s" % status)
    print("Artifact verification: %s" % summary["artifact_verification_mode"])
    print("Verification summary required: %s" % ("yes" if summary["verification_summary_required"] else "no"))
    print("")
    print("Metrics:")
    for key in [
        "forms_found",
        "completed_real_evaluations",
        "unique_evaluators",
        "unique_verified_review_sessions",
        "qualified_reviewer_types",
        "unique_companies",
        "founder_operator_reviewers",
        "technical_builder_reviewers",
        "buyer_security_reviewers",
        "unassisted_private_review_link",
        "real_agent_opened",
        "evidence_generated",
        "evidence_artifacts_recorded",
        "enterprise_trust_recorded",
        "pilot_or_pay",
        "canned_or_disconnected_reports",
        "used_example",
        "understands_data_flow",
        "policy_identified",
        "sticky_use_case",
        "repeated_issue_themes",
        "resolved_repeated_issue_themes",
        "repeated_unresolved_issue_themes",
    ]:
        print("- %s: %s" % (key, metrics[key]))
    print("")
    print("Release gates:")
    for key, passed in summary["gates"].items():
        threshold = summary["thresholds"][key]
        comparator = "<=" if key in MAXIMUM_GATES else ">="
        print("- %s: %s %s %s -> %s" % (
            key,
            metrics[key],
            comparator,
            threshold,
            "pass" if passed else "review",
        ))
    if summary["claim_readiness_blockers"]:
        print("")
        print("Claim readiness blockers:")
        for blocker in summary["claim_readiness_blockers"]:
            print("- %s" % blocker)
    for label, values in [
        ("Repeated blockers", summary["blockers"]),
        ("Missing SDK/runtime support", summary["missing_sdk_runtime_support"]),
        ("Confusing points", summary["confusing_points"]),
        ("Top requested improvements", summary["top_requested_improvements"]),
        ("Resolved repeated issue themes", [(item["theme"], item["count"]) for item in summary["resolved_repeated_issue_themes"]]),
        ("Repeated unresolved issue themes", summary["repeated_unresolved_issue_themes"]),
    ]:
        print("")
        print(label + ":")
        if values:
            for value, count in values[:10]:
                print("- %sx %s" % (count, value))
        else:
            print("- none recorded")
    print("")
    print("Fix backlog:")
    if summary["fix_backlog"]:
        for item in summary["fix_backlog"][:10]:
            print("- {id} [{severity}/{owner}] {count}x {theme} -> {next_action}".format(**item))
    else:
        print("- none recorded")


def markdown_summary(summary: dict[str, Any]) -> str:
    metrics = summary["metrics"]
    if summary["ok_to_claim_founder_readiness"]:
        status = "founder readiness claim verified"
    elif summary["ok"]:
        status = "thresholds met, final verification not enabled"
    else:
        status = "more real evaluations required"
    lines = [
        "# Founder Feedback Batch Summary",
        "",
        "Status: %s" % status,
        "",
        "## Metrics",
        "",
    ]
    for key in [
        "forms_found",
        "completed_real_evaluations",
        "unique_evaluators",
        "unique_verified_review_sessions",
        "qualified_reviewer_types",
        "unique_companies",
        "founder_operator_reviewers",
        "technical_builder_reviewers",
        "buyer_security_reviewers",
        "unassisted_private_review_link",
        "real_agent_opened",
        "evidence_generated",
        "evidence_artifacts_recorded",
        "enterprise_trust_recorded",
        "policy_identified",
        "sticky_use_case",
        "pilot_or_pay",
        "canned_or_disconnected_reports",
        "used_example",
        "repeated_issue_themes",
        "resolved_repeated_issue_themes",
        "repeated_unresolved_issue_themes",
    ]:
        lines.append("- `%s`: %s" % (key, metrics[key]))

    lines.extend(["", "## Release Gates", ""])
    for key, passed in summary["gates"].items():
        threshold = summary["thresholds"][key]
        comparator = "<=" if key in MAXIMUM_GATES else ">="
        lines.append("- `%s`: %s %s %s -> %s" % (
            key,
            metrics[key],
            comparator,
            threshold,
            "pass" if passed else "review",
        ))

    if summary["claim_readiness_blockers"]:
        lines.extend(["", "## Claim Readiness Blockers", ""])
        for blocker in summary["claim_readiness_blockers"]:
            lines.append("- %s" % blocker)

    for heading, values in [
        ("Repeated Blockers", summary["blockers"]),
        ("Missing SDK/Runtime Support", summary["missing_sdk_runtime_support"]),
        ("Confusing Points", summary["confusing_points"]),
        ("Top Requested Improvements", summary["top_requested_improvements"]),
        ("Resolved Repeated Issue Themes", [(item["theme"], item["count"]) for item in summary["resolved_repeated_issue_themes"]]),
        ("Repeated Unresolved Issue Themes", summary["repeated_unresolved_issue_themes"]),
    ]:
        lines.extend(["", "## " + heading, ""])
        if values:
            for value, count in values[:10]:
                lines.append("- %sx %s" % (count, value))
        else:
            lines.append("- none recorded")

    lines.extend(["", "## Fix Backlog", ""])
    if summary["fix_backlog"]:
        for item in summary["fix_backlog"]:
            lines.append(
                "- `%s` `%s` `%s` %sx %s. Next: %s"
                % (
                    item["id"],
                    item["severity"],
                    item["owner"],
                    item["count"],
                    item["theme"],
                    item["next_action"],
                )
            )
    else:
        lines.append("- none recorded")

    lines.extend([
        "",
        "## Next Batch Rule",
        "",
        "Fix every issue theme that appears in two or more reviews before counting the next batch.",
        "A repeated issue counts as resolved only when `agent_capsule.founder_feedback_resolved_backlog` supplies the current `backlog_item_id`, `theme_fingerprint`, `source_feedback_digest`, a closed item, verification command, verification artifact path, matching SHA-256, and matching `.sha256` sidecar under `--verify-backlog-fixes`.",
        "Do not count forms that used `--example`, failed to open a real-agent workspace, duplicated an evaluator, or omitted same-session evidence, policy patch, customer-report, TRACE-claim, gateway-claim, and enterprise-trust-record hashes.",
        "For the final claim, run this scorer with `--verify-artifacts --require-verification-summary` so the artifact files, `.sha256` sidecars, and real-agent verification summary are recomputed before the batch counts.",
        "",
    ])
    return "\n".join(lines)


def write_template(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise FileExistsError(path)
    path.write_text(TEMPLATE, encoding="utf-8")
    print("Created founder feedback template: %s" % path)


def founder_readiness_claim_receipt(
    summary: dict[str, Any],
    paths: list[Path],
    input_dir: Path,
    batch_manifest_path: Path,
    batch_manifest_status: dict[str, Any],
) -> dict[str, Any]:
    return {
        "receipt_type": "agent_capsule.founder_readiness_claim_receipt",
        "receipt_version": 1,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "input_dir": str(input_dir),
        "batch_manifest": str(batch_manifest_path),
        "batch_manifest_status": batch_manifest_status,
        "status": "verified" if summary["ok_to_claim_founder_readiness"] else "not_verified",
        "ok_to_claim_founder_readiness": bool(summary["ok_to_claim_founder_readiness"]),
        "claim_readiness_blockers": summary["claim_readiness_blockers"],
        "artifact_verification_mode": summary["artifact_verification_mode"],
        "verification_summary_required": summary["verification_summary_required"],
        "artifact_root": summary["artifact_root"],
        "metrics": summary["metrics"],
        "thresholds": summary["thresholds"],
        "gates": summary["gates"],
        "resolved_backlog_verification": summary["resolved_backlog_verification"],
        "resolved_repeated_issue_themes": summary["resolved_repeated_issue_themes"],
        "repeated_unresolved_issue_themes": summary["repeated_unresolved_issue_themes"],
        "feedback_forms": [
            {
                "path": str(path),
                "sha256": sha256_file(path),
            }
            for path in paths
        ],
        "review_paths": [
            {
                "feedback_form": review["path"],
                "runtime": review["runtime"],
                "review_session_id": review["review_session_id"],
                "completed_real_evaluation": review["completed_real_evaluation"],
                "evidence_artifacts_recorded": review["evidence_artifacts_recorded"],
                "artifact_hashes_verified": review["artifact_hashes_verified"],
                "real_agent_verification_summary_bound": review["real_agent_verification_summary_bound"],
            }
            for review in summary["reviews"]
        ],
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Create and score founder evaluation feedback forms.")
    parser.add_argument("--input-dir", default=str(DEFAULT_INPUT_DIR), help="Directory containing founder feedback markdown forms.")
    parser.add_argument("--template", help="Create a blank feedback markdown file at this path.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable summary JSON.")
    parser.add_argument("--output", help="Write a markdown batch summary report to this path.")
    parser.add_argument("--backlog-output", help="Write actionable repeated-issue fix backlog JSON to this path.")
    parser.add_argument("--resolved-backlog", help="JSON receipt of fixed repeated issues to suppress after verification.")
    parser.add_argument("--batch-manifest", help="Batch manifest that proves the feedback forms came from a ready-to-send 25-30 reviewer cohort.")
    parser.add_argument("--claim-receipt-output", help="Write a founder-readiness claim receipt only when the fully verified gate is claimable.")
    parser.add_argument("--verify-artifacts", action="store_true", help="Require referenced artifacts and .sha256 sidecars to exist and match before counting evidence.")
    parser.add_argument("--require-verification-summary", action="store_true", help="Require Real-agent verification summary path to match every referenced artifact path and hash.")
    parser.add_argument("--verify-backlog-fixes", action="store_true", help="Require resolved backlog verification artifacts and SHA-256 hashes before closing repeated themes.")
    parser.add_argument("--artifact-root", default=".", help="Root used to resolve relative artifact paths when --verify-artifacts is set.")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero unless release thresholds are met.")
    args = parser.parse_args(argv)

    if args.template:
        write_template(Path(args.template))
        return 0

    if args.strict and (not args.verify_artifacts or not args.require_verification_summary):
        print(
            "Strict founder readiness requires --verify-artifacts and --require-verification-summary.",
            file=sys.stderr,
        )
        return 2
    if args.strict and args.resolved_backlog and not args.verify_backlog_fixes:
        print(
            "Strict founder readiness requires --verify-backlog-fixes when --resolved-backlog is supplied.",
            file=sys.stderr,
        )
        return 2

    paths = discover_feedback(Path(args.input_dir))
    resolved_backlog = load_resolved_backlog(Path(args.resolved_backlog)) if args.resolved_backlog else None
    batch_manifest_path = Path(args.batch_manifest) if args.batch_manifest else None
    batch_manifest = load_batch_manifest(batch_manifest_path)
    summary = score_feedback(
        paths,
        verify_artifacts=args.verify_artifacts,
        require_verification_summary=args.require_verification_summary,
        artifact_root=Path(args.artifact_root),
        resolved_backlog=resolved_backlog,
        verify_backlog_fixes=args.verify_backlog_fixes,
    )
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print_text_summary(summary)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(markdown_summary(summary), encoding="utf-8")
        if not args.json:
            print("")
            print("Wrote founder feedback batch summary: %s" % output_path)
    if args.backlog_output:
        backlog_path = Path(args.backlog_output)
        backlog_path.parent.mkdir(parents=True, exist_ok=True)
        backlog_payload = {
            "backlog_type": "agent_capsule.founder_feedback_fix_backlog",
            "backlog_version": 1,
            "input_dir": str(Path(args.input_dir)),
            "ok_to_claim_founder_readiness": bool(summary["ok_to_claim_founder_readiness"]),
            "claim_readiness_blockers": summary["claim_readiness_blockers"],
            "open_repeated_issue_count": len(summary["fix_backlog"]),
            "resolved_repeated_issue_count": len(summary["resolved_repeated_issue_themes"]),
            "resolved_backlog_verification": summary["resolved_backlog_verification"],
            "items": summary["fix_backlog"],
        }
        backlog_path.write_text(json.dumps(backlog_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if not args.json:
            print("")
            print("Wrote founder feedback fix backlog: %s" % backlog_path)
    if args.claim_receipt_output:
        batch_manifest_status = claim_batch_manifest_status(batch_manifest, paths, manifest_path=batch_manifest_path)
        manifest_ok = batch_manifest_status["status"] == "passed"
        if not summary["ok_to_claim_founder_readiness"] or not manifest_ok:
            blockers = list(summary["claim_readiness_blockers"])
            if not manifest_ok:
                blockers.append("batch manifest is missing or not sendable")
            print(
                "Founder readiness claim receipt refused: %s"
                % "; ".join(blockers or ["verified founder readiness gate did not pass"]),
                file=sys.stderr,
            )
            return 1
        assert batch_manifest_path is not None
        receipt_path = Path(args.claim_receipt_output)
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(
            json.dumps(
                founder_readiness_claim_receipt(
                    summary,
                    paths,
                    Path(args.input_dir),
                    batch_manifest_path,
                    batch_manifest_status,
                ),
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        if not args.json:
            print("")
            print("Wrote founder readiness claim receipt: %s" % receipt_path)
    return 1 if args.strict and not summary["ok"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
