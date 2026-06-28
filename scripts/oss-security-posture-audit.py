#!/usr/bin/env python3
"""Audit OSS and security posture for client and open-source handoff."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]

REQUIRED_COMMUNITY_FILES = [
    "LICENSE",
    "README.md",
    "LIMITATIONS.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "SUPPORT.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/dependabot.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/ISSUE_TEMPLATE/evaluation_blocker.yml",
    ".github/workflows/security.yml",
]

PACKAGE_JSON_FILES = [
    "agent-capsule-console/package.json",
    "sdk-typescript/package.json",
]

PYPROJECT_FILES = [
    "cli/pyproject.toml",
    "local-api/pyproject.toml",
    "policy-engine/pyproject.toml",
    "sdk-python/pyproject.toml",
]

LOCK_FILES = [
    "agent-capsule-console/package-lock.json",
    "sdk-typescript/package-lock.json",
    "sdk-rust/Cargo.lock",
]

GITIGNORE_PATTERNS = [
    ".agent-capsule/",
    ".env",
    ".env.*",
    "!.env.example",
    "*.pem",
    "*.key",
    "node_modules/",
    ".next/",
    "__pycache__/",
]

PUBLIC_DOCS = [
    "README.md",
    "LIMITATIONS.md",
    "FOUNDER_EVALUATION.md",
    "SECURITY.md",
    "SUPPORT.md",
    "CONTRIBUTING.md",
    "docs/enterprise-trust-record.md",
    "ci/README.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/evaluation_blocker.yml",
]

HIGH_CONFIDENCE_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bghp_[A-Za-z0-9_]{36,}\b"), "GitHub personal access token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"), "Slack token"),
]


def read_text(root: Path, relative: str) -> str:
    return (root / relative).read_text(encoding="utf-8")


def add_check(checks: list[dict[str, Any]], check_id: str, passed: bool, detail: str, evidence: str | None = None) -> None:
    checks.append(
        {
            "id": check_id,
            "status": "pass" if passed else "fail",
            "detail": detail,
            "evidence": evidence,
        }
    )


def check_required_files(root: Path, checks: list[dict[str, Any]]) -> None:
    for relative in REQUIRED_COMMUNITY_FILES:
        path = root / relative
        add_check(
            checks,
            "required_file:%s" % relative,
            path.is_file() and path.stat().st_size > 0,
            "%s must exist and be non-empty" % relative,
            relative,
        )


def check_license_metadata(root: Path, checks: list[dict[str, Any]]) -> None:
    try:
        license_text = read_text(root, "LICENSE")
    except FileNotFoundError:
        add_check(checks, "license:root", False, "LICENSE must exist", "LICENSE")
        return
    add_check(
        checks,
        "license:root_mit",
        "MIT License" in license_text and "Permission is hereby granted" in license_text,
        "root LICENSE must be MIT",
        "LICENSE",
    )

    for relative in PACKAGE_JSON_FILES:
        try:
            payload = json.loads(read_text(root, relative))
        except (FileNotFoundError, json.JSONDecodeError) as exc:
            add_check(checks, "license:%s" % relative, False, "%s must be valid package JSON: %s" % (relative, exc), relative)
            continue
        add_check(
            checks,
            "license:%s" % relative,
            payload.get("license") == "MIT",
            "%s must declare license=MIT" % relative,
            relative,
        )
        if relative == "agent-capsule-console/package.json":
            add_check(
                checks,
                "private:%s" % relative,
                payload.get("private") is True,
                "%s must remain private unless the app package is intentionally published" % relative,
                relative,
            )

    for relative in PYPROJECT_FILES:
        try:
            content = read_text(root, relative)
        except FileNotFoundError:
            add_check(checks, "license:%s" % relative, False, "%s must exist" % relative, relative)
            continue
        add_check(
            checks,
            "license:%s" % relative,
            'license = { text = "MIT" }' in content or 'license = "MIT"' in content,
            "%s must declare MIT license metadata" % relative,
            relative,
        )

    try:
        cargo = read_text(root, "sdk-rust/Cargo.toml")
    except FileNotFoundError:
        add_check(checks, "license:sdk-rust/Cargo.toml", False, "sdk-rust/Cargo.toml must exist", "sdk-rust/Cargo.toml")
    else:
        add_check(
            checks,
            "license:sdk-rust/Cargo.toml",
            'license = "MIT"' in cargo,
            "Rust crate metadata must declare MIT",
            "sdk-rust/Cargo.toml",
        )


def check_lockfiles(root: Path, checks: list[dict[str, Any]]) -> None:
    for relative in LOCK_FILES:
        path = root / relative
        add_check(
            checks,
            "lockfile:%s" % relative,
            path.is_file() and path.stat().st_size > 0,
            "%s must exist for repeatable dependency installs" % relative,
            relative,
        )


def check_security_docs(root: Path, checks: list[dict[str, Any]]) -> None:
    snippets = {
        "SECURITY.md": [
            "GitHub private vulnerability reporting",
            "Raw session-token authentication is disabled",
            "Do not include raw prompts",
            "bearer JWTs",
        ],
        "SUPPORT.md": [
            "Local Review Troubleshooting Checklist",
            "Do not include the private review link",
            "`jwt`",
            "encrypted sidecars",
        ],
        "CONTRIBUTING.md": [
            "Privacy Rules",
            "scripts/start-local-review.sh",
            "start-source-checkout-example.sh",
        ],
        ".github/PULL_REQUEST_TEMPLATE.md": [
            "Privacy Review",
            "No raw prompts",
            "No mock/demo/source-checkout-only flow is presented as customer evidence.",
        ],
    }
    for relative, required in snippets.items():
        try:
            content = read_text(root, relative)
        except FileNotFoundError:
            add_check(checks, "doc:%s" % relative, False, "%s must exist" % relative, relative)
            continue
        for snippet in required:
            add_check(
                checks,
                "doc:%s:%s" % (relative, slug(snippet)),
                snippet in content,
                "%s must include %r" % (relative, snippet),
                relative,
            )


def check_workflow(root: Path, checks: list[dict[str, Any]]) -> None:
    relative = ".github/workflows/ci.yml"
    try:
        workflow = read_text(root, relative)
    except FileNotFoundError:
        add_check(checks, "workflow:ci_exists", False, "%s must exist" % relative, relative)
        return

    add_check(checks, "workflow:no_pull_request_target", "pull_request_target" not in workflow, "CI must not use pull_request_target", relative)
    add_check(checks, "workflow:permissions_block", "permissions:" in workflow, "CI must define minimal permissions", relative)
    add_check(checks, "workflow:contents_read", re.search(r"(?m)^\s+contents:\s+read\s*$", workflow) is not None, "CI permissions must include contents: read", relative)
    add_check(checks, "workflow:no_write_all", "write-all" not in workflow, "CI must not grant write-all", relative)
    add_check(checks, "workflow:no_contents_write", re.search(r"(?m)^\s+contents:\s+write\s*$", workflow) is None, "CI must not grant contents: write", relative)
    add_check(
        checks,
        "workflow:oss_security_step",
        "OSS security posture" in workflow and "scripts/oss-security-posture-audit.py" in workflow,
        "CI must run the OSS security posture audit",
        relative,
    )


def check_security_automation(root: Path, checks: list[dict[str, Any]]) -> None:
    relative = ".github/workflows/security.yml"
    workflow = safe_read(root, relative)
    add_check(checks, "security_workflow:exists", bool(workflow), "%s must exist" % relative, relative)
    add_check(checks, "security_workflow:no_pull_request_target", "pull_request_target" not in workflow, "security workflow must not use pull_request_target", relative)
    for permission in [
        "contents: read",
        "actions: read",
        "pull-requests: read",
        "security-events: write",
        "id-token: write",
    ]:
        add_check(
            checks,
            "security_workflow:permission:%s" % slug(permission),
            permission in workflow,
            "security workflow must declare %s" % permission,
            relative,
        )
    snippets = [
        ("codeql_init", "github/codeql-action/init@v3"),
        ("codeql_analyze", "github/codeql-action/analyze@v3"),
        ("dependency_review", "actions/dependency-review-action@v4"),
        ("scorecard", "ossf/scorecard-action@v2"),
        ("scorecard_sarif", "scorecard-results.sarif"),
        ("pip_audit", "pip-audit"),
        ("bandit", "bandit"),
        ("weekly_schedule", "schedule:"),
    ]
    for check_id, snippet in snippets:
        add_check(
            checks,
            "security_workflow:%s" % check_id,
            snippet in workflow,
            "security workflow must include %s" % snippet,
            relative,
        )

    dependabot_relative = ".github/dependabot.yml"
    dependabot = safe_read(root, dependabot_relative)
    add_check(checks, "dependabot:exists", bool(dependabot), "%s must exist" % dependabot_relative, dependabot_relative)
    for ecosystem in ["github-actions", "npm", "pip", "gomod", "cargo"]:
        add_check(
            checks,
            "dependabot:ecosystem:%s" % ecosystem,
            ('package-ecosystem: "%s"' % ecosystem) in dependabot,
            "Dependabot must cover %s" % ecosystem,
            dependabot_relative,
        )
    for directory in ["/agent-capsule-console", "/sdk-typescript", "/cli", "/local-api", "/policy-engine", "/sdk-python", "/sdk-go", "/sdk-rust"]:
        add_check(
            checks,
            "dependabot:directory:%s" % slug(directory),
            ('directory: "%s"' % directory) in dependabot,
            "Dependabot must cover %s" % directory,
            dependabot_relative,
        )


def check_gitignore(root: Path, checks: list[dict[str, Any]]) -> None:
    try:
        gitignore = read_text(root, ".gitignore")
    except FileNotFoundError:
        add_check(checks, "gitignore:exists", False, ".gitignore must exist", ".gitignore")
        return
    lines = {line.strip() for line in gitignore.splitlines() if line.strip()}
    for pattern in GITIGNORE_PATTERNS:
        add_check(
            checks,
            "gitignore:%s" % slug(pattern),
            pattern in lines,
            ".gitignore must block %s" % pattern,
            ".gitignore",
        )


def check_dependency_audit_hooks(root: Path, checks: list[dict[str, Any]]) -> None:
    phase8 = safe_read(root, "ci/check-phase8.sh")
    phase13 = safe_read(root, "ci/check-phase13.sh")
    add_check(
        checks,
        "dependency_audit:console_optional_npm_audit",
        "npm audit --audit-level=moderate" in phase8 and "AGENT_CAPSULE_ENABLE_NPM_AUDIT" in phase8,
        "console CI must keep an opt-in npm audit hook for local gates",
        "ci/check-phase8.sh",
    )
    for relative, content in [
        ("ci/check-phase8.sh", phase8),
        ("ci/check-phase13.sh", phase13),
    ]:
        add_check(
            checks,
            "dependency_install:%s" % relative,
            "npm ci --no-audit" in content,
            "%s must use npm ci for repeatable installs" % relative,
            relative,
        )


def check_public_docs(root: Path, checks: list[dict[str, Any]]) -> None:
    snippets = {
        "README.md": [
            "MIT. See `LICENSE`.",
            "This source release is MIT-licensed",
            "python3 scripts/oss-security-posture-audit.py",
            "LIMITATIONS.md",
        ],
        "LIMITATIONS.md": [
            "Explicit Non-Claims",
            "Third-party AgentTrust acceptance",
            "External TRACE conformance certification",
            "External cMCP gateway certification",
            "Hardware-backed TEE or confidential-computing attestation",
            "Founder-Readiness Claim",
            "25 distinct verified review-session IDs",
            "The bundled source-checkout example is developer validation only.",
        ],
        "ci/README.md": [
            "OSS security posture",
            "python3 scripts/oss-security-posture-audit.py",
            "CodeQL",
            "OpenSSF Scorecard",
            "pip-audit",
            "bandit",
            "Dependabot",
        ],
        "docs/enterprise-trust-record.md": [
            "does not claim third-party AgentTrust acceptance",
            "external evidence",
        ],
    }
    for relative, required in snippets.items():
        content = safe_read(root, relative)
        for snippet in required:
            add_check(
                checks,
                "public_doc:%s:%s" % (relative, slug(snippet)),
                snippet in content,
                "%s must include %r" % (relative, snippet),
                relative,
            )


def check_high_confidence_secret_patterns(root: Path, checks: list[dict[str, Any]]) -> None:
    findings: list[str] = []
    for relative in PUBLIC_DOCS:
        path = root / relative
        if not path.exists():
            continue
        content = path.read_text(encoding="utf-8")
        for pattern, label in HIGH_CONFIDENCE_SECRET_PATTERNS:
            if pattern.search(content):
                findings.append("%s contains %s" % (relative, label))
    add_check(
        checks,
        "secret_scan:public_docs",
        not findings,
        "public docs and GitHub templates must not contain high-confidence secrets",
        ", ".join(findings) if findings else "public docs",
    )


def audit(root: Path = ROOT) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    check_required_files(root, checks)
    check_license_metadata(root, checks)
    check_lockfiles(root, checks)
    check_security_docs(root, checks)
    check_workflow(root, checks)
    check_security_automation(root, checks)
    check_gitignore(root, checks)
    check_dependency_audit_hooks(root, checks)
    check_public_docs(root, checks)
    check_high_confidence_secret_patterns(root, checks)

    failures = [check for check in checks if check["status"] != "pass"]
    return {
        "audit_type": "agent_capsule.oss_security_posture_audit",
        "audit_version": 1,
        "status": "passed" if not failures else "failed",
        "scope": "repository OSS, supply-chain, and security-reporting posture; not a third-party certification",
        "checks": checks,
        "failure_count": len(failures),
    }


def safe_read(root: Path, relative: str) -> str:
    try:
        return read_text(root, relative)
    except FileNotFoundError:
        return ""


def slug(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")
    return normalized[:64] or "value"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT), help="repository root to audit")
    parser.add_argument("--json", action="store_true", help="print full machine-readable audit result")
    args = parser.parse_args(argv)

    result = audit(Path(args.root).resolve())
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif result["status"] == "passed":
        print("OSS security posture audit passed.")
        for check in result["checks"]:
            print("ok %s" % check["id"])
    else:
        print("OSS security posture audit failed.")
        for check in result["checks"]:
            if check["status"] == "pass":
                continue
            print("fail %s: %s" % (check["id"], check["detail"]))
            if check.get("evidence"):
                print("     evidence: %s" % check["evidence"])
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
