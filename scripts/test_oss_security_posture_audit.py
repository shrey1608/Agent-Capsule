#!/usr/bin/env python3
"""Tests for the OSS/security posture audit."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
AUDIT_SCRIPT = ROOT / "scripts" / "oss-security-posture-audit.py"


def load_audit_module():
    spec = importlib.util.spec_from_file_location("oss_security_posture_audit", AUDIT_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load %s" % AUDIT_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["oss_security_posture_audit"] = module
    spec.loader.exec_module(module)
    return module


audit_module = load_audit_module()


class OssSecurityPostureAuditTests(unittest.TestCase):
    def test_current_repository_passes(self) -> None:
        result = subprocess.run(
            [sys.executable, str(AUDIT_SCRIPT)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("OSS security posture audit passed.", result.stdout)

    def test_rejects_workflow_without_read_only_permissions_or_posture_step(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_minimal_passing_repo(root)
            workflow = root / ".github" / "workflows" / "ci.yml"
            workflow.write_text(
                "name: CI\n"
                "on: [pull_request]\n"
                "permissions:\n"
                "  contents: write\n"
                "jobs:\n"
                "  product:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )

            result = audit_module.audit(root)

        self.assertEqual(result["status"], "failed")
        failed = {check["id"] for check in result["checks"] if check["status"] == "fail"}
        self.assertIn("workflow:contents_read", failed)
        self.assertIn("workflow:no_contents_write", failed)
        self.assertIn("workflow:oss_security_step", failed)

    def test_rejects_missing_security_automation(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_minimal_passing_repo(root)
            (root / ".github" / "workflows" / "security.yml").write_text(
                "name: Security\n"
                "on: [pull_request]\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  weak:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            (root / ".github" / "dependabot.yml").write_text("version: 2\nupdates: []\n", encoding="utf-8")

            result = audit_module.audit(root)

        self.assertEqual(result["status"], "failed")
        failed = {check["id"] for check in result["checks"] if check["status"] == "fail"}
        self.assertIn("security_workflow:codeql_init", failed)
        self.assertIn("security_workflow:dependency_review", failed)
        self.assertIn("security_workflow:scorecard", failed)
        self.assertIn("security_workflow:pip_audit", failed)
        self.assertIn("security_workflow:bandit", failed)
        self.assertIn("dependabot:ecosystem:github-actions", failed)


def write_minimal_passing_repo(root: Path) -> None:
    write(
        root / "LICENSE",
        "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy.\n",
    )
    write(root / "README.md", "This source release is MIT-licensed.\n\npython3 scripts/oss-security-posture-audit.py\n\nMIT. See `LICENSE`.\n\nLIMITATIONS.md\n")
    write(
        root / "LIMITATIONS.md",
        "## Explicit Non-Claims\n"
        "Third-party AgentTrust acceptance is not claimed.\n"
        "External TRACE conformance certification is not claimed.\n"
        "External cMCP gateway certification is not claimed.\n"
        "Hardware-backed TEE or confidential-computing attestation is not claimed.\n"
        "## Founder-Readiness Claim\n"
        "Requires 25 distinct verified review-session IDs.\n"
        "The bundled source-checkout example is developer validation only.\n",
    )
    write(root / "FOUNDER_EVALUATION.md", "Founder evaluation workflow.\n")
    write(
        root / "SECURITY.md",
        "Use GitHub private vulnerability reporting. Raw session-token authentication is disabled. "
        "Do not include raw prompts. Private review links and bearer JWTs are secrets.\n",
    )
    write(
        root / "SUPPORT.md",
        "## Local Review Troubleshooting Checklist\n"
        "Do not include the private review link, `jwt`, bearer token, raw payloads, or encrypted sidecars.\n",
    )
    write(
        root / "CONTRIBUTING.md",
        "## Privacy Rules\n"
        "Run scripts/start-local-review.sh. Use start-source-checkout-example.sh only for developer validation.\n",
    )
    write(root / "CODE_OF_CONDUCT.md", "Code of conduct.\n")
    write(root / "CHANGELOG.md", "Changelog.\n")
    write(
        root / "ci" / "README.md",
        "OSS security posture\n\n"
        "python3 scripts/oss-security-posture-audit.py\n\n"
        "CodeQL, OpenSSF Scorecard, pip-audit, bandit, and Dependabot run in GitHub security automation.\n",
    )
    write(
        root / "docs" / "enterprise-trust-record.md",
        "This does not claim third-party AgentTrust acceptance without external evidence.\n",
    )
    write(
        root / ".github" / "PULL_REQUEST_TEMPLATE.md",
        "## Privacy Review\n"
        "- [ ] No raw prompts were added.\n"
        "- [ ] No mock/demo/source-checkout-only flow is presented as customer evidence.\n",
    )
    write(root / ".github" / "ISSUE_TEMPLATE" / "config.yml", "blank_issues_enabled: false\n")
    write(root / ".github" / "ISSUE_TEMPLATE" / "bug_report.yml", "Bug report.\n")
    write(root / ".github" / "ISSUE_TEMPLATE" / "feature_request.yml", "Feature request.\n")
    write(root / ".github" / "ISSUE_TEMPLATE" / "evaluation_blocker.yml", "Evaluation blocker.\n")
    write(
        root / ".github" / "dependabot.yml",
        'version: 2\n'
        'updates:\n'
        '  - package-ecosystem: "github-actions"\n'
        '    directory: "/"\n'
        '    schedule: { interval: "weekly" }\n'
        '  - package-ecosystem: "npm"\n'
        '    directory: "/agent-capsule-console"\n'
        '    schedule: { interval: "weekly" }\n'
        '  - package-ecosystem: "npm"\n'
        '    directory: "/sdk-typescript"\n'
        '    schedule: { interval: "weekly" }\n'
        '  - package-ecosystem: "pip"\n'
        '    directory: "/cli"\n'
        '    schedule: { interval: "weekly" }\n'
        '  - package-ecosystem: "pip"\n'
        '    directory: "/local-api"\n'
        '    schedule: { interval: "weekly" }\n'
        '  - package-ecosystem: "pip"\n'
        '    directory: "/policy-engine"\n'
        '    schedule: { interval: "weekly" }\n'
        '  - package-ecosystem: "pip"\n'
        '    directory: "/sdk-python"\n'
        '    schedule: { interval: "weekly" }\n'
        '  - package-ecosystem: "gomod"\n'
        '    directory: "/sdk-go"\n'
        '    schedule: { interval: "weekly" }\n'
        '  - package-ecosystem: "cargo"\n'
        '    directory: "/sdk-rust"\n'
        '    schedule: { interval: "weekly" }\n',
    )
    write(
        root / ".github" / "workflows" / "ci.yml",
        "name: CI\n"
        "on: [pull_request]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  product:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: OSS security posture\n"
        "        run: python3 scripts/oss-security-posture-audit.py\n",
    )
    write(
        root / ".github" / "workflows" / "security.yml",
        "name: Security\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  schedule:\n"
        "    - cron: '21 9 * * 1'\n"
        "permissions:\n"
        "  actions: read\n"
        "  contents: read\n"
        "  id-token: write\n"
        "  pull-requests: read\n"
        "  security-events: write\n"
        "jobs:\n"
        "  codeql:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: github/codeql-action/init@v3\n"
        "      - uses: github/codeql-action/analyze@v3\n"
        "  security:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/dependency-review-action@v4\n"
        "      - uses: ossf/scorecard-action@v2\n"
        "        with:\n"
        "          results_file: scorecard-results.sarif\n"
        "      - run: pip-audit\n"
        "      - run: bandit\n",
    )
    write(
        root / ".gitignore",
        "\n".join(
            [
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
        )
        + "\n",
    )
    for relative in audit_module.PACKAGE_JSON_FILES:
        write(root / relative, json.dumps({"name": Path(relative).parent.name, "license": "MIT", "private": True}))
    for relative in audit_module.PYPROJECT_FILES:
        write(root / relative, '[project]\nlicense = { text = "MIT" }\n')
    write(root / "sdk-rust" / "Cargo.toml", '[package]\nlicense = "MIT"\n')
    for relative in audit_module.LOCK_FILES:
        write(root / relative, "lockfile\n")
    write(root / "ci" / "check-phase8.sh", "npm ci --no-audit\nnpm audit --audit-level=moderate\nAGENT_CAPSULE_ENABLE_NPM_AUDIT=1\n")
    write(root / "ci" / "check-phase13.sh", "npm ci --no-audit\n")


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
