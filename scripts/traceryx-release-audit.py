#!/usr/bin/env python3
"""Audit the slim TracerYX pilot repository layout."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "README.md",
    "LICENSE",
    "LIMITATIONS.md",
    "SECURITY.md",
    "SUPPORT.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/dependabot.yml",
    ".github/workflows/ci.yml",
    ".github/workflows/security.yml",
    "agent-capsule-console/package.json",
    "agent-capsule-console/package-lock.json",
    "agent-capsule-console/.env.example",
    "agent-capsule-console/Dockerfile",
    "agent-capsule-console/app/api/traceryx/otel/v1/traces/route.ts",
    "agent-capsule-console/app/api/traceryx/runs/route.ts",
    "agent-capsule-console/app/api/traceryx/reviewer-share/route.ts",
    "agent-capsule-console/app/api/traceryx/reviewer-packet/route.ts",
    "agent-capsule-console/app/api/traceryx/trust/public-key/route.ts",
    "agent-capsule-console/app/api/traceryx/verify/[id]/route.ts",
    "agent-capsule-console/app/runtime/dashboard/page.tsx",
    "agent-capsule-console/app/runtime/review/[token]/page.tsx",
    "agent-capsule-console/app/runtime/verify/[id]/page.tsx",
    "agent-capsule-console/bin/traceryx-verify.mjs",
    "agent-capsule-console/bin/traceryx-measure-latency.mjs",
    "agent-capsule-console/deploy/sidecar/docker-compose.yml",
    "agent-capsule-console/deploy/sidecar/k8s-sidecar.yaml",
    "agent-capsule-console/public/traceryx-offline-verifier.html",
    "agent-capsule-console/tests/runtime.spec.ts",
    "agent-capsule-console/tests/runtime-api.spec.ts",
    "docs/PILOT_PARTNER_SETUP.md",
    "docs/TRACERYX_CLOUD_ARCHITECTURE.md",
    "docs/TRACERYX_CLOUD_ARCHITECTURE.mmd",
    "docs/TRACERYX_CLOUD_ARCHITECTURE.svg",
    "docs/PILOT_ONBOARDING.md",
    "docs/SIDECAR_DEPLOYMENT.md",
    "docs/TRACERYX_PACKET_SPEC.md",
    "docs/TRACERYX_THREAT_MODEL.md",
    "docs/SECURITY_REVIEW_PACKET.md",
    "docs/PILOT_ACCEPTANCE_PLAYBOOK.md",
    "docs/PILOT_BAA_TEMPLATE.md",
    "docs/LATENCY_REPORT.md",
    "docs/LATENCY_REPORT.json",
    "docs/README.md",
    "docs/REPO_STRUCTURE.md",
    "ci/check-traceryx.sh",
    "scripts/traceryx-release-audit.py",
]

REMOVED_PATHS = [
    "cli",
    "local-api",
    "policy-engine",
    "schemas",
    "fixtures",
    "examples",
    "sdk-python",
    "sdk-typescript",
    "sdk-go",
    "sdk-java",
    "sdk-rust",
    "trace-store",
    "FOUNDER_EVALUATION.md",
    "CUSTOMER_PILOT_HANDOFF.md",
    "EVALUATOR_QUICKSTART.md",
    "OPERATOR_SEND_GUIDE.md",
    "agent-capture-master.md",
    "agent-capsule.policy.yaml",
    "PRD.md",
    "agent.md",
    "design.md",
    "script.md",
    "plan.md",
]

FORBIDDEN_PUBLIC_REFERENCES = [
    "scripts/send-customer",
    "scripts/send-founder",
    "scripts/enterprise",
    "scripts/agentrust",
    "scripts/start-local-review",
    "sdk-python",
    "sdk-typescript",
    "sdk-go",
    "sdk-java",
    "sdk-rust",
    "local-api",
    "policy-engine",
    "fixtures/",
    "schemas/",
    "Agent Capsule SDK",
    "founder/customer",
    "enterprise buyer packet",
]

GENERATED_PATTERNS = [
    "/node_modules/",
    "/.next/",
    "/test-results/",
    "/playwright-report/",
    "/.traceryx-runtime/",
    "/.agent-capsule/",
]


def fail(message: str) -> None:
    print(f"FAIL {message}", file=sys.stderr)
    raise SystemExit(1)


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def check_required_files() -> None:
    missing = [path for path in REQUIRED_FILES if not (ROOT / path).exists()]
    if missing:
        fail("missing required files: " + ", ".join(missing))
    print(f"ok required_files:{len(REQUIRED_FILES)}")


def check_removed_paths_absent() -> None:
    present = [path for path in REMOVED_PATHS if (ROOT / path).exists()]
    if present:
        fail("legacy paths still present: " + ", ".join(present))
    print(f"ok removed_legacy_paths_absent:{len(REMOVED_PATHS)}")


def check_public_docs() -> None:
    docs = [
        "README.md",
        "agent-capsule-console/README.md",
        "docs/README.md",
        "docs/TRACERYX_CLOUD_ARCHITECTURE.md",
        "docs/PILOT_PARTNER_SETUP.md",
        "docs/PILOT_ONBOARDING.md",
        "docs/SIDECAR_DEPLOYMENT.md",
        "docs/SECURITY_REVIEW_PACKET.md",
        "docs/REPO_STRUCTURE.md",
    ]
    for path in docs:
        text = read(path)
        for needle in FORBIDDEN_PUBLIC_REFERENCES:
            if needle in text:
                fail(f"{path} still references removed surface: {needle}")
    print(f"ok public_docs_no_legacy_references:{len(docs)}")


def check_package_scripts() -> None:
    package = json.loads(read("agent-capsule-console/package.json"))
    scripts = package.get("scripts", {})
    for name in ["dev", "build", "verify:packet", "measure:latency", "test:ui"]:
        if name not in scripts:
            fail(f"agent-capsule-console/package.json missing script {name}")
    print("ok console_package_scripts")


def check_env_contract() -> None:
    env_example = read("agent-capsule-console/.env.example")
    for key in [
        "TRACERYX_JWT_SECRET",
        "OPENAI_API_KEY",
        "TRACERYX_ALLOW_LOCAL_AGENT",
        "TRACERYX_RUNTIME_DATA_NAMESPACE",
        "TRACERYX_OTLP_ENDPOINT",
    ]:
        if key not in env_example:
            fail(f".env.example missing {key}")
    print("ok env_contract")


def check_cloud_architecture_contract() -> None:
    architecture = read("docs/TRACERYX_CLOUD_ARCHITECTURE.md")
    mermaid = read("docs/TRACERYX_CLOUD_ARCHITECTURE.mmd")
    svg = read("docs/TRACERYX_CLOUD_ARCHITECTURE.svg")
    for needle in [
        "Current Architecture Flaws",
        "Managed Postgres",
        "Distributed cache",
        "KMS or HSM",
        "AWS",
        "GCP",
        "Azure",
        "Production Readiness Gates",
    ]:
        if needle not in architecture:
            fail(f"cloud architecture doc missing {needle}")
    if "flowchart LR" not in mermaid or "Current repo limitations" not in mermaid:
        fail("cloud architecture Mermaid source is missing the reference diagram or blocker callout")
    if not svg.lstrip().startswith("<svg"):
        fail("cloud architecture SVG does not look like a rendered SVG")

    dockerfile = read("agent-capsule-console/Dockerfile")
    if "HEALTHCHECK" not in dockerfile or "/api/traceryx/health" not in dockerfile:
        fail("Dockerfile missing TracerYX health check")

    k8s = read("agent-capsule-console/deploy/sidecar/k8s-sidecar.yaml")
    for needle in [
        "kind: PersistentVolumeClaim",
        "replicas: 1",
        "type: Recreate",
        "runAsNonRoot: true",
        "readinessProbe:",
        "livenessProbe:",
        "resources:",
        "/api/traceryx/health",
    ]:
        if needle not in k8s:
            fail(f"k8s sidecar manifest missing deployability control: {needle}")
    print("ok cloud_architecture_contract")


def check_no_tracked_generated_artifacts() -> None:
    result = subprocess.run(
        ["git", "ls-files"],
        cwd=ROOT,
        check=True,
        text=True,
        capture_output=True,
    )
    bad = []
    for path in result.stdout.splitlines():
        normalized = f"/{path}"
        if any(pattern in normalized for pattern in GENERATED_PATTERNS):
            bad.append(path)
    if bad:
        fail("generated artifacts tracked: " + ", ".join(bad[:20]))
    print("ok no_tracked_generated_artifacts")


def main() -> int:
    check_required_files()
    check_removed_paths_absent()
    check_public_docs()
    check_package_scripts()
    check_env_contract()
    check_cloud_architecture_contract()
    check_no_tracked_generated_artifacts()
    print("TracerYX release audit passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
