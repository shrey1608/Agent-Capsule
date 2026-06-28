#!/usr/bin/env python3
"""Create a buyer-facing AgentTrust comparison and capability matrix."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
PARITY_SCRIPT = ROOT / "scripts" / "agentrust-parity-audit.py"
AGENTTRUST_PUBLIC_BASELINE_API_URL = "https://api.github.com/orgs/agentrust-io/repos?per_page=100&sort=full_name"

AGENTTRUST_PUBLIC_BASELINE = [
    {
        "repo": ".github",
        "url": "https://github.com/agentrust-io/.github",
        "public_surface": "Organization profile and community health files for the public AgentTrust GitHub org.",
    },
    {
        "repo": "agent-manifest",
        "url": "https://github.com/agentrust-io/agent-manifest",
        "public_surface": "Signed manifest for the ten artifacts that define an agent at deployment.",
    },
    {
        "repo": "agentrust-io.github.io",
        "url": "https://github.com/agentrust-io/agentrust-io.github.io",
        "public_surface": "Public documentation hub for AgentTrust specifications and projects.",
    },
    {
        "repo": "awesome-ai-governance",
        "url": "https://github.com/agentrust-io/awesome-ai-governance",
        "public_surface": "Curated public index of agent governance, safety, and compliance resources.",
    },
    {
        "repo": "trace-spec",
        "url": "https://github.com/agentrust-io/trace-spec",
        "public_surface": "TRACE trust record format for runtime, policy, data, and tool-call evidence.",
    },
    {
        "repo": "trace-tests",
        "url": "https://github.com/agentrust-io/trace-tests",
        "public_surface": "TRACE conformance tests and levels for external compliance claims.",
    },
    {
        "repo": "cmcp",
        "url": "https://github.com/agentrust-io/cmcp",
        "public_surface": "Confidential MCP gateway and hardware-attested policy enforcement for tool calls.",
    },
    {
        "repo": "demos",
        "url": "https://github.com/agentrust-io/demos",
        "public_surface": "Runnable reference workflows for cMCP, TRACE, and agent governance tooling.",
    },
    {
        "repo": "examples",
        "url": "https://github.com/agentrust-io/examples",
        "public_surface": "End-to-end integration examples across cMCP, Agent Manifest, and TRACE.",
    },
    {
        "repo": "integrations",
        "url": "https://github.com/agentrust-io/integrations",
        "public_surface": "Vendor-maintained integrations with community and verified listing tiers.",
    },
]
AGENTTRUST_BASELINE_OBSERVATION = {
    "observed_at": "2026-06-27",
    "source": AGENTTRUST_PUBLIC_BASELINE_API_URL,
    "repo_count": len(AGENTTRUST_PUBLIC_BASELINE),
    "note": "Static snapshot used for deterministic buyer packets; refresh manually before major enterprise sends.",
}

STATUS_ORDER = {"advantage": 0, "covered": 1, "partial": 2, "not_claimed": 3, "blocked": 4}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_parity_module():
    spec = importlib.util.spec_from_file_location("agenttrust_parity_for_capability_matrix", PARITY_SCRIPT)
    if spec is None or spec.loader is None:
        raise SystemExit("could not load %s" % PARITY_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def normalize_live_public_repo(repo: dict[str, Any]) -> dict[str, Any]:
    name = str(repo.get("name") or repo.get("repo") or "").strip()
    return {
        "repo": name,
        "url": str(repo.get("html_url") or "https://github.com/agentrust-io/%s" % name),
        "description": str(repo.get("description") or ""),
    }


def fetch_live_public_baseline(api_url: str = AGENTTRUST_PUBLIC_BASELINE_API_URL) -> list[dict[str, Any]]:
    request = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "agent-capsule-agentrust-capability-matrix",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, list):
        raise SystemExit("AgentTrust public baseline API did not return a repo list")
    return [
        normalize_live_public_repo(repo)
        for repo in payload
        if isinstance(repo, dict) and str(repo.get("name") or "").strip()
    ]


def verify_public_baseline(observed_repos: list[dict[str, Any]]) -> dict[str, Any]:
    expected = {str(repo["repo"]): repo for repo in AGENTTRUST_PUBLIC_BASELINE}
    observed = {
        str(repo.get("repo") or repo.get("name") or ""): normalize_live_public_repo(repo)
        for repo in observed_repos
        if str(repo.get("repo") or repo.get("name") or "").strip()
    }
    expected_names = set(expected)
    observed_names = set(observed)
    missing_from_live = sorted(expected_names - observed_names)
    new_live_repos = sorted(observed_names - expected_names)
    matched_repos = sorted(expected_names & observed_names)
    status = "passed" if not missing_from_live and not new_live_repos else "failed"
    return {
        "verification_type": "agent_capsule.agentrust_public_baseline_verification",
        "verification_version": 1,
        "generated_at": now_iso(),
        "source": AGENTTRUST_PUBLIC_BASELINE_API_URL,
        "status": status,
        "expected_repo_count": len(expected_names),
        "observed_repo_count": len(observed_names),
        "matched_repo_count": len(matched_repos),
        "expected_repos": sorted(expected_names),
        "observed_repos": [observed[name] for name in sorted(observed_names)],
        "matched_repos": matched_repos,
        "missing_from_live": missing_from_live,
        "new_live_repos": new_live_repos,
        "operator_action": (
            "baseline_current"
            if status == "passed"
            else "update AGENTTRUST_PUBLIC_BASELINE and buyer-facing matrix rows before enterprise handoff"
        ),
    }


def passed_static(parity_result: dict[str, Any], check_id: str) -> bool:
    for check in parity_result.get("checks", []):
        if isinstance(check, dict) and check.get("id") == check_id:
            return check.get("status") == "passed"
    return False


def passed_record(parity_result: dict[str, Any], check_id: str) -> bool | None:
    record = parity_result.get("record_audit")
    if not isinstance(record, dict):
        return None
    for check in record.get("checks", []):
        if isinstance(check, dict) and check.get("id") == check_id:
            return check.get("status") == "passed"
    return False


def row(
    row_id: str,
    capability: str,
    agenttrust_baseline: str,
    status: str,
    agent_capsule_position: str,
    buyer_value: str,
    evidence: list[str],
    gaps: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "id": row_id,
        "capability": capability,
        "agenttrust_baseline": agenttrust_baseline,
        "status": status,
        "agent_capsule_position": agent_capsule_position,
        "buyer_value": buyer_value,
        "evidence": evidence,
        "gaps_or_non_claims": gaps or [],
    }


def build_matrix(
    trust_record_path: Path | None = None,
    *,
    public_baseline_verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    parity = load_parity_module()
    parity_result = parity.audit(trust_record_path)
    static_ok = parity_result.get("status") == "passed" or not isinstance(parity_result.get("record_audit"), dict)
    record_ok = None
    if isinstance(parity_result.get("record_audit"), dict):
        record_ok = parity_result["record_audit"].get("status") == "passed"

    manifest_covered = passed_static(parity_result, "agent_manifest_artifact_coverage")
    trace_covered = passed_static(parity_result, "trace_claim_binding")
    trace_tests_readiness_covered = passed_static(parity_result, "trace_tests_readiness_map")
    gateway_covered = passed_static(parity_result, "cmcp_gateway_claim_binding")
    packet_covered = passed_static(parity_result, "portable_integration_packet")
    jwt_covered = passed_static(parity_result, "local_jwt_reviewer_access")
    real_agent_handoff_covered = passed_static(parity_result, "real_agent_handoff_path")
    feedback_covered = passed_static(parity_result, "founder_feedback_gate")
    sdk_covered = passed_static(parity_result, "multi_language_sdk_conformance")

    trace_record = passed_record(parity_result, "trace_claim_profile_bound")
    gateway_record = passed_record(parity_result, "gateway_claim_profile_bound")
    manifest_record = passed_record(parity_result, "manifest_claim_not_overstated")
    external_record = passed_record(parity_result, "external_certification_gated")
    public_baseline_status = (
        public_baseline_verification.get("status")
        if isinstance(public_baseline_verification, dict)
        else None
    )

    rows = [
        row(
            "public_baseline_currentness",
            "Current public AgentTrust baseline verification",
            "AgentTrust's public GitHub org is the buyer-facing source for the competing surface area.",
            "covered" if public_baseline_status == "passed" else "partial" if public_baseline_status is None else "blocked",
            "Agent Capsule can record a live GitHub API verification of the AgentTrust org repo list before enterprise buyer packets are sent.",
            "A buyer can see whether this comparison was checked against the current public AgentTrust surface or is using the static offline snapshot.",
            [
                "scripts/agentrust-capability-matrix.py",
                AGENTTRUST_PUBLIC_BASELINE_API_URL,
            ],
            (
                ["Run `python3 scripts/agentrust-capability-matrix.py --verify-public-baseline` before major enterprise sends."]
                if public_baseline_status is None
                else []
                if public_baseline_status == "passed"
                else ["AgentTrust public repos changed; refresh the baseline before using this matrix for enterprise handoff."]
            ),
        ),
        row(
            "agent_manifest_artifacts",
            "Agent identity and deployment artifact manifest",
            "Agent Manifest binds ten artifacts: system prompt, policy bundle, tool schemas, model identity, RAG corpus, memory state, decision trace, A2A delegation chain, supply-chain provenance, and human approval trail.",
            "covered" if manifest_covered and manifest_record is not False else "partial",
            "Agent Capsule signed manifests and trust records bind the same production artifact classes and keep missing manifests as explicit enterprise gaps.",
            "A buyer can see exactly which release artifacts exist and which attachments are still missing before enterprise pilot use.",
            [
                "schemas/manifest.schema.json",
                "scripts/create-enterprise-trust-record.py",
                "scripts/trust-record-conformance.py",
                "docs/enterprise-trust-record.md",
            ],
            [] if manifest_record is not False else ["This trust record does not yet prove a valid signed manifest."],
        ),
        row(
            "trace_runtime_evidence",
            "Runtime trust record and policy/data/tool binding",
            "TRACE records what ran, where, under which policy, touching which data, and calling which tools.",
            "covered" if trace_covered and trace_record is not False else "partial",
            "Agent Capsule produces a TRACE-style claim plus an enterprise trust record that hash-binds safe trace, privacy map, artifacts, CI command, and plaintext exclusion.",
            "A reviewer can validate runtime behavior without receiving raw prompts, documents, model outputs, or tool payload bodies.",
            [
                "local-api/src/agent_capsule_local_api/server.py",
                "scripts/create-enterprise-trust-record.py",
                "scripts/trust-record-conformance.py",
                "scripts/verify-real-agent-review.sh",
            ],
            [] if trace_record is not False else ["This trust record does not include a valid TRACE-style claim binding."],
        ),
        row(
            "trace_tests_module_readiness",
            "TRACE test-module readiness map",
            "trace-tests defines seven modules: envelope, signature, runtime, policy, transcript, transparency, and provenance.",
            "covered" if trace_tests_readiness_covered else "partial",
            "Agent Capsule trust-record conformance emits `agent_capsule.trace_tests_readiness.v1` with TR-ENV, TR-SIG, TR-RTE, TR-POL, TR-TXN, TR-ANC, and TR-SCA status while keeping certification as a non-claim.",
            "A buyer can see which TRACE test areas are covered, partial, not claimed, or require external verifier evidence before procurement review.",
            [
                "scripts/trust-record-conformance.py",
                "scripts/test_trust_record_conformance.py",
                "docs/enterprise-trust-record.md",
                "README.md",
            ],
            ["This readiness map is not a TRACE conformance certificate."],
        ),
        row(
            "cmcp_gateway_policy",
            "Tool-call policy enforcement and gateway evidence",
            "cMCP provides hardware-attested policy enforcement for MCP tool calls.",
            "partial" if gateway_covered and gateway_record is not False else "blocked",
            "Agent Capsule currently proves software-local policy hooks, destination decisions, a linked decision audit-chain root/tip, policy patch hash, and CI command; hardware cMCP/TEE enforcement remains an explicit non-claim unless external evidence is attached.",
            "A buyer gets useful gateway-style evidence today without mistaking it for hardware-backed cMCP certification.",
            [
                "local-api/src/agent_capsule_local_api/server.py",
                "scripts/create-mcp-gateway-policy-profile.py",
                "scripts/create-enterprise-trust-record.py",
                "scripts/trust-record-conformance.py",
                "scripts/enterprise-pilot-readiness-report.py",
                "docs/mcp-gateway-policy-profile.md",
            ],
            ["External cMCP certification and hardware-backed gateway attestation are not claimed without verifier evidence."],
        ),
        row(
            "external_trace_tests",
            "TRACE conformance and certification claims",
            "trace-tests defines conformance modules and levels for TRACE compliance claims.",
            "not_claimed" if external_record is not False else "blocked",
            "Agent Capsule gates TRACE/cMCP/hardware claims behind hash-bound external assurance evidence and does not self-certify.",
            "Procurement reviewers see honest non-claims instead of marketing claims that cannot be verified.",
            [
                "scripts/create-enterprise-trust-record.py",
                "scripts/trust-record-conformance.py",
                "scripts/enterprise-pilot-readiness-report.py",
            ],
            ["Attach third-party TRACE/cMCP/hardware evidence before claiming external certification."],
        ),
        row(
            "integration_packet",
            "Vendor integration submission packet",
            "AgentTrust integrations uses a structure-validated community tier and a maintainer-verified tier.",
            "covered" if packet_covered else "partial",
            "Agent Capsule creates an integration.yaml, ARTIFACTS.json, copied artifacts, hash sidecars, local schema guard, and non-certification flags.",
            "A buyer or standards reviewer can inspect a portable packet without needing the operator's machine paths.",
            [
                "scripts/create-agentrust-integration-packet.py",
                "scripts/test_agentrust_integration_packet.py",
                "scripts/create-enterprise-buyer-packet.sh",
            ],
            ["AgentTrust verified listing is not claimed unless AgentTrust maintainers verify the integration."],
        ),
        row(
            "public_ecosystem_surface",
            "Public docs, runnable references, and governance index",
            "AgentTrust publishes an org profile, docs hub, public reference workflows, an awesome-governance index, and an integrations front door around the core specs.",
            "partial",
            "Agent Capsule ships a source-controlled standards hub, open-source docs, evaluator/operator guides, customer verification docs, and buyer packets; it does not claim a third-party ecosystem listing or external certification.",
            "A buyer can review the product from one repository hub and packet artifacts, while the public ecosystem gap remains visible instead of hidden.",
            [
                "README.md",
                "docs/README.md",
                "EVALUATOR_QUICKSTART.md",
                "FOUNDER_EVALUATION.md",
                "OPERATOR_SEND_GUIDE.md",
                "docs/customer-verification-bundle.md",
                "docs/enterprise-trust-record.md",
            ],
            [
                "No AgentTrust integrations listing is claimed.",
                "No hosted third-party standards listing is claimed from this source checkout.",
            ],
        ),
        row(
            "recipient_verifiable_buyer_packet",
            "Recipient-side verification",
            "AgentTrust integrations are checked by published structure and verification rules.",
            "advantage",
            "Agent Capsule adds a recipient-side verifier for buyer packet zip/directories, public Ed25519 signatures, safety rescans, packet-local path resolution, parity, and readiness.",
            "A founder or enterprise evaluator can verify what they received without private signing secrets or trusting sender-local absolute paths.",
            [
                "scripts/verify-enterprise-buyer-packet.py",
                "scripts/test_enterprise_buyer_packet_verifier.py",
                "README.md",
            ],
        ),
        row(
            "local_first_plaintext_exclusion",
            "Privacy-preserving evidence",
            "TRACE/cMCP focus on attested governance records and confidential enforcement.",
            "advantage",
            "Agent Capsule is local-first and exports safe metadata evidence while excluding plaintext prompts, documents, model outputs, tool payloads, secrets, and user identifiers by default.",
            "Companies can trial the product with real agents without uploading customer payloads to Agent Capsule.",
            [
                "README.md",
                "scripts/verify-real-agent-review.sh",
                "scripts/trust-record-conformance.py",
                "local-api/src/agent_capsule_local_api/server.py",
            ],
        ),
        row(
            "simple_jwt_open_review",
            "Open local review access",
            "AgentTrust repos focus on standards, specs, gateways, and integration artifacts rather than a no-login local review console.",
            "advantage" if jwt_covered else "partial",
            "Agent Capsule uses a simple scoped localhost bearer JWT, strips signed query data from the browser URL, and keeps raw session tokens disabled by default.",
            "A founder can test the product without hosted login while still avoiding unauthenticated local service access.",
            [
                "local-api/src/agent_capsule_local_api/server.py",
                "agent-capsule-console/lib/api-client.ts",
                "agent-capsule-console/tests/console.spec.ts",
                "SECURITY.md",
            ],
        ),
        row(
            "real_agent_founder_gate",
            "Real-agent customer evidence and review loop",
            "AgentTrust includes public reference workflows but separates them from standards and verification.",
            "advantage" if real_agent_handoff_covered and feedback_covered else "partial",
            "Agent Capsule rejects source-checkout examples, fixtures, placeholders, and other non-customer command markers from customer handoffs and gates market-validation claims on 25 distinct qualified real-agent feedback forms plus artifact verification.",
            "Founders and customer engineers cannot accidentally validate a canned internal path and call it production evidence.",
            [
                "scripts/real_agent_command_policy.py",
                "scripts/founder-feedback-summary.py",
                "scripts/test_public_review_wrappers.py",
                "FOUNDER_EVALUATION.md",
            ],
            ["Actual 25-30 external founder/developer reviews must still be collected before claiming market validation."],
        ),
        row(
            "multi_language_sdk",
            "SDK adoption surface",
            "AgentTrust Agent Manifest currently advertises Python and TypeScript SDK paths.",
            "advantage" if sdk_covered else "partial",
            "Agent Capsule includes source SDKs and conformance fixtures for Python, TypeScript, Go, Java, and Rust.",
            "More teams can instrument real agents in their existing runtime without rewriting into one language.",
            [
                "ci/check-phase13.sh",
                "sdk-typescript/tests/conformance.test.ts",
                "sdk-go/capsule_test.go",
                "sdk-java/src/test/java/dev/agentcapsule/ConformanceTest.java",
                "sdk-rust/tests/conformance.rs",
            ],
        ),
    ]

    rows = sorted(rows, key=lambda item: (STATUS_ORDER.get(str(item["status"]), 99), str(item["id"])))
    counts: dict[str, int] = {}
    for item in rows:
        status = str(item["status"])
        counts[status] = counts.get(status, 0) + 1
    record_audit = parity_result.get("record_audit")
    baseline_ok = public_baseline_status in {None, "passed"}
    return {
        "report_type": "agent_capsule.agentrust_capability_matrix",
        "report_version": 1,
        "generated_at": now_iso(),
        "source": "public AgentTrust GitHub repositories plus local Agent Capsule release evidence",
        "agentrust_public_baseline": AGENTTRUST_PUBLIC_BASELINE,
        "agentrust_public_baseline_observation": AGENTTRUST_BASELINE_OBSERVATION,
        "trust_record": trust_record_path.as_posix() if trust_record_path else None,
        "status": "passed" if static_ok and record_ok is not False and baseline_ok else "failed",
        "summary": counts,
        "rows": rows,
        "agentrust_public_baseline_verification": public_baseline_verification,
        "parity_audit_status": parity_result.get("status"),
        "record_audit_status": record_audit.get("status") if isinstance(record_audit, dict) else None,
        "non_claims": [
            "No third-party AgentTrust acceptance is claimed.",
            "No AgentTrust integrations listing is claimed unless AgentTrust maintainers list or verify the integration.",
            "No comparable hosted public standards hub is claimed from this source checkout.",
            "No TRACE conformance level is claimed unless trace-tests or equivalent external verifier evidence is attached.",
            "No external cMCP gateway certification is claimed unless external verifier evidence is attached.",
            "No hardware-backed TEE attestation is claimed unless hardware attestation evidence is attached.",
            "No 25-30 founder/developer validation is claimed until distinct real-agent forms and artifacts are collected and scored.",
        ],
    }


def render_markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# AgentTrust Capability Matrix",
        "",
        "Status: `%s`" % payload["status"],
        "",
        "This is a buyer-facing comparison against public AgentTrust-style fundamentals. It is not a third-party AgentTrust acceptance, TRACE certification, cMCP certification, hardware attestation, or procurement approval.",
        "",
        "## Public Baseline",
        "",
        "| Repo | Public surface |",
        "| --- | --- |",
    ]
    for repo in payload["agentrust_public_baseline"]:
        lines.append("| [%s](%s) | %s |" % (repo["repo"], repo["url"], repo["public_surface"]))
    verification = payload.get("agentrust_public_baseline_verification")
    lines.extend(["", "## Public Baseline Verification", ""])
    if isinstance(verification, dict):
        lines.extend([
            "- Status: `%s`" % verification.get("status"),
            "- Source: `%s`" % verification.get("source"),
            "- Expected repos: `%s`" % verification.get("expected_repo_count"),
            "- Observed repos: `%s`" % verification.get("observed_repo_count"),
            "- New live repos: `%s`" % ", ".join(verification.get("new_live_repos") or []) if verification.get("new_live_repos") else "- New live repos: `none`",
            "- Missing from live org: `%s`" % ", ".join(verification.get("missing_from_live") or []) if verification.get("missing_from_live") else "- Missing from live org: `none`",
        ])
    else:
        lines.append("Not run. Use `--verify-public-baseline` before major enterprise sends.")
    lines.extend([
        "",
        "## Matrix",
        "",
        "| Capability | Status | Agent Capsule position | Buyer value | Gaps / non-claims |",
        "| --- | --- | --- | --- | --- |",
    ])
    for item in payload["rows"]:
        gaps = "<br>".join(item["gaps_or_non_claims"]) or "None"
        lines.append("| %s | `%s` | %s | %s | %s |" % (
            item["capability"].replace("|", "\\|"),
            item["status"],
            item["agent_capsule_position"].replace("|", "\\|"),
            item["buyer_value"].replace("|", "\\|"),
            gaps.replace("|", "\\|"),
        ))
    lines.extend(["", "## Non-Claims", ""])
    for claim in payload["non_claims"]:
        lines.append("- %s" % claim)
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trust-record", help="Optional enterprise trust record JSON to evaluate with the matrix.")
    parser.add_argument("--output", help="Write matrix JSON to this path.")
    parser.add_argument("--markdown", help="Write matrix Markdown to this path.")
    parser.add_argument(
        "--verify-public-baseline",
        action="store_true",
        help="Fetch the current public agentrust-io GitHub repo list and fail if the static baseline is stale.",
    )
    parser.add_argument(
        "--public-baseline-api-url",
        default=AGENTTRUST_PUBLIC_BASELINE_API_URL,
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--json", action="store_true", help="Print matrix JSON to stdout.")
    args = parser.parse_args(argv)

    trust_record = Path(args.trust_record).resolve() if args.trust_record else None
    public_baseline_verification = None
    if args.verify_public_baseline:
        public_baseline_verification = verify_public_baseline(
            fetch_live_public_baseline(args.public_baseline_api_url)
        )
    payload = build_matrix(
        trust_record,
        public_baseline_verification=public_baseline_verification,
    )
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.markdown:
        output = Path(args.markdown)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(render_markdown(payload), encoding="utf-8")
    if args.json or not args.output:
        print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if payload["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
