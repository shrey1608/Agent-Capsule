import { expect, test } from "@playwright/test";
import manifest from "../fixtures/manifest-inspect.json";
import privacyMap from "../fixtures/privacy-map.json";
import replayComparison from "../fixtures/replay-comparison.json";
import safeTrace from "../fixtures/safe-trace-import.json";

const rawValues = [
  ["claimant", "example.com"].join("@"),
  ["person", "example.com"].join("@"),
  ["Neck pain", "reported", "after", "accident"].join(" "),
  "Rear-end collision at low speed",
  "Claim requires review because medical context is present",
  ["sig", "test_value"].join("_")
];

const primarySteps = [
  "Context",
  "Runs",
  "Data flow",
  "Evidence"
];
const signedEvaluatorToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJjb21wYW55IjoiRm91bmRlckNvIiwic3ViIjoiZm91bmRlci1jdG8iLCJyb2xlIjoiZXh0ZXJuYWxfZXZhbHVhdG9yIiwiZXhwIjoxOTAwMDAwMDAwfQ.testsig";
const signedEvaluatorTokenWithoutCompany = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJsb2NhbC1ldmFsdWF0b3IiLCJyb2xlIjoiZXh0ZXJuYWxfZXZhbHVhdG9yIiwiZXhwIjoxOTAwMDAwMDAwfQ.testsig";

function verifiedSessionResponse(overrides: Record<string, unknown> = {}) {
  return {
    ok: true,
    authenticated: true,
    auth_scheme: "jwt-hs256",
    jwt_verified: true,
    raw_session_token_allowed: false,
    customer_proof_allowed: true,
    diagnostic_mode: false,
    role: "external_evaluator",
    subject: "founder-cto",
    company: "FounderCo",
    issuer: "agent-capsule-local-api",
    audience: "agent-capsule-console",
    issued_at: "2026-06-23T00:00:00Z",
    expires_at: "2030-03-17T17:46:40Z",
    jwt_id: "test-jti",
    bridge_scope: "localhost-only",
    payload_policy: "safe_metadata_only",
    review_session: {
      id: "session-test-001",
      trace_dir: ".agent-capsule/review-sessions/session-test-001/traces",
      artifact_root: ".agent-capsule/review-sessions/session-test-001",
      evidence_dir: ".agent-capsule/review-sessions/session-test-001/evidence",
      policy_patches_dir: ".agent-capsule/review-sessions/session-test-001/policy-patches",
      customer_reports_dir: ".agent-capsule/review-sessions/session-test-001/customer-reports",
      trust_records_dir: ".agent-capsule/review-sessions/session-test-001/trust-records"
    },
    ...overrides
  };
}

function signedEnterpriseManifestResponse() {
  return {
    ok: true,
    configured: true,
    manifest_version: 1,
    manifest_hash: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    validation_status: "valid",
    agent_name: "invoice-agent",
    agent_version: "0.1.0",
    language: "python",
    runtime_version: "3.11.9",
    sdk_version: "0.1.0",
    container_digest: "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    dependency_hashes: {
      "requirements.lock": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
    },
    prompt_template_hashes: {
      "invoice-review": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
    },
    tool_definitions: [
      {
        name: "crm_tool",
        version: "1.0.0",
        schema_hash: "sha256:5555555555555555555555555555555555555555555555555555555555555555"
      }
    ],
    model_configuration: {
      provider: "model-provider",
      model: "enterprise-review",
      configuration_hash: "sha256:6666666666666666666666666666666666666666666666666666666666666666"
    },
    retrieval_corpus_hashes: {},
    memory_baseline_hashes: {},
    delegation_chain_hashes: {},
    hitl_approval_policy_hashes: {
      "crm_tool": "sha256:7777777777777777777777777777777777777777777777777777777777777777"
    },
    sbom_hashes: {
      "runtime": "sha256:9999999999999999999999999999999999999999999999999999999999999999"
    },
    aibom_hashes: {
      "model_inventory": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    cbom_hashes: {
      "crypto_inventory": "sha256:abababababababababababababababababababababababababababababababab"
    },
    slsa_provenance_hash: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    slsa_level: 1,
    transparency_log_anchors: {
      "scitt_inclusion": "sha256:bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc"
    },
    policy_hash: "sha256:8888888888888888888888888888888888888888888888888888888888888888",
    policy_version: 1,
    network_destinations: [
      { id: "crm_tool", type: "external_tool", domain: "crm.example.com", risk: "high" }
    ],
    required_secrets: ["CRM_API_TOKEN"],
    usage_meters: [{ name: "reviewed_invoices", unit: "run" }],
    signature: {
      algorithm: "ed25519",
      key_id: "enterprise-release-key",
      present: true
    }
  };
}

async function expectNoRawValues(page: import("@playwright/test").Page) {
  const bodyText = await page.locator("body").innerText();
  for (const rawValue of rawValues) {
    expect(bodyText).not.toContain(rawValue);
  }
}

async function expectProofArtifactsFit(page: import("@playwright/test").Page) {
  const layout = await page.evaluate(() => {
    const panel = document.querySelector<HTMLElement>(".evidence-package-panel");
    const rows = Array.from(document.querySelectorAll<HTMLElement>(".artifact-summary-row"));
    const values = Array.from(document.querySelectorAll<HTMLElement>(".artifact-summary-value"));
    return {
      panelOverflow: panel ? panel.scrollWidth > panel.clientWidth + 2 : true,
      rowOverflowCount: rows.filter((row) => row.scrollWidth > row.clientWidth + 2).length,
      valueOverflowCount: values.filter((value) => value.scrollWidth > value.clientWidth + 2).length,
      detailsOpen: document.querySelector(".artifact-details")?.hasAttribute("open") ?? null
    };
  });
  expect(layout).toEqual({
    panelOverflow: false,
    rowOverflowCount: 0,
    valueOverflowCount: 0,
    detailsOpen: false
  });
}

async function routeCustomAgentBridge(
  page: import("@playwright/test").Page,
  bridgeUrl = "http://127.0.0.1:39292",
  token = signedEvaluatorToken,
  sessionOverrides: Record<string, unknown> = {},
  enterpriseReady = false,
  restoredEvidence = false
) {
  const runId = "run_invoice_agent_001";
  const traceId = "trc_invoice_agent_001";
  const packageId = "evidence_run_invoice_agent_001";
  const sessionRoot = ".agent-capsule/review-sessions/session-invoice-001";
  const evidencePath = `${sessionRoot}/evidence/${packageId}.json`;
  const policyPatchPath = `${sessionRoot}/policy-patches/${packageId}.policy-patch.yaml`;
  const customerReportPath = `${sessionRoot}/customer-reports/${packageId}.customer-report.json`;
  const trustRecordPath = `${sessionRoot}/trust-records/${packageId}.enterprise-trust-record.json`;
  const traceClaimPath = `${sessionRoot}/trust-records/${packageId}.trace-claim.jwt`;
  const gatewayClaimPath = `${sessionRoot}/trust-records/${packageId}.gateway-claim.jwt`;
  const customerReturnZipPath = `${sessionRoot}/customer-return-packages/${packageId}.customer-return.zip`;
  const customerReturnZipSidecarPath = `${customerReturnZipPath}.sha256`;
  const ciCommand = `python3 -m agent_capsule_cli ci check --policy agent-capsule.policy.yaml --trace-dir ${sessionRoot}/traces`;
  const manifestResponse = enterpriseReady
    ? signedEnterpriseManifestResponse()
    : {
        ok: true,
        configured: false,
        manifest_id: "invoice-agent",
        agent_name: "invoice-agent",
        agent_version: null,
        language: null,
        runtime_version: null,
        sdk_version: null,
        policy_version: null,
        network_destinations: [],
        signature: { algorithm: null, key_id: null, present: false }
      };
  const customerReportStatus = enterpriseReady ? "release_ready" : "needs_review";
  const customerReportHeadline = enterpriseReady
    ? "Enterprise release proof verified; signed manifest, CI, and trust record are bound."
    : "Customer-review proof verified; run the attached CI command before customer release.";
  const ciGateStatus = enterpriseReady ? "release_ready" : "ready_for_customer_review";
  const ciGateSummary = enterpriseReady
    ? "Policy patch, signed manifest, and release CI evidence are bound to this package."
    : "Policy patch artifact generated and hash verified. Run the attached Agent Capsule CI command before customer release.";
  const requiresPolicyCommit = !enterpriseReady;
  let evidencePackageRequests = 0;
  await page.route(`${bridgeUrl}/**`, async (route) => {
    expect(route.request().headers().authorization).toBe(`Bearer ${token}`);
    const url = new URL(route.request().url());
    expect(url.pathname.startsWith("/live-agents/")).toBe(false);
    const invoicePrivacyMap = {
      ...privacyMap,
      trace_id: traceId,
      run_id: runId
    };
    const invoiceSafeTrace = {
      ...safeTrace,
      source_trace_id: traceId
    };
    const responses: Record<string, unknown> = {
      "/session": verifiedSessionResponse({
        review_session: {
          id: "session-invoice-001",
          trace_dir: `${sessionRoot}/traces`,
          artifact_root: sessionRoot,
          evidence_dir: `${sessionRoot}/evidence`,
          policy_patches_dir: `${sessionRoot}/policy-patches`,
          customer_reports_dir: `${sessionRoot}/customer-reports`,
          trust_records_dir: `${sessionRoot}/trust-records`
        },
        ...sessionOverrides
      }),
      "/runs": {
        ok: true,
        runs: [
          {
            run_id: runId,
            trace_id: traceId,
            agent_name: "invoice-agent",
            status: "ok",
            span_count: 2,
            created_at: "2026-06-23T00:10:00Z",
            agent_under_test: {
              execution_mode: "real_agent",
              evaluation_path: "customer_real_agent",
              language: "python",
              source_file: "billing_agent.py",
              entrypoint: "python3 billing_agent.py",
              instrumentation: ["model_tool_spans", "destination_metadata", "observed_data_classes"],
              scenario_id: "single_run"
            }
          },
          {
            run_id: "run_old_claims_001",
            trace_id: "trc_old_claims_001",
            agent_name: "claims-triage",
            status: "ok",
            span_count: 4,
            created_at: "2026-06-23T00:00:00Z"
          }
        ]
      },
      [`/runs/${runId}/timeline`]: {
        ...invoiceSafeTrace
      },
      [`/runs/${runId}/privacy-map`]: invoicePrivacyMap,
      [`/runs/${runId}/replay`]: replayComparison,
      [`/runs/${runId}/evidence-package`]: {
        ok: true,
        evidence_package_version: 1,
        package_id: packageId,
        created_at: "2026-06-23T00:12:00Z",
        download_filename: `${packageId}.json`,
        run: {
          run_id: runId,
          trace_id: traceId,
          agent: { name: "invoice-agent", version: "0.1.0" }
        },
        selected_policy_response: {
          action: "require_approval",
          title: "Require human approval",
          outcome: "Human approval is required before the destination receives observed data.",
          ci_status: "CI command will check that the approval control is recorded.",
          patch_preview: ["crm_tool:", "  require_approval: [email, account_notes]"]
        },
        ci_gate: {
          status: ciGateStatus,
          summary: ciGateSummary,
          open_high_risk_findings: 0,
          real_agent_execution: true,
          requires_real_agent_run: false,
          requires_policy_commit: requiresPolicyCommit,
          policy_patch_verified: true,
          policy_patch_path: policyPatchPath,
          policy_patch_sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          ci_command: ciCommand,
          blocks_plaintext_payloads: true
        },
        policy_patch: {
          patch_version: 1,
          selected_action: "require_approval",
          destination_count: 1,
          blocked_destinations: [],
          ci_command: ciCommand,
          proposed_patch: {
            crm_tool: {
              type: "external_tool",
              domain: "crm.example.com",
              risk: "high",
              allowed_data: [],
              redact: [],
              require_approval: ["account_notes", "email"]
            }
          },
          review_notes: [],
          artifact: {
            saved: true,
            path: `/tmp/${policyPatchPath}`,
            relative_path: policyPatchPath,
            sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            sidecar_relative_path: `${policyPatchPath}.sha256`,
            verification_status: "verified"
          }
        },
        redaction_attestation: {
          contains_plaintext_payloads: false,
          safe_trace_profile: "team_debug",
          redaction_markers: ["hashed:email"],
          content_hash_count: 4
        },
        artifact: {
          saved: true,
          path: `/tmp/${evidencePath}`,
          relative_path: evidencePath,
          sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          sidecar_relative_path: `${evidencePath}.sha256`,
          verification_status: "verified"
        },
        coverage: {
          scope: "single_run",
          scenario_suite_reviewed: false,
          suite_id: null,
          scenario_count: 0,
          total_findings: 2,
          safe_payloads_only: true
        },
        agent_under_test: {
          execution_mode: "real_agent",
          evaluation_path: "customer_real_agent",
          language: "python",
          source_file: "billing_agent.py",
          entrypoint: "python3 billing_agent.py",
          instrumentation: ["model_tool_spans", "destination_metadata", "observed_data_classes"]
        },
        contents: {
          safe_trace: invoiceSafeTrace,
          privacy_map: invoicePrivacyMap
        }
      },
      [`/evidence-packages/${packageId}/verify`]: {
        ok: true,
        package_id: packageId,
        checked_at: "2026-06-23T00:12:05Z",
        verification_status: "verified",
        sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        expected_sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        artifact: {
          path: `/tmp/${evidencePath}`,
          relative_path: evidencePath,
          sidecar_path: `/tmp/${evidencePath}.sha256`,
          sidecar_relative_path: `${evidencePath}.sha256`
        }
      },
      [`/evidence-packages/${packageId}/customer-report`]: {
        ok: true,
        report_version: 1,
        package_id: packageId,
        generated_at: "2026-06-23T00:12:10Z",
        title: "Customer report",
        verification: {
          status: "verified",
          sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          sidecar: `${evidencePath}.sha256`
        },
        customer_summary: {
          headline: customerReportHeadline,
          audience: "enterprise customer",
          status: customerReportStatus
        },
        run: {
          run_id: runId,
          trace_id: traceId,
          agent_name: "invoice-agent",
          agent_version: "0.1.0",
          mode: "observe",
          span_count: 2
        },
        policy_response: {
          action: "require_approval",
          title: "Require human approval",
          outcome: "Human approval is required before the destination receives observed data.",
          ci_status: "CI command will check that the approval control is recorded.",
          patch_preview: ["crm_tool:", "  require_approval: [email, account_notes]"]
        },
        agent_under_test: {
          execution_mode: "real_agent",
          evaluation_path: "customer_real_agent",
          language: "python",
          source_file: "billing_agent.py",
          entrypoint: "python3 billing_agent.py",
          instrumentation: ["model_tool_spans", "destination_metadata", "observed_data_classes"]
        },
        ci_gate: {
          status: ciGateStatus,
          summary: ciGateSummary,
          observed_high_risk_findings: 2,
          controlled_high_risk_findings: 2,
          open_high_risk_findings: 0,
          real_agent_execution: true,
          requires_real_agent_run: false,
          requires_policy_commit: requiresPolicyCommit,
          policy_patch_verified: true,
          policy_patch_path: policyPatchPath,
          policy_patch_sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          ci_command: ciCommand,
          blocks_plaintext_payloads: true
        },
        policy_patch: {
          patch_version: 1,
          selected_action: "require_approval",
          destination_count: 1,
          blocked_destinations: [],
          ci_command: ciCommand,
          artifact: {
            saved: true,
            relative_path: policyPatchPath,
            sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            sidecar_relative_path: `${policyPatchPath}.sha256`,
            verification_status: "verified"
          }
        },
        coverage: {
          scope: "single_run",
          scenario_suite_reviewed: false,
          suite_id: null,
          scenario_count: 0,
          total_findings: 2,
          safe_payloads_only: true
        },
        scorecard: {
          score: enterpriseReady ? 96 : 82,
          status: enterpriseReady ? "release_ready" : "needs_review",
          summary: enterpriseReady
            ? "Enterprise release evidence is verified with signed manifest and CI."
            : "Real-agent evidence is verified for customer review; run CI before customer release.",
          checks: [
            { id: "real_agent", label: "Real instrumented agent run", status: "pass", detail: "Run came from customer_real_agent instrumentation." },
            { id: "hash", label: "Evidence package hash verified", status: "pass", detail: "Sidecar matches evidence package." },
            { id: "ci", label: "Release CI evidence", status: enterpriseReady ? "pass" : "review", detail: enterpriseReady ? "Release CI evidence is bound to the package." : "Run the generated CI command before release." }
          ]
        },
        privacy_summary: {
          destination_count: 1,
          finding_count: 2,
          observed_high_risk_findings: 2,
          controlled_high_risk_findings: 2,
          open_high_risk_findings: 0,
          redaction_marker_count: 1,
          content_hash_count: 4,
          plaintext_payloads_included: false
        },
        destinations: [
          {
            id: "crm_tool",
            domain: "crm.example.com",
            egress_risk: "high",
            declared_in_policy: false,
            observed_data_classes: ["email", "account_notes"],
            findings: ["undeclared_high_risk_egress"],
            actions: []
          }
        ],
        controls: [
          "Plaintext prompts excluded",
          "Plaintext documents excluded",
          "Model outputs excluded",
          "Tool payload bodies excluded",
          "Secrets excluded",
          "User identifiers excluded"
        ],
        artifact: {
          saved: true,
          path: `/tmp/${customerReportPath}`,
          relative_path: customerReportPath,
          sha256: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
          sidecar_relative_path: `${customerReportPath}.sha256`,
          verification_status: "verified"
        }
      },
      [`/evidence-packages/${packageId}/trust-record`]: {
        ok: true,
        package_id: packageId,
        trust_record: {
          ok: true,
          record_type: "agent_capsule.enterprise_trust_record",
          record_version: 1,
          created_at: "2026-06-23T00:12:12Z",
          issuer: "agent-capsule-local-api",
          package_id: packageId,
          review_session: {
            id: "session-invoice-001",
            trace_dir: `${sessionRoot}/traces`,
            artifact_root: sessionRoot,
            evidence_dir: `${sessionRoot}/evidence`,
            policy_patches_dir: `${sessionRoot}/policy-patches`,
            customer_reports_dir: `${sessionRoot}/customer-reports`,
            trust_records_dir: `${sessionRoot}/trust-records`
          },
          subject: {
            agent_name: "invoice-agent",
            agent_version: "0.1.0",
            run_id: runId,
            trace_id: traceId,
            execution_mode: "real_agent",
            evaluation_path: "customer_real_agent",
            source_file: "billing_agent.py",
            entrypoint: "python3 billing_agent.py",
            instrumentation: ["model_tool_spans", "destination_metadata", "observed_data_classes"]
          },
          assurance: {
            profile: "software_only",
            profile_status: "operator_asserted",
            raw_payloads_excluded: true,
            tee_attestation_included: false,
            software_only_founder_review: true
          },
          claims: {
            real_agent_execution: true,
            plaintext_payloads_included: false,
            safe_metadata_only: true,
            policy_patch_verified: true,
            ci_command: ciCommand,
            coverage_scope: "single_run",
            trace_claim_profile: "agent_capsule.trace_claim.v1",
            trace_claim_sha256: "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            gateway_claim_profile: "agent_capsule.gateway_claim.v1",
            gateway_claim_sha256: "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            destination_count: 1,
            observed_data_classes: ["account_notes", "email"],
            manifest_configured: enterpriseReady,
            manifest_hash: enterpriseReady ? signedEnterpriseManifestResponse().manifest_hash : null,
            manifest_validation_status: enterpriseReady ? "valid" : "missing",
            manifest_signature_present: enterpriseReady,
            customer_status: customerReportStatus,
            customer_headline: customerReportHeadline
          },
          agent_manifest: enterpriseReady
            ? {
                configured: true,
                manifest_version: 1,
                manifest_hash: signedEnterpriseManifestResponse().manifest_hash,
                validation_status: "valid",
                agent_name: "invoice-agent",
                agent_version: "0.1.0",
                language: "python",
                runtime_version: "3.11.9",
                sdk_version: "0.1.0",
                container_digest: signedEnterpriseManifestResponse().container_digest,
                policy_hash: signedEnterpriseManifestResponse().policy_hash,
                policy_version: 1,
                signature_present: true,
                signature_algorithm: "ed25519",
                signature_key_id: "enterprise-release-key",
                dependency_hash_count: 1,
                prompt_template_hash_count: 1,
                tool_definition_count: 1,
                model_configuration_present: true,
                retrieval_corpus_hash_count: 0,
                memory_baseline_hash_count: 0,
                delegation_chain_hash_count: 0,
                hitl_approval_policy_hash_count: 1,
                sbom_hash_count: 1,
                aibom_hash_count: 1,
                cbom_hash_count: 1,
                slsa_provenance_hash: signedEnterpriseManifestResponse().slsa_provenance_hash,
                slsa_level: signedEnterpriseManifestResponse().slsa_level,
                transparency_log_anchor_count: 1,
                destination_count: 1,
                required_secret_names: ["CRM_API_TOKEN"],
                usage_meter_names: ["reviewed_invoices"]
              }
            : undefined,
          artifacts: [
            {
              kind: "evidence_package",
              relative_path: evidencePath,
              sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              expected_sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              sidecar_sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              sidecar_relative_path: `${evidencePath}.sha256`,
              hash_verified: true
            },
            {
              kind: "policy_patch",
              relative_path: policyPatchPath,
              sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              expected_sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              sidecar_sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              sidecar_relative_path: `${policyPatchPath}.sha256`,
              hash_verified: true
            },
            {
              kind: "customer_report",
              relative_path: customerReportPath,
              sha256: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
              expected_sha256: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
              sidecar_sha256: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
              sidecar_relative_path: `${customerReportPath}.sha256`,
              hash_verified: true
            },
            {
              kind: "trace_claim",
              relative_path: traceClaimPath,
              sha256: "sha256:9999999999999999999999999999999999999999999999999999999999999999",
              expected_sha256: "sha256:9999999999999999999999999999999999999999999999999999999999999999",
              sidecar_sha256: "sha256:9999999999999999999999999999999999999999999999999999999999999999",
              sidecar_relative_path: `${traceClaimPath}.sha256`,
              hash_verified: true
            },
            {
              kind: "gateway_claim",
              relative_path: gatewayClaimPath,
              sha256: "sha256:7777777777777777777777777777777777777777777777777777777777777777",
              expected_sha256: "sha256:7777777777777777777777777777777777777777777777777777777777777777",
              sidecar_sha256: "sha256:7777777777777777777777777777777777777777777777777777777777777777",
              sidecar_relative_path: `${gatewayClaimPath}.sha256`,
              hash_verified: true
            }
          ],
          trace_claim: {
            profile: "agent_capsule.trace_claim.v1",
            claim_type: "agent_capsule.trace_claim",
            claim_version: 1,
            package_id: packageId,
            jwt_relative_path: traceClaimPath,
            jwt_sha256: "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            sidecar_relative_path: `${traceClaimPath}.sha256`,
            payload_sha256: "sha256:8888888888888888888888888888888888888888888888888888888888888888",
            signature_algorithm: "HS256",
            key_id: "local-api-bridge",
            external_trace_certified: false,
            trace_tests_status: "profile-compatible-claim"
          },
          gateway_claim: {
            profile: "agent_capsule.gateway_claim.v1",
            claim_type: "agent_capsule.gateway_claim",
            claim_version: 1,
            package_id: packageId,
            jwt_relative_path: gatewayClaimPath,
            jwt_sha256: "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            sidecar_relative_path: `${gatewayClaimPath}.sha256`,
            payload_sha256: "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            signature_algorithm: "HS256",
            key_id: "local-api-bridge",
            gateway_mode: "software_local_policy_hooks",
            external_cmcp_certified: false,
            cmcp_gateway_attested: false,
            policy_patch_sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          },
          signature: {
            algorithm: "HS256",
            key_id: "local-api-bridge",
            signed_record_sha256: "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            value: "hmac-sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
          }
        },
        artifact: {
          saved: true,
          relative_path: trustRecordPath,
          sha256: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          sidecar_relative_path: `${trustRecordPath}.sha256`,
          verification_status: "verified"
        },
        verification: {
          ok: true,
          verification_status: "verified",
          record_sha256: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          sidecar_sha256: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          signature_verified: true,
          signed_payload_sha256: "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
          sidecar_verified: true,
          package_id: packageId
        }
      },
      [`/evidence-packages/${packageId}/customer-return`]: {
        ok: true,
        package_id: packageId,
        return_type: "agent_capsule.customer_return_package",
        created_at: "2026-06-23T00:12:15Z",
        zip: {
          saved: true,
          relative_path: customerReturnZipPath,
          sha256: "sha256:1212121212121212121212121212121212121212121212121212121212121212",
          sidecar_relative_path: customerReturnZipSidecarPath,
          verification_status: "verified"
        },
        manifest: {
          return_type: "agent_capsule.customer_return_package",
          return_version: 1,
          package_id: packageId,
          send_this_file: customerReturnZipPath,
          send_only: [customerReturnZipPath, customerReturnZipSidecarPath],
          do_not_send: [
            "private review links",
            "review access JWTs or bearer tokens",
            "raw .agent-capsule review-session directories",
            "encrypted payload sidecars",
            "local service logs",
            "private keys or signing secrets"
          ],
          trust_record_sha256: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          verification: {
            all_artifact_hashes_verified: true,
            plaintext_payloads_excluded: true,
            verifier_claim_artifacts_do_not_grant_console_access: true
          }
        },
        artifacts: [
          {
            kind: "evidence_package",
            relative_path: evidencePath,
            sidecar_relative_path: `${evidencePath}.sha256`,
            package_path: `evidence/${packageId}.json`,
            sidecar_package_path: `evidence/${packageId}.json.sha256`,
            sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            sidecar_sha256: "sha256:abababababababababababababababababababababababababababababababab",
            hash_verified: true
          },
          {
            kind: "policy_patch",
            relative_path: policyPatchPath,
            sidecar_relative_path: `${policyPatchPath}.sha256`,
            package_path: `policy_patch/${packageId}.policy-patch.yaml`,
            sidecar_package_path: `policy_patch/${packageId}.policy-patch.yaml.sha256`,
            sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            sidecar_sha256: "sha256:bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc",
            hash_verified: true
          },
          {
            kind: "customer_report",
            relative_path: customerReportPath,
            sidecar_relative_path: `${customerReportPath}.sha256`,
            package_path: `customer_report/${packageId}.customer-report.json`,
            sidecar_package_path: `customer_report/${packageId}.customer-report.json.sha256`,
            sha256: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            sidecar_sha256: "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            hash_verified: true
          },
          {
            kind: "trace_claim",
            relative_path: traceClaimPath,
            sidecar_relative_path: `${traceClaimPath}.sha256`,
            package_path: `trace_claim/${packageId}.trace-claim.jwt`,
            sidecar_package_path: `trace_claim/${packageId}.trace-claim.jwt.sha256`,
            sha256: "sha256:5555555555555555555555555555555555555555555555555555555555555555",
            sidecar_sha256: "sha256:5656565656565656565656565656565656565656565656565656565656565656",
            hash_verified: true
          },
          {
            kind: "gateway_claim",
            relative_path: gatewayClaimPath,
            sidecar_relative_path: `${gatewayClaimPath}.sha256`,
            package_path: `gateway_claim/${packageId}.gateway-claim.jwt`,
            sidecar_package_path: `gateway_claim/${packageId}.gateway-claim.jwt.sha256`,
            sha256: "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            sidecar_sha256: "sha256:6767676767676767676767676767676767676767676767676767676767676767",
            hash_verified: true
          },
          {
            kind: "enterprise_trust_record",
            relative_path: trustRecordPath,
            sidecar_relative_path: `${trustRecordPath}.sha256`,
            package_path: `enterprise_trust_record/${packageId}.enterprise-trust-record.json`,
            sidecar_package_path: `enterprise_trust_record/${packageId}.enterprise-trust-record.json.sha256`,
            sha256: "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            sidecar_sha256: "sha256:3434343434343434343434343434343434343434343434343434343434343434",
            hash_verified: true
          }
        ]
      },
      "/manifests/invoice-agent": manifestResponse,
      "/session/end": { ok: true }
    };
    if (url.pathname === `/runs/${runId}/evidence-package`) {
      evidencePackageRequests += 1;
    }
    const restoredEvidencePayload = {
      ok: true,
      review_session: {
        id: "session-invoice-001",
        trace_dir: `${sessionRoot}/traces`,
        artifact_root: sessionRoot,
        evidence_dir: `${sessionRoot}/evidence`,
        policy_patches_dir: `${sessionRoot}/policy-patches`,
        customer_reports_dir: `${sessionRoot}/customer-reports`,
        trust_records_dir: `${sessionRoot}/trust-records`
      },
      packages: [
        {
          package_id: packageId,
          created_at: "2026-06-23T00:12:15Z",
          run_id: runId,
          trace_id: traceId,
          evidence_package: responses[`/runs/${runId}/evidence-package`],
          verification: responses[`/evidence-packages/${packageId}/verify`],
          customer_report: responses[`/evidence-packages/${packageId}/customer-report`],
          trust_record: responses[`/evidence-packages/${packageId}/trust-record`],
          customer_return: responses[`/evidence-packages/${packageId}/customer-return`]
        }
      ],
      latest: {
        package_id: packageId,
        created_at: "2026-06-23T00:12:15Z",
        run_id: runId,
        trace_id: traceId,
        evidence_package: responses[`/runs/${runId}/evidence-package`],
        verification: responses[`/evidence-packages/${packageId}/verify`],
        customer_report: responses[`/evidence-packages/${packageId}/customer-report`],
        trust_record: responses[`/evidence-packages/${packageId}/trust-record`],
        customer_return: responses[`/evidence-packages/${packageId}/customer-return`]
      }
    };
    const matchedResponse = url.pathname === "/evidence-packages/latest" && restoredEvidence
      ? restoredEvidencePayload
      : responses[url.pathname];
    const response = matchedResponse ?? { ok: false };
    await route.fulfill({
      status: matchedResponse ? 200 : 404,
      contentType: "application/json",
      body: JSON.stringify(response)
    });
  });
  return {
    bridgeUrl,
    token,
    runId,
    traceId,
    packageId,
    sessionRoot,
    evidencePath,
    policyPatchPath,
    customerReportPath,
    trustRecordPath,
    traceClaimPath,
    gatewayClaimPath,
    customerReturnZipPath,
    customerReturnZipSidecarPath,
    ciCommand,
    evidencePackageRequests: () => evidencePackageRequests
  };
}

async function loadConnectedWorkspace(page: import("@playwright/test").Page) {
  const bridge = await routeCustomAgentBridge(page);
  await page.goto(`/?bridge=${encodeURIComponent(bridge.bridgeUrl)}&jwt=${bridge.token}`);
  await expect(page.locator("header").getByText("Review link connected", { exact: true })).toBeVisible();
  return bridge;
}

test("first render starts as an open runtime connection workspace", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveTitle(/TracerYX Review Console/);
  await expect(page.getByRole("heading", { name: "TracerYX Review Console" })).toBeVisible();
  await expect(page.getByLabel("SaaS workspace side panel")).toBeVisible();
  await expect(page.locator(".brand-block").getByText("Agent Capsule evidence workspace", { exact: true })).toBeVisible();
  await expect(page.locator("header").getByText("Private review link required", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Private review link" })).toBeVisible();
  await expect(page.getByLabel("Review link status").getByText("Private review link required", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Open your review workspace." })).toBeVisible();
  await expect(page.locator(".hero-card")).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText(/log in|sign in|create account|continue with/i);
  await expect(page.locator("body")).not.toContainText("Proof");
  await expect(page.getByLabel("Real-agent review checklist")).toContainText("Real model/tool spans with destinations and observed data classes.");
  await expect(page.getByLabel("Real-agent review checklist")).toContainText(
    "Plaintext prompts, documents, model outputs, and tool payloads stay out of the browser."
  );
  await expect(page.getByLabel("Local trust and access status")).toContainText("No review link yet");
  await expect(page.getByLabel("Local trust and access status")).not.toContainText("Evidence");
  await expect(page.getByLabel("Local trust and access status")).not.toContainText("Trust record");
  const signedReviewUrl = page.getByLabel("Open private review link");
  await expect(signedReviewUrl.getByRole("heading", { name: "Open private review link" })).toBeVisible();
  await expect(signedReviewUrl.getByLabel("Private review link")).toBeVisible();
  await expect(signedReviewUrl.getByRole("button", { name: "Open review" })).toBeDisabled();
  await signedReviewUrl.getByLabel("Private review link").fill("http://127.0.0.1:3022/?bridge=http%3A%2F%2F127.0.0.1%3A3847&jwt=eyJ.test.sig");
  await expect(signedReviewUrl.getByRole("button", { name: "Open review" })).toBeEnabled();
  await expect(signedReviewUrl.getByRole("button", { name: "Prepare review commands" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Private review link" })).not.toContainText("Review command builder");
  await expect(page.getByRole("region", { name: "Private review link" })).not.toContainText("localhost bridge");
  await expect(page.getByRole("region", { name: "Private review link" })).not.toContainText("jwt");
  const productionCommands = page.getByLabel("Production review commands");
  await expect(productionCommands).not.toBeVisible();
  await signedReviewUrl.getByRole("button", { name: "Prepare review commands" }).click();
  await expect(productionCommands).toBeVisible();
  await expect(page.getByRole("region", { name: "Private review link" })).toContainText("Review command builder");
  await expect(productionCommands.getByRole("heading", { name: "Start local review" })).toBeVisible();
  await expect(productionCommands.getByLabel("Company agent checkout")).toBeFocused();
  await expect(productionCommands.getByLabel("Real agent command")).toBeVisible();
  await expect(productionCommands.getByLabel("Reviewer company")).not.toBeVisible();
  await expect(productionCommands.getByLabel("Reviewers CSV")).not.toBeVisible();
  await expect(productionCommands.getByLabel("Advanced send and preflight commands")).not.toBeVisible();
  await expect(productionCommands).toContainText("Set Agent Capsule checkout");
  await expect(productionCommands).toContainText("Set agent repo path");
  await expect(productionCommands).toContainText("Open company agent repo");
  await expect(productionCommands).toContainText("Start local review");
  await expect(productionCommands.getByRole("button", { name: "Copy doctor command" })).not.toBeVisible();
  await expect(productionCommands.getByRole("button", { name: "Copy customer handoff command" })).not.toBeVisible();
  await expect(productionCommands.getByRole("button", { name: "Copy batch command" })).not.toBeVisible();
  await expect(productionCommands).not.toContainText("Run customer pilot doctor");
  await expect(productionCommands).not.toContainText("Create founder/customer packet");
  await expect(productionCommands).not.toContainText("Create 25-30 reviewer batch");
  await expect(productionCommands).not.toContainText("send-customer-pilot-review.sh");
  await expect(productionCommands).not.toContainText("send-customer-pilot-batch.sh");
  await expect(productionCommands).toContainText('export AGENT_CAPSULE_CHECKOUT="$(pwd)"');
  await expect(productionCommands).toContainText("Enter the company agent checkout above.");
  await expect(productionCommands).toContainText("Enter the real agent command above.");
  await expect(productionCommands.getByRole("button", { name: "Copy launch commands", exact: true })).toBeDisabled();
  await expect(productionCommands.getByRole("button", { name: "Copy agent repo path command" })).toBeDisabled();
  await productionCommands.getByLabel("Company agent checkout").fill("/Users/founder/company-agent");
  for (const blockedCommand of ["npm run test", "npm run fake-agent", "python stub_agent.py", "npm run dev"]) {
    await productionCommands.getByLabel("Real agent command").fill(blockedCommand);
    await expect(productionCommands).not.toContainText(`bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- ${blockedCommand}`);
    await expect(productionCommands.getByRole("button", { name: "Copy start command", exact: true })).toBeDisabled();
  }
  await productionCommands.getByLabel("Real agent command").fill("npm run demo");
  await expect(productionCommands).toContainText("Blocked non-customer marker: demo. Use the real production agent command.");
  await expect(productionCommands).not.toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run demo');
  await expect(productionCommands).not.toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-review.sh" --company \'FounderCo\' -- npm run demo');
  await expect(productionCommands).not.toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-batch.sh" --batch batch-1 --reviewers-file "reviewers.csv" -- npm run demo');
  await expect(productionCommands.getByRole("button", { name: "Copy launch commands", exact: true })).toBeDisabled();
  await expect(productionCommands.getByRole("button", { name: "Copy start command", exact: true })).toBeDisabled();
  await productionCommands.getByLabel("Real agent command").fill("npm run agent");
  await expect(productionCommands).toContainText('export COMPANY_AGENT_CHECKOUT="/Users/founder/company-agent"');
  await expect(productionCommands).toContainText('cd "$COMPANY_AGENT_CHECKOUT"');
  await expect(productionCommands).toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent');
  await expect(productionCommands).not.toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- npm run agent');
  await expect(productionCommands).not.toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-review.sh" --company \'FounderCo\' -- npm run agent');
  await expect(productionCommands).not.toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-batch.sh" --batch batch-1 --reviewers-file "reviewers.csv" -- npm run agent');
  await expect(productionCommands).not.toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/preflight-local-review.sh" -- npm run agent');
  await expect(productionCommands.getByRole("button", { name: "Copy launch commands", exact: true })).toBeEnabled();
  await expect(productionCommands.getByRole("button", { name: "Copy start command", exact: true })).toBeEnabled();
  await expect(page.getByText("Send to founder/customer", { exact: true })).not.toBeVisible();
  await expect(page.getByLabel("Founder packet commands")).not.toBeVisible();
  await expect(page.locator("body")).not.toContainText("founder-001");
  await expect(page.locator("body")).not.toContainText(".agent-capsule/founder-feedback");
  await expect(page.getByText("Connection diagnostics", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Local review service URL")).not.toBeVisible();
  await expect(productionCommands).not.toContainText("<your-agent-command>");
  await expect(productionCommands).not.toContainText("path/to/your_agent.py");
  await expect(productionCommands).not.toContainText("bash scripts/start-local-review.sh --example");
  await expect(page.getByRole("button", { name: "Retry connection" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Review link settings" }).first()).toBeVisible();
  await expect(page.getByText("Local workspace: Claims Triage", { exact: true })).not.toBeVisible();
  await expect(page.locator("body")).not.toContainText("Claims Triage");
  await expect(page.locator("body")).not.toContainText("Developer validation only");
  await expect(page.locator("body")).not.toContainText("source-checkout");
  await expect(page.locator("body")).not.toContainText("start-source-checkout-example.sh");
  await expect(page.locator("body")).not.toContainText("/live-agents/");
  await expect(page.locator("body")).not.toContainText("<real-agent-command>");
  await expect(page.getByLabel("Workspace review verdict")).not.toBeVisible();
  await expectNoRawValues(page);
});

test("bridge errors hide raw server response bodies from reviewer UI", async ({ page }) => {
  const bridgeUrl = "http://127.0.0.1:3847";
  await page.route(`${bridgeUrl}/**`, async (route) => {
    await route.fulfill({
      status: 500,
      contentType: "text/plain",
      body: "Traceback: CRM_API_TOKEN=secret-value raw customer payload"
    });
  });

  await page.goto(`/?bridge=${encodeURIComponent(bridgeUrl)}&jwt=${signedEvaluatorToken}`);
  await expect(page.getByLabel("Review link status")).toContainText("Review service returned an error");
  await expect(page.getByLabel("Review link status")).toContainText("Server response body is hidden from the reviewer view.");
  await expect(page.locator("body")).not.toContainText("CRM_API_TOKEN");
  await expect(page.locator("body")).not.toContainText("raw customer payload");
});

test("signed JWT is never sent to a non-loopback bridge URL", async ({ page }) => {
  let externalRequests = 0;
  await page.route("https://example.test/**", async (route) => {
    externalRequests += 1;
    await route.fulfill({ status: 418, body: "external bridge should not be called" });
  });

  await page.goto(`/?bridge=${encodeURIComponent("https://example.test:9443")}&jwt=${signedEvaluatorToken}`);

  await expect(page.locator("header").getByText("Review link blocked", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Review link status").getByText("Review link blocked", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Review link status")).toContainText("Private review links may only connect to the HTTP localhost review service.");
  expect(page.url()).not.toContain("jwt=");
  expect(externalRequests).toBe(0);
  await expectNoRawValues(page);
});

test("connected workspace centers one real executable agent from the bridge", async ({ page }) => {
  const bridge = await loadConnectedWorkspace(page);
  await expect(page.getByRole("heading", { name: "FounderCo: Invoice Agent" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Workspace sections" }).getByRole("button", { name: /Context/ })).toBeVisible();
  await expect(page.getByLabel("Local trust and access status")).toContainText("Plaintext stays local");
  await expect(page.getByLabel("Workspace review verdict")).toBeVisible();
  await expect(page.getByLabel("Workspace review verdict").getByText("Review gate incomplete", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Workspace review verdict").getByRole("button", { name: "Continue: review data flow" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Open Invoice Agent review" })).not.toBeVisible();
  const reviewCountsGate = page.getByLabel("Review evidence requirements");
  await expect(reviewCountsGate).toBeVisible();
  await expect(reviewCountsGate.getByText("Customer review is tied to this real local run.", { exact: true })).toBeVisible();
  await expect(reviewCountsGate.getByText("Private review link", { exact: true })).toBeVisible();
  await expect(reviewCountsGate.getByText("Private session accepted for external_evaluator access.", { exact: true })).toBeVisible();
  await expect(reviewCountsGate.getByText("Agent identity matches", { exact: true })).toBeVisible();
  await expect(reviewCountsGate.getByText("python3 billing_agent.py · run_invoice_agent_001", { exact: true })).toBeVisible();
  await expect(reviewCountsGate.getByText("Same-session trace root", { exact: true })).toBeVisible();
  await expect(reviewCountsGate.getByText(`${bridge.sessionRoot}/traces`, { exact: true })).toBeVisible();
  await expect(reviewCountsGate.getByText("Evidence must come from this session", { exact: true })).toBeVisible();
  await expect(reviewCountsGate.getByText("Generate evidence here, then share only verified customer-safe artifacts or the generated return zip.", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test")).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("Your agent", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("billing_agent.py", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("python3 billing_agent.py", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("session-invoice-001", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText(`${bridge.sessionRoot}/traces`, { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("model_tool_spans + destination_metadata + observed_data_classes", { exact: true })).toBeVisible();
  const manifestProof = page.getByLabel("Build and manifest evidence");
  await expect(manifestProof).toBeVisible();
  await expect(manifestProof.getByRole("heading", { name: "Build evidence not attached" })).toBeVisible();
  await expect(manifestProof.getByText("Required for enterprise release", { exact: true }).first()).toBeVisible();
  await expect(manifestProof.getByText("Manifest not configured", { exact: true })).not.toBeVisible();
  await expect(page.getByRole("group", { name: "Source-checkout test scenarios" })).not.toBeVisible();
  await expect(page.locator(".summary-card").getByText("Loaded runs", { exact: true })).toBeVisible();
  await expect(page.getByText("Captured from this local agent command", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Connected run summary")).toBeVisible();

  const workspaceSections = page.getByRole("navigation", { name: "Workspace sections" });
  for (const step of primarySteps) {
    await expect(workspaceSections.getByRole("button", { name: new RegExp(step) })).toBeVisible();
  }
  await expect(page.getByRole("button", { name: "Run source-checkout scenario" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Run source-checkout suite" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Review run details" })).toBeVisible();
  await expect(page.locator(".step-button-active")).toHaveAttribute("aria-current", "step");
  await expect(page.locator("body")).not.toContainText("Claims Triage");
  await expectNoRawValues(page);
});

test("custom connected agent does not render bundled scenario controls and completes proof", async ({ page }) => {
  const bridge = await routeCustomAgentBridge(page);
  await page.goto(`/?bridge=${encodeURIComponent(bridge.bridgeUrl)}&jwt=${bridge.token}`);
  await expect(page.getByRole("heading", { name: "FounderCo: Invoice Agent" })).toBeVisible();
  await expect(page.locator(".run-id-strip").getByText("run_invoice_agent_001", { exact: true })).toBeVisible();
  await expect(page.locator(".run-id-strip").getByText("run_old_claims_001", { exact: true })).not.toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByRole("heading", { name: "Invoice Agent", exact: true })).toBeVisible();
  const manifestProof = page.getByLabel("Build and manifest evidence");
  await expect(manifestProof.getByRole("heading", { name: "Build evidence not attached" })).toBeVisible();
  await expect(manifestProof.getByText("Required for enterprise release", { exact: true }).first()).toBeVisible();
  await expect(manifestProof.getByText("Required before enterprise release review", { exact: true })).toBeVisible();
  await expect(manifestProof.getByText("Manifest not configured", { exact: true })).not.toBeVisible();
  await expect(manifestProof.getByText("Unavailable", { exact: true }).first()).toBeVisible();
  await expect(manifestProof.getByText("Attach signed manifest before release review", { exact: true })).toBeVisible();
  await expect(manifestProof.getByText("0 destinations", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Connected run summary")).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("billing_agent.py", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("python3 billing_agent.py", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("session-invoice-001", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText(`${bridge.sessionRoot}/traces`, { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("model_tool_spans + destination_metadata + observed_data_classes", { exact: true })).toBeVisible();
  await expect(page.getByText("Captured from this local agent command", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("Captured", { exact: true })).toBeVisible();
  await expect(page.locator(".hero-card")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Review connected run" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Run source-checkout scenario" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Run source-checkout suite" })).not.toBeVisible();
  await expect(page.getByText("Claims Triage", { exact: true })).not.toBeVisible();

  await page.getByLabel("Workspace review verdict").getByRole("button", { name: "Continue: review data flow" }).click();
  await expect(page.getByRole("heading", { name: "Review where data went" })).toBeVisible();
  await expect(page.getByText("Connected run", { exact: true })).toBeVisible();
  const scenarioResult = page.locator(".scenario-result-panel");
  await expect(scenarioResult.getByRole("heading", { name: "Invoice Agent", exact: true })).toBeVisible();
  await expect(page.getByText("This is the connected run captured from your local agent command.", { exact: true })).toBeVisible();
  await expect(scenarioResult.getByText("billing_agent.py", { exact: true })).toBeVisible();
  await expect(scenarioResult.getByText("Outcome", { exact: true })).toBeVisible();
  await expect(scenarioResult.getByText("captured", { exact: true })).toBeVisible();
  await expect(scenarioResult.getByText("Encrypted payloads", { exact: true })).toBeVisible();
  await expect(scenarioResult.getByText("2 payloads", { exact: true })).toBeVisible();
  await expect(scenarioResult).not.toContainText("not run");
  await expect(scenarioResult).not.toContainText("Pending");
  const recommendedPolicy = page.getByLabel("Recommended policy response");
  await expect(recommendedPolicy).toBeVisible();
  await expect(recommendedPolicy.getByText("Recommended", { exact: true })).toBeVisible();
  await expect(recommendedPolicy.getByText("Redact fields", { exact: true })).toBeVisible();
  await expect(page.getByRole("radio", { name: /^Redact fields/ })).toContainText("Recommended");
  await expect(page.getByRole("button", { name: "Continue evidence setup" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Build evidence package" })).not.toBeVisible();
  await page.getByRole("button", { name: "Continue evidence setup" }).click();
  await expect(page.getByText("Policy response confirmation required", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Complete evidence package" })).toBeDisabled();
  const releaseGate = page.getByLabel("Review gate");
  await expect(releaseGate.getByText("Policy control selected", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Confirm the selected policy response before it can count toward the release gate.", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Back" }).click();
  await page.getByRole("button", { name: "Confirm selected policy" }).click();
  await expect(page.getByText("Policy response confirmed", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Build evidence package" }).click();
  await expect(releaseGate.getByRole("heading", { name: "Review gate incomplete" })).toBeVisible();
  await expect(releaseGate.getByText("Single run reviewed", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Run coverage", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Connected real-agent run captured in this session", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Signed build manifest", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Customer review can proceed, but enterprise release evidence requires a signed manifest and build identifier.", { exact: true })).toBeVisible();
  const proofIdentity = page.getByLabel("Evidence identity");
  await expect(proofIdentity).toBeVisible();
  await expect(proofIdentity.getByText("One command, one session, one artifact set", { exact: true })).toBeVisible();
  await expect(proofIdentity.getByText("Invoice Agent", { exact: true })).toBeVisible();
  await expect(proofIdentity.getByText("python3 billing_agent.py", { exact: true })).toBeVisible();
  await expect(proofIdentity.getByText("session-invoice-001", { exact: true })).toBeVisible();
  await expect(proofIdentity.getByText("run_invoice_agent_001", { exact: true })).toBeVisible();
  await expect(proofIdentity.getByText("trc_invoice_agent_001", { exact: true })).toBeVisible();
  await expect(proofIdentity.getByText(`${bridge.sessionRoot}/traces`, { exact: true })).toBeVisible();
  await expect(proofIdentity.getByText(bridge.sessionRoot, { exact: true })).toBeVisible();
  await expect(page.getByText("Source-checkout evidence complete", { exact: true })).not.toBeVisible();
  await page.getByRole("button", { name: "Complete evidence package" }).click();

  const evidencePackage = page.locator(".evidence-package-panel");
  const artifactSummary = evidencePackage.getByLabel("Evidence artifacts");
  await expect(artifactSummary).toBeVisible();
  await expect(page.getByText("Customer-safe evidence zip created. Share this zip and its .sha256 sidecar; do not share private review links, tokens, raw traces, or encrypted sidecars.", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Workspace review verdict").getByRole("heading", { name: "Invoice Agent: customer handoff ready" })).toBeVisible();
  await expect(releaseGate.getByRole("heading", { name: "Customer handoff ready" })).toBeVisible();
  await expect(releaseGate.getByText("Customer-safe return zip and .sha256 sidecar are ready to send for this local customer review. Use Advanced enterprise release evidence for buyer-release manifest, CI, and certification gaps.", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Enterprise trust record signed", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Customer return zip created", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Customer handoff zip, hash, and .sha256 sidecar are ready to send.", { exact: true })).toBeVisible();
  await expect(proofIdentity.getByText(bridge.ciCommand, { exact: true })).toBeVisible();
  const advancedEnterpriseEvidence = page.getByLabel("Advanced enterprise release evidence");
  await expect(advancedEnterpriseEvidence).toBeVisible();
  await expect(advancedEnterpriseEvidence.getByText("Advanced enterprise release evidence", { exact: true })).toBeVisible();
  await expect(advancedEnterpriseEvidence.getByText("Customer-safe return zip exists; buyer and standards evidence can now be inspected.", { exact: true })).toBeVisible();
  const enterpriseChecklist = page.getByLabel("Enterprise release checklist");
  await expect(enterpriseChecklist).not.toBeVisible();
  await advancedEnterpriseEvidence.getByText("Advanced enterprise release evidence", { exact: true }).click();
  await expect(enterpriseChecklist).toBeVisible();
  const enterpriseStatusGrid = enterpriseChecklist.locator(".enterprise-remediation-grid");
  await expect(enterpriseChecklist.getByRole("heading", { name: "Attach build evidence before enterprise release" })).toBeVisible();
  await expect(enterpriseChecklist.getByText("Customer review evidence is ready, but enterprise release still needs signed manifest/build provenance before the buyer packet can pass the strict gate.", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Attach signed manifest", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Create release assets, then rerun the review with AGENT_CAPSULE_MANIFEST set.", { exact: false })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Commit policy and run CI", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Build buyer packet", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Verify buyer packet", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid).not.toContainText("python3 scripts/create-enterprise-pilot-assets.py");
  await expect(enterpriseStatusGrid).not.toContainText("AGENT_CAPSULE_MANIFEST=.agent-capsule/manifests/capsule-manifest.json");
  await expect(enterpriseStatusGrid).not.toContainText(bridge.ciCommand);
  const enterpriseCommands = enterpriseChecklist.getByLabel("Advanced enterprise commands");
  await expect(enterpriseCommands).toBeVisible();
  await expect(enterpriseCommands.getByText("Advanced enterprise commands", { exact: true })).toBeVisible();
  await enterpriseCommands.getByText("Advanced enterprise commands", { exact: true }).click();
  await expect(enterpriseCommands).toContainText("python3 scripts/create-enterprise-pilot-assets.py");
  await expect(enterpriseCommands).toContainText("--container-digest \"$AGENT_CAPSULE_CONTAINER_DIGEST\"");
  await expect(enterpriseCommands).toContainText('--destination "crm_tool:external_tool:crm.example.com:high"');
  await expect(enterpriseCommands).toContainText('--require-approval-data "crm_tool=email,account_notes"');
  await expect(enterpriseCommands).toContainText("--model-provider \"$AGENT_CAPSULE_MODEL_PROVIDER\"");
  await expect(enterpriseCommands).toContainText("--model \"$AGENT_CAPSULE_MODEL\"");
  await expect(enterpriseCommands).toContainText("AGENT_CAPSULE_MANIFEST=.agent-capsule/manifests/capsule-manifest.json bash \"$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh\" -- python3 billing_agent.py");
  await expect(enterpriseCommands.getByText(bridge.ciCommand, { exact: true })).toBeVisible();
  await expect(enterpriseCommands.getByText(`bash scripts/create-enterprise-buyer-packet.sh --trust-record ${bridge.trustRecordPath} --require-enterprise-ready`, { exact: true })).toBeVisible();
  await expect(enterpriseCommands.locator(".enterprise-command-row").filter({ hasText: "Preview command" })).toHaveCount(2);
  await expect(enterpriseCommands.getByText('python3 scripts/verify-enterprise-buyer-packet.py "$ENTERPRISE_BUYER_PACKET_ZIP" --require-public-signature', { exact: true })).toBeVisible();
  await expect(enterpriseChecklist.getByRole("button", { name: "Copy buyer packet command" })).not.toBeVisible();
  await expect(enterpriseStatusGrid.getByText("No external certification claims", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Do not claim third-party AgentTrust acceptance, TRACE certification, cMCP certification, SLSA/SBOM/AIBOM/CBOM certification, transparency anchoring, or hardware attestation unless independent evidence is attached.", { exact: true })).toBeVisible();
  await expect(enterpriseCommands.getByText('AGENT_CAPSULE_EXTERNAL_ASSURANCE=.agent-capsule/external-assurance.json bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py', { exact: true })).toBeVisible();
  const standardsPosture = page.getByLabel("Enterprise standards posture");
  await expect(standardsPosture).toBeVisible();
  await expect(standardsPosture.getByRole("heading", { name: "What this run proves, and what it does not claim" })).toBeVisible();
  await expect(standardsPosture.getByText("Real-agent execution", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("verified", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("Agent Manifest / build evidence", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("missing", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("TRACE-style evidence", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("claim signed", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("cMCP / gateway posture", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("software-local", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("Plaintext and reviewer access", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("controlled", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("Hardware / hosted attestation", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("not claimed", { exact: true })).toBeVisible();
  await expect(artifactSummary.getByText("Customer return zip", { exact: true })).toBeVisible();
  await expect(artifactSummary.getByText("verified", { exact: true })).toBeVisible();
  await expect(artifactSummary.getByText(bridge.customerReturnZipPath, { exact: true })).toBeVisible();
  await expect(artifactSummary).not.toContainText(bridge.evidencePath);
  await expect(artifactSummary).not.toContainText(bridge.policyPatchPath);
  await expect(artifactSummary).not.toContainText(bridge.customerReportPath);
  await expect(artifactSummary).not.toContainText(bridge.trustRecordPath);
  await expect(artifactSummary).not.toContainText(bridge.traceClaimPath);
  await expect(artifactSummary).not.toContainText(bridge.gatewayClaimPath);
  await expect(evidencePackage.getByText("Only the customer return zip is a customer handoff artifact. The other paths are local verification artifacts used to build and verify that zip.", { exact: true })).toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy evidence package path" })).not.toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy policy patch path" })).not.toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy customer report path" })).not.toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy enterprise trust record path" })).not.toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy TRACE claim path" })).not.toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy gateway claim path" })).not.toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy customer return zip path" })).toBeVisible();
  await expect(page.getByText("Evidence package ready; create the customer return zip before handoff.", { exact: true })).not.toBeVisible();
  await expect(page.getByLabel("Customer return zip required")).not.toBeVisible();
  await expect(releaseGate.getByText("Signed build manifest", { exact: true })).not.toBeVisible();
  await expect(releaseGate.getByText("Release CI evidence", { exact: true })).not.toBeVisible();
  await expect(enterpriseChecklist).toBeVisible();
  const customerReturn = page.getByLabel("Customer handoff", { exact: true });
  await expect(customerReturn).toBeVisible();
  await expect(customerReturn.getByRole("heading", { name: "Send these two files" })).toBeVisible();
  await expect(customerReturn.getByText("Give the reviewer exactly the generated customer return zip and its .sha256 sidecar.", { exact: false })).toBeVisible();
  const customerReturnFiles = customerReturn.getByLabel("Customer return files to send");
  await expect(customerReturnFiles.getByText("Customer return zip", { exact: true })).toBeVisible();
  await expect(customerReturnFiles.getByText("SHA-256 sidecar", { exact: true })).toBeVisible();
  await expect(customerReturnFiles.getByText(bridge.customerReturnZipPath, { exact: true })).toBeVisible();
  await expect(customerReturnFiles.getByText(bridge.customerReturnZipSidecarPath, { exact: true })).toBeVisible();
  await expect(customerReturn.getByText("Recorded SHA-256", { exact: true })).toBeVisible();
  await expect(customerReturn.getByText("sha256:1212121212121212121212121212121212121212121212121212121212121212", { exact: true })).toBeVisible();
  const customerReturnManifest = customerReturn.getByLabel("Customer return zip manifest");
  await expect(customerReturnManifest).toBeVisible();
  await expect(customerReturnManifest.getByText("agent_capsule.customer_return_package", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("6 verified artifacts", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("Evidence Package", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("Policy Patch", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("Customer Report", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("Trace Claim", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("Gateway Claim", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("Enterprise Trust Record", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("Verified", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("2 files", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("6 items", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("review access JWTs or bearer tokens", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("raw .agent-capsule review-session directories", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("private keys or signing secrets", { exact: true })).toBeVisible();
  await expect(customerReturnManifest.getByText("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", { exact: true })).toBeVisible();
  await expect(artifactSummary.getByRole("button", { name: "Copy customer return zip path" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Recreate customer return zip" })).toBeVisible();
  const returnDetails = page.getByLabel("Advanced return diagnostics");
  await expect(returnDetails).toBeVisible();
  await expect(returnDetails.getByText("Advanced return diagnostics", { exact: true })).toBeVisible();
  await expect(returnDetails.getByText("Local artifact paths and hashes", { exact: true })).not.toBeVisible();
  await returnDetails.getByText("Advanced return diagnostics", { exact: true }).click();
  await expect(returnDetails.getByText("Local artifact paths and hashes", { exact: true })).toBeVisible();
  await expect(returnDetails.getByText("Only the customer return zip and its `.sha256` sidecar are sendable; do not send these local verification artifacts directly.", { exact: false })).toBeVisible();
  await expect(returnDetails.getByText("Return artifact block", { exact: true })).toBeVisible();
  await expect(returnDetails.getByText("Manual fallback return packaging", { exact: true })).toBeVisible();
  await expect(returnDetails.getByText("Use this command only when a scored feedback packet asks for a completed feedback form plus CUSTOMER_RETURN_ZIP.", { exact: true })).toBeVisible();
  await expect(returnDetails).toContainText('python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py"');
  await expect(returnDetails).toContainText('--feedback-form "$PACKET_DIR/feedback-form.md"');
  await expect(returnDetails).toContainText('export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"');
  await expect(returnDetails).toContainText('--artifact-root "$ARTIFACT_ROOT"');
  await expect(page.getByRole("button", { name: "Copy return artifact block" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy return package command" })).toBeVisible();
  await expect(returnDetails.getByText(bridge.evidencePath, { exact: true })).toBeVisible();
  await expect(returnDetails.getByText(bridge.trustRecordPath, { exact: true })).toBeVisible();
  await expect(returnDetails.getByText(bridge.gatewayClaimPath, { exact: true })).toBeVisible();
  await expect(returnDetails.getByText(bridge.customerReturnZipPath, { exact: true })).toBeVisible();
  await expect(returnDetails.getByRole("button", { name: "Copy Evidence package path" })).not.toBeVisible();
  await expect(returnDetails.getByRole("button", { name: "Copy Enterprise trust record path" })).not.toBeVisible();
  await expect(releaseGate.getByText(bridge.ciCommand, { exact: true })).not.toBeVisible();
  const enterpriseCommandsAfterReturn = enterpriseChecklist.getByLabel("Advanced enterprise commands");
  await expect(enterpriseCommandsAfterReturn).toBeVisible();
  await expect(enterpriseCommandsAfterReturn.getByText(bridge.ciCommand, { exact: true })).toBeVisible();
  await evidencePackage.getByText("Local verification artifacts", { exact: true }).click();
  await expect(evidencePackage.getByText("Local paths only; do not send these files directly. Send the customer return zip and its `.sha256` sidecar.", { exact: true })).toBeVisible();
  await expect(evidencePackage.getByText(`${bridge.evidencePath}.sha256`, { exact: true })).toBeVisible();
  await expect(evidencePackage.getByText(`${bridge.customerReportPath}.sha256`, { exact: true })).toBeVisible();
  await expect(evidencePackage.getByText(`${bridge.trustRecordPath}.sha256`, { exact: true })).toBeVisible();
  await expect(evidencePackage.getByText(`${bridge.traceClaimPath}.sha256`, { exact: true })).toBeVisible();
  await expect(evidencePackage.getByText(`${bridge.gatewayClaimPath}.sha256`, { exact: true })).toBeVisible();
  await expect(evidencePackage.getByText(`${bridge.customerReturnZipPath}.sha256`, { exact: true }).first()).toBeVisible();

  const customerReport = page.getByLabel("Customer report");
  await expect(customerReport.getByRole("heading", { name: "Customer-review proof verified; run the attached CI command before customer release." })).toBeVisible();
  await expect(customerReport.locator(".customer-report-header").getByText("invoice-agent · run_invoice_agent_001 · trc_invoice_agent_001", { exact: true })).toBeVisible();
  await expect(customerReport.getByText("Real instrumented agent run", { exact: true })).toBeVisible();
  await expect(customerReport.getByText("Release CI evidence", { exact: true })).toBeVisible();
  await expect(customerReport.getByText(bridge.policyPatchPath, { exact: true })).toBeVisible();
  await expect(customerReport.getByText(bridge.ciCommand, { exact: true })).toBeVisible();
  await expect(page.getByText("Claims Triage", { exact: true })).not.toBeVisible();
  await expect(page.getByText("source-checkout", { exact: false })).not.toBeVisible();
  await expect(page.locator("body")).not.toContainText("<your-agent-command>");
  await expect(page.locator("body")).not.toContainText("your-agent-command");
  await expectNoRawValues(page);
});

test("signed manifest path reaches enterprise release-ready evidence", async ({ page }) => {
  const bridge = await routeCustomAgentBridge(
    page,
    "http://127.0.0.1:39296",
    signedEvaluatorToken,
    {},
    true
  );
  await page.goto(`/?bridge=${encodeURIComponent(bridge.bridgeUrl)}&jwt=${bridge.token}`);
  await expect(page.getByRole("heading", { name: "FounderCo: Invoice Agent" })).toBeVisible();
  const manifestProof = page.getByLabel("Build and manifest evidence");
  await expect(manifestProof.getByRole("heading", { name: "Manifest metadata loaded" })).toBeVisible();
  await expect(manifestProof.getByText("Signed", { exact: true })).toBeVisible();
  await expect(manifestProof.getByText("Valid", { exact: true })).toBeVisible();
  await expect(manifestProof.getByText("ed25519 · enterprise-release-key", { exact: true })).toBeVisible();

  await page.getByLabel("Workspace review verdict").getByRole("button", { name: "Continue: review data flow" }).click();
  await expect(page.getByRole("heading", { name: "Review where data went" })).toBeVisible();
  await page.getByRole("button", { name: "Confirm selected policy" }).click();
  await expect(page.getByRole("button", { name: "Build evidence package" })).toBeVisible();
  await page.getByRole("button", { name: "Build evidence package" }).click();
  await page.getByRole("button", { name: "Complete evidence package" }).click();

  const releaseGate = page.getByLabel("Review gate");
  await expect(page.getByText("Customer-safe evidence zip created. Share this zip and its .sha256 sidecar; do not share private review links, tokens, raw traces, or encrypted sidecars.", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Workspace review verdict").getByRole("heading", { name: "Invoice Agent: enterprise evidence ready for buyer verification" })).toBeVisible();
  await expect(releaseGate.getByRole("heading", { name: "Enterprise evidence ready for buyer verification" })).toBeVisible();
  await expect(releaseGate.getByText("Real-agent execution, committed policy evidence, verified artifacts, signed trust record, customer-safe report, and return zip are all in place.", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Customer return zip created", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Customer handoff zip, hash, and .sha256 sidecar are ready to send.", { exact: true })).toBeVisible();

  const advancedEnterpriseEvidence = page.getByLabel("Advanced enterprise release evidence");
  await expect(advancedEnterpriseEvidence).toBeVisible();
  await expect(advancedEnterpriseEvidence.getByText("Customer-safe return zip exists; buyer and standards evidence can now be inspected.", { exact: true })).toBeVisible();
  const enterpriseChecklist = page.getByLabel("Enterprise release checklist");
  await expect(enterpriseChecklist).not.toBeVisible();
  await expect(releaseGate.getByText("Signed build manifest", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Manifest hash, policy hash, runtime, container digest, declared destinations, and signature are bound to this review.", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Release CI evidence", { exact: true })).toBeVisible();
  await expect(releaseGate.getByText("Committed policy and CI evidence are attached to this package.", { exact: true })).toBeVisible();

  await expect(advancedEnterpriseEvidence.getByText("Customer-safe return zip exists; buyer and standards evidence can now be inspected.", { exact: true })).toBeVisible();
  await expect(enterpriseChecklist).not.toBeVisible();
  await advancedEnterpriseEvidence.getByText("Advanced enterprise release evidence", { exact: true }).click();
  await expect(enterpriseChecklist).toBeVisible();
  const enterpriseStatusGrid = enterpriseChecklist.locator(".enterprise-remediation-grid");
  await expect(enterpriseChecklist.getByRole("heading", { name: "Enterprise evidence ready for buyer verification" })).toBeVisible();
  await expect(enterpriseChecklist.getByText("The manifest-bound build evidence, committed policy evidence, signed trust record, customer-safe report, and customer return zip are ready to package and verify.", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Attach signed manifest", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Manifest hash, policy hash, runtime, container digest, declared destinations, and signature are attached.", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Build buyer packet", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Verify buyer packet", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("Recipient verifies the generated enterprise buyer zip with public-signature enforcement; share the zip and its .sha256 sidecar only.", { exact: true })).toBeVisible();
  await expect(enterpriseStatusGrid).not.toContainText(`bash scripts/create-enterprise-buyer-packet.sh --trust-record ${bridge.trustRecordPath} --require-enterprise-ready`);
  const enterpriseCommands = enterpriseChecklist.getByLabel("Advanced enterprise commands");
  await expect(enterpriseCommands).toBeVisible();
  await enterpriseCommands.getByText("Advanced enterprise commands", { exact: true }).click();
  await expect(enterpriseCommands.getByText(`bash scripts/create-enterprise-buyer-packet.sh --trust-record ${bridge.trustRecordPath} --require-enterprise-ready`, { exact: true })).toBeVisible();
  await expect(enterpriseCommands.getByRole("button", { name: "Copy buyer packet command" })).toBeVisible();
  await expect(enterpriseCommands.getByRole("button", { name: "Copy buyer packet verification command" })).toBeVisible();
  await expect(enterpriseStatusGrid.getByText("No external certification claims", { exact: true })).toBeVisible();

  const standardsPosture = page.getByLabel("Enterprise standards posture");
  await expect(standardsPosture.getByText("Agent Manifest / build evidence", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("bound", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("Signed manifest hash, policy hash, runtime, and build identifiers are attached.", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("TRACE-style evidence", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("claim signed", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("cMCP / gateway posture", { exact: true })).toBeVisible();
  await expect(standardsPosture.getByText("software-local", { exact: true })).toBeVisible();

  const customerReport = page.getByLabel("Customer report");
  await expect(customerReport.getByRole("heading", { name: "Enterprise release proof verified; signed manifest, CI, and trust record are bound." })).toBeVisible();
  await expect(customerReport.getByText("Release CI evidence is bound to the package.", { exact: true })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("Claims Triage");
  await expect(page.locator("body")).not.toContainText("<your-agent-command>");
  await expectNoRawValues(page);
});

test("signed review reload restores saved evidence without regenerating artifacts", async ({ page }) => {
  const bridge = await routeCustomAgentBridge(
    page,
    "http://127.0.0.1:39298",
    signedEvaluatorToken,
    {},
    false,
    true
  );
  await page.goto(`/?bridge=${encodeURIComponent(bridge.bridgeUrl)}&jwt=${bridge.token}`);
  await expect(page.getByRole("heading", { name: "FounderCo: Invoice Agent" })).toBeVisible();
  await expect(page.getByLabel("Workspace review verdict").getByRole("heading", { name: "Invoice Agent: customer handoff ready" })).toBeVisible();
  await expect(page.getByLabel("Local trust and access status")).toContainText("Evidence");
  await expect(page.getByLabel("Local trust and access status")).toContainText("Trust record");

  await page.getByRole("navigation", { name: "Workspace sections" }).getByRole("button", { name: "Evidence" }).click();
  const evidencePackage = page.locator(".evidence-package-panel");
  await expect(evidencePackage.getByText("Restored the verified customer-safe evidence zip for this private review session.", { exact: true })).toBeVisible();
  await expect(evidencePackage.getByText(bridge.packageId, { exact: true })).toBeVisible();
  await expect(evidencePackage).toContainText(bridge.evidencePath);
  await expect(evidencePackage).toContainText(bridge.customerReportPath);
  await expect(evidencePackage).toContainText(bridge.trustRecordPath);
  await expect(evidencePackage).toContainText(bridge.customerReturnZipPath);
  await expect(page.getByRole("button", { name: "Recreate customer return zip" })).toBeVisible();
  await expect(page.getByLabel("Customer handoff", { exact: true }).getByRole("heading", { name: "Send these two files" })).toBeVisible();
  expect(bridge.evidencePackageRequests()).toBe(0);
  await expectNoRawValues(page);
});

test("legacy raw token query params are scrubbed and never used for bridge auth", async ({ page }) => {
  const bridgeUrl = "http://127.0.0.1:39297";
  const rawToken = "raw-session-token";
  const authHeaders: string[] = [];
  await page.route(`${bridgeUrl}/**`, async (route) => {
    authHeaders.push(route.request().headers().authorization ?? "");
    await route.fulfill({
      status: 401,
      contentType: "application/json",
      body: JSON.stringify({ ok: false, error: "unauthorized" })
    });
  });

  await page.goto(`/?bridge=${encodeURIComponent(bridgeUrl)}&session=${rawToken}&token=legacy-token`);
  await expect(page.locator("header").getByText("Private review link required", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Review link status")).toContainText("base console URL cannot verify evaluator access");
  await expect.poll(() => page.url()).not.toContain("session=");
  await expect.poll(() => page.url()).not.toContain("token=");
  expect(authHeaders).toEqual([]);
  expect(authHeaders).not.toContain(`Bearer ${rawToken}`);
  expect(authHeaders).not.toContain("Bearer legacy-token");
  await expect(page.getByLabel("Local trust and access status")).toContainText("No review link yet");
  await expectNoRawValues(page);
});

test("claims-named local run is not treated as bundled without bridge capability", async ({ page }) => {
  const bridgeUrl = "http://127.0.0.1:39293";
  const token = signedEvaluatorTokenWithoutCompany;
  const runId = "run_customer_claims_001";
  await page.route(`${bridgeUrl}/**`, async (route) => {
    expect(route.request().headers().authorization).toBe(`Bearer ${token}`);
    const url = new URL(route.request().url());
    expect(url.pathname.startsWith("/live-agents/")).toBe(false);
    const responses: Record<string, unknown> = {
      "/session": verifiedSessionResponse({ company: null }),
      "/runs": {
        ok: true,
        runs: [{
          run_id: runId,
          trace_id: "trc_customer_claims_001",
          agent_name: "claims-triage",
          status: "ok",
          span_count: 2,
          created_at: "2026-06-23T00:11:00Z",
          agent_under_test: {
            execution_mode: "real_agent",
            evaluation_path: "customer_real_agent",
            language: "python",
            source_file: "company/claims_triage.py",
            entrypoint: "run_customer_claims_triage",
            instrumentation: ["Capsule.wrap_model_client", "Capsule.wrap_tool"],
            scenario_id: "customer-real-agent"
          },
          execution_capabilities: {
            browser_run_scenarios: false,
            scenario_suite: false,
            source: "local_trace_store"
          }
        }]
      },
      [`/runs/${runId}/timeline`]: {
        ...safeTrace,
        source_trace_id: "trc_customer_claims_001"
      },
      [`/runs/${runId}/privacy-map`]: {
        ...privacyMap,
        trace_id: "trc_customer_claims_001",
        run_id: runId
      },
      [`/runs/${runId}/replay`]: replayComparison,
      "/manifests/claims-triage": manifest,
      "/session/end": { ok: true }
    };
    const response = responses[url.pathname] ?? { ok: false };
    await route.fulfill({
      status: response === responses[url.pathname] ? 200 : 404,
      contentType: "application/json",
      body: JSON.stringify(response)
    });
  });

  await page.goto(`/?bridge=${encodeURIComponent(bridgeUrl)}&jwt=${token}`);
  await expect(page.getByRole("heading", { name: "Signed review session: Claims Triage" })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("Your agent", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Real agent under test").getByText("Recorded by the local review command", { exact: true })).toBeVisible();
  await expect(page.getByRole("group", { name: "Source-checkout test scenarios" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Run source-checkout scenario" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Run source-checkout suite" })).not.toBeVisible();
  await expect(page.getByLabel("Workspace review verdict").getByRole("button", { name: "Continue: review data flow" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Review connected run" })).not.toBeVisible();
  await expectNoRawValues(page);
});

test("guided workflow moves through agent, data sharing, and evidence steps", async ({ page }) => {
  const bridge = await loadConnectedWorkspace(page);
  await page.getByRole("button", { name: "Review run details" }).click();
  await expect(page.getByRole("heading", { name: "Agent context" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Invoice Agent Needs review" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Invoice Agent Needs review" })).toHaveAttribute("aria-pressed", "true");

  await page.getByLabel("Workspace review verdict").getByRole("button", { name: "Continue: review data flow" }).click();
  await expect(page.getByRole("heading", { name: "Review where data went" })).toBeVisible();
  await expect(page.getByLabel("Data flow diagram")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Proposed: redact observed sensitive fields before destination egress." })).toBeVisible();
  await expect(page.getByRole("radiogroup", { name: "Policy response options" })).toBeVisible();
  await expect(page.getByLabel("Recommended policy response").getByText("Redact fields", { exact: true })).toBeVisible();
  await page.getByRole("radio", { name: /^Require human approval/ }).click();
  await expect(page.getByRole("radio", { name: /^Require human approval/ })).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("heading", { name: "Human approval is required before the destination receives observed data." })).toBeVisible();
  await expect(page.getByText("CI command will check that the approval control is recorded.", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Confirm selected policy" }).click();
  await expect(page.getByText("Policy response confirmed", { exact: true })).toBeVisible();
  const evidenceDetails = page.getByLabel("Safe metadata and execution details");
  await expect(evidenceDetails.getByText("Evidence details", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Review summary")).not.toBeVisible();
  await evidenceDetails.getByText("Evidence details", { exact: true }).click();
  await expect(page.getByLabel("Review summary")).toBeVisible();
  await expect(page.getByRole("region", { name: "Execution timeline" })).toBeVisible();
  await expect(page.getByLabel("Safe evidence inventory")).toBeVisible();
  await expect(page.getByLabel("Safe execution timeline")).toBeVisible();
  await expect(page.getByLabel("Destination findings")).toBeVisible();
  await expect(page.getByText("classify-claim", { exact: true })).toBeVisible();
  await expect(page.getByText("api.crm.example", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Build evidence package" }).click();
  await expect(page.getByRole("heading", { name: "Build evidence without private data" })).toBeVisible();
  await expect(page.getByText("Safe trace", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Evidence package" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Require human approval" })).toBeVisible();
  await expect(page.getByText("Package pending", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Prepare safe trace" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Complete evidence package" })).toBeVisible();
  await page.locator(".manual-artifact-actions summary").click();
  await page.getByRole("button", { name: "Generate evidence package" }).click();
  const evidencePackage = page.locator(".evidence-package-panel");
  const artifactSummary = evidencePackage.getByLabel("Evidence artifacts");
  await expect(artifactSummary).toBeVisible();
  await expect(artifactSummary.getByText("Customer return zip", { exact: true })).toBeVisible();
  await expect(artifactSummary.getByText("pending", { exact: true })).toBeVisible();
  await expect(artifactSummary).not.toContainText(`${bridge.packageId}.json`);
  await expect(artifactSummary).not.toContainText(bridge.evidencePath);
  await expect(evidencePackage.getByText("Local verification artifacts", { exact: true })).toBeVisible();
  await expect(evidencePackage.getByText("Only the customer return zip is a customer handoff artifact. The other paths are local verification artifacts used to build and verify that zip.", { exact: true })).toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy evidence package path" })).not.toBeVisible();
  await expect(evidencePackage.getByRole("button", { name: "Copy customer return zip path" })).not.toBeVisible();
  const localOperatorArtifacts = evidencePackage.getByLabel("Local verification artifacts");
  await localOperatorArtifacts.getByText("Local verification artifacts", { exact: true }).click();
  await expect(localOperatorArtifacts.getByText(bridge.evidencePath, { exact: true })).toBeVisible();
  await localOperatorArtifacts.getByText("Local verification artifacts", { exact: true }).click();
  await expectProofArtifactsFit(page);
  await expectNoRawValues(page);
});

test("primary labels stay plain and old dense navigation is removed", async ({ page }) => {
  await loadConnectedWorkspace(page);
  const workspaceSections = page.getByRole("navigation", { name: "Workspace sections" });
  await expect(workspaceSections).toBeVisible();
  await expect(workspaceSections.getByRole("button", { name: /Context/ })).toBeVisible();
  await expect(workspaceSections.getByRole("button", { name: /Runs/ })).toBeVisible();
  await expect(workspaceSections.getByRole("button", { name: /Data flow/ })).toBeVisible();
  await expect(workspaceSections.getByRole("button", { name: /Evidence/ })).toBeVisible();
  const bodyText = await page.locator("body").innerText();
  expect(bodyText).not.toContain("Run timeline");
  expect(bodyText).not.toContain("Privacy map");
  expect(bodyText).not.toContain("Release evidence");
});

test("real-agent CTA opens the data-flow review", async ({ page }) => {
  await loadConnectedWorkspace(page);
  await page.getByLabel("Workspace review verdict").getByRole("button", { name: "Continue: review data flow" }).click();
  await expect(page.getByRole("heading", { name: "Review where data went" })).toBeVisible();
  await expect(page.getByLabel("Workspace review verdict")).toContainText("Invoice Agent");
  await expect(page.getByText("billing_agent.py", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Data flow diagram").getByRole("heading", { name: "Invoice Agent", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Proposed: redact observed sensitive fields before destination egress." })).toBeVisible();
  await expect(page.locator("body")).not.toContainText("source-checkout");
  await expectNoRawValues(page);
});

test("local API bridge response renders through evaluation token", async ({ page }) => {
  const bridgeUrl = "http://127.0.0.1:39291";
  await routeCustomAgentBridge(page, bridgeUrl, signedEvaluatorToken);

  await page.goto(`/?bridge=${encodeURIComponent(bridgeUrl)}&jwt=${signedEvaluatorToken}`);
  await expect(page.locator("header").getByText("Review link connected", { exact: true })).toBeVisible();
  await expect(page.locator(".run-id-strip").getByText("run_invoice_agent_001", { exact: true })).toBeVisible();
  const currentUrl = new URL(page.url());
  expect(currentUrl.searchParams.get("bridge")).toBe(bridgeUrl);
  expect(currentUrl.searchParams.get("token")).toBeNull();
  expect(currentUrl.searchParams.get("jwt")).toBeNull();
  expect(currentUrl.searchParams.get("session")).toBeNull();
  const storedToken = await page.evaluate(() =>
    window.sessionStorage.getItem("agent-capsule-console-session-token")
  );
  expect(storedToken).toBe(signedEvaluatorToken);
  await expect(page.getByText("Claims Triage", { exact: true })).not.toBeVisible();
  await expect(page.locator("body")).not.toContainText("source-checkout");
  await expectNoRawValues(page);
});

test("scrubbed private review link reloads with the stored JWT", async ({ page }) => {
  const bridgeUrl = "http://127.0.0.1:39291";
  await routeCustomAgentBridge(page, bridgeUrl, signedEvaluatorToken);

  await page.goto(`/?bridge=${encodeURIComponent(bridgeUrl)}&jwt=${signedEvaluatorToken}`);
  await expect(page.locator("header").getByText("Review link connected", { exact: true })).toBeVisible();
  expect(page.url()).not.toContain("jwt=");

  await page.reload();

  await expect(page.locator("header").getByText("Review link connected", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "FounderCo: Invoice Agent" })).toBeVisible();
  expect(page.url()).not.toContain("jwt=");
  await expectNoRawValues(page);
});

test("local API bridge auth failures render as diagnostics, not workspace data", async ({ page }) => {
  const bridgeUrl = "http://127.0.0.1:39293";
  await page.route(`${bridgeUrl}/**`, async (route) => {
    await route.fulfill({
      status: 401,
      contentType: "application/json",
      body: JSON.stringify({ ok: false, error: "unauthorized" })
    });
  });

  await page.goto(`/?bridge=${encodeURIComponent(bridgeUrl)}&jwt=${signedEvaluatorToken}`);
  const status = page.getByLabel("Review link status");
  await expect(status.getByText("Review link rejected the evaluation token", { exact: true })).toBeVisible();
  await expect(status.getByText("Open the private review link", { exact: false })).toBeVisible();
  await expect(page.getByText("Local workspace: Claims Triage", { exact: true })).not.toBeVisible();
  await expectNoRawValues(page);
});

test("production console blocks bundled source-checkout bridge runs", async ({ page }) => {
  const bridgeUrl = "http://127.0.0.1:39292";
  let liveRunCalled = false;
  let suiteCalled = false;
  let evidencePackageCalled = false;
  let verificationCalled = false;
  let customerReportCalled = false;

  await page.route(`${bridgeUrl}/**`, async (route) => {
    expect(route.request().headers().authorization).toBe(`Bearer ${signedEvaluatorToken}`);
    const url = new URL(route.request().url());
    const runId = "run_failed_model_001";
    const responses: Record<string, unknown> = {
      "/session": verifiedSessionResponse(),
      "/runs": {
        ok: true,
        runs: [{
          run_id: runId,
          trace_id: "trc_failed_model_001",
          agent_name: "claims-triage",
          status: "error",
          span_count: 2,
          created_at: "2026-06-23T00:00:00Z",
          agent_under_test: {
            execution_mode: "source_checkout_example",
            evaluation_path: "source_checkout_validation",
            language: "python",
            source_file: "examples/claims-triage-python/claims_triage.py",
            entrypoint: "run_claims_triage",
            instrumentation: ["Capsule.wrap_model_client", "Capsule.wrap_tool"],
            scenario_id: "sensitive-crm-egress"
          },
          execution_capabilities: {
            browser_run_scenarios: true,
            scenario_suite: true,
            source: "bundled_claims_triage"
          }
        }]
      },
      [`/runs/${runId}/timeline`]: safeTrace,
      [`/runs/${runId}/privacy-map`]: privacyMap,
      [`/runs/${runId}/replay`]: replayComparison,
      "/manifests/claims-triage": manifest,
      "/session/end": { ok: true }
    };
    if (url.pathname === "/live-agents/claims-triage/run") {
      liveRunCalled = true;
      expect(route.request().method()).toBe("POST");
      const body = route.request().postDataJSON();
      expect(body.scenario_id).toBe("sensitive-crm-egress");
    }
    if (url.pathname === "/live-agents/claims-triage/scenario-suite") {
      suiteCalled = true;
      expect(route.request().method()).toBe("POST");
    }
    if (url.pathname.endsWith("/evidence-package")) {
      evidencePackageCalled = true;
      expect(route.request().method()).toBe("POST");
    }
    if (url.pathname.includes("/verify")) {
      verificationCalled = true;
      expect(route.request().method()).toBe("GET");
    }
    if (url.pathname.includes("/customer-report")) {
      customerReportCalled = true;
      expect(route.request().method()).toBe("GET");
    }
    const response = responses[url.pathname] ?? { ok: false };
    await route.fulfill({
      status: response === responses[url.pathname] ? 200 : 404,
      contentType: "application/json",
      body: JSON.stringify(response)
    });
  });

  await page.goto(`/?bridge=${encodeURIComponent(bridgeUrl)}&jwt=${signedEvaluatorToken}`);
  await expect(page.getByRole("region", { name: "Production review requires a real agent run" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "This run cannot create client evidence." })).toBeVisible();
  await expect(page.getByText("Start a fresh local review from the customer agent application.", { exact: false })).toBeVisible();
  await expect(page.getByText("Review evidence unavailable", { exact: true })).toBeVisible();
  await expect(page.getByText("Operator diagnostics", { exact: true })).toBeVisible();
  await expect(page.getByText("/traces", { exact: false })).not.toBeVisible();
  const productionCommands = page.getByLabel("Required production commands");
  await expect(productionCommands).not.toBeVisible();
  await page.locator(".runtime-empty-panel .runtime-advanced-details").getByText("Prepare review link", { exact: true }).click();
  await expect(productionCommands).toBeVisible();
  await expect(productionCommands.getByRole("heading", { name: "Start local review" })).toBeVisible();
  await expect(productionCommands).toContainText("Enter the company agent checkout above.");
  await expect(productionCommands).toContainText("Enter the real agent command above.");
  await expect(productionCommands.getByRole("button", { name: "Copy doctor command" })).not.toBeVisible();
  await expect(productionCommands.getByLabel("Advanced send and preflight commands")).not.toBeVisible();
  await expect(productionCommands).not.toContainText("Run customer pilot doctor");
  await expect(productionCommands).not.toContainText("Enter the reviewer company above.");
  await expect(productionCommands).not.toContainText("send-customer-pilot-batch.sh");
  await expect(productionCommands).not.toContainText('bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent');
  await expect(productionCommands).not.toContainText("send-customer-pilot-review.sh");
  await expect(productionCommands.getByRole("button", { name: "Copy launch commands", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Run source-checkout suite" })).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Run source-checkout scenario" })).not.toBeVisible();
  expect(liveRunCalled).toBe(false);
  expect(suiteCalled).toBe(false);
  expect(evidencePackageCalled).toBe(false);
  expect(verificationCalled).toBe(false);
  expect(customerReportCalled).toBe(false);
  await expectNoRawValues(page);
});

test("production console blocks any non-customer-real-agent run from proof", async ({ page }) => {
  const bridgeUrl = "http://127.0.0.1:39297";
  let evidencePackageCalled = false;

  await page.route(`${bridgeUrl}/**`, async (route) => {
    expect(route.request().headers().authorization).toBe(`Bearer ${signedEvaluatorToken}`);
    const url = new URL(route.request().url());
    const runId = "run_internal_validation_001";
    const responses: Record<string, unknown> = {
      "/session": verifiedSessionResponse(),
      "/runs": {
        ok: true,
        runs: [{
          run_id: runId,
          trace_id: "trc_internal_validation_001",
          agent_name: "invoice-agent",
          status: "ok",
          span_count: 2,
          created_at: "2026-06-23T00:00:00Z",
          agent_under_test: {
            execution_mode: "validation_run",
            evaluation_path: "internal_validation",
            language: "python",
            source_file: "tools/internal_validation_runner.py",
            entrypoint: "run_validation",
            instrumentation: ["Capsule.wrap_model_client"],
            scenario_id: "internal-validation"
          },
          execution_capabilities: {
            browser_run_scenarios: false,
            scenario_suite: false,
            source: "internal_validation"
          }
        }]
      },
      [`/runs/${runId}/timeline`]: safeTrace,
      [`/runs/${runId}/privacy-map`]: privacyMap,
      [`/runs/${runId}/replay`]: replayComparison,
      "/manifests/invoice-agent": manifest,
      "/session/end": { ok: true }
    };
    if (url.pathname.endsWith("/evidence-package")) {
      evidencePackageCalled = true;
    }
    const response = responses[url.pathname] ?? { ok: false };
    await route.fulfill({
      status: response === responses[url.pathname] ? 200 : 404,
      contentType: "application/json",
      body: JSON.stringify(response)
    });
  });

  await page.goto(`/?bridge=${encodeURIComponent(bridgeUrl)}&jwt=${signedEvaluatorToken}`);
  await expect(page.getByRole("region", { name: "Production review requires a real agent run" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "This run cannot create client evidence." })).toBeVisible();
  await expect(page.getByText("Start a fresh local review from the customer agent application.", { exact: false })).toBeVisible();
  await expect(page.getByLabel("Workspace review verdict")).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Complete evidence package" })).not.toBeVisible();
  expect(evidencePackageCalled).toBe(false);
  await expectNoRawValues(page);
});

test("runtime settings are available but not part of the primary workflow", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Review link settings" }).first()).toBeVisible();
  await page.getByRole("button", { name: "Review link settings" }).first().click();
  const settingsPanel = page.locator(".settings-panel");
  await expect(settingsPanel.getByRole("heading", { name: "Connection settings" })).toBeVisible();
  await expect(settingsPanel.getByText("Review link", { exact: true })).toBeVisible();
  await expect(settingsPanel.getByText("Not connected", { exact: true })).toBeVisible();
  await expect(page.getByText("Review JWT", { exact: true })).not.toBeVisible();
  await expect(page.getByLabel("Toggle local payload reveal")).not.toBeVisible();
  await expect(page.getByRole("button", { name: "Confirm local reveal" })).not.toBeVisible();
  await expectNoRawValues(page);
});

test("responsive layout avoids horizontal page overflow", async ({ page }) => {
  await page.goto("/");
  await loadConnectedWorkspace(page);
  await page.getByRole("button", { name: "Review run details" }).click();
  await page.getByLabel("Workspace review verdict").getByRole("button", { name: "Continue: review data flow" }).click();
  const metrics = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth
  }));
  expect(metrics.scrollWidth).toBeLessThanOrEqual(metrics.clientWidth + 2);
});

test("mobile connected workflow preserves trust and verdict context", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await loadConnectedWorkspace(page);

  const mobileLayout = await page.evaluate(() => {
    const stepNav = document.querySelector<HTMLElement>(".step-nav");
    const stagePanel = document.querySelector<HTMLElement>(".stage-panel");
    const guideCard = document.querySelector<HTMLElement>(".guide-card");
    const talkTrack = document.querySelector<HTMLElement>(".talk-track");
    const trustDetail = document.querySelector<HTMLElement>(".trust-item small");
    const trustStrip = document.querySelector<HTMLElement>(".trust-strip");
    const verdictSummary = document.querySelector<HTMLElement>(".workspace-verdict-main p");
    const verdictFacts = document.querySelector<HTMLElement>(".workspace-verdict-facts");
    const stepHelper = document.querySelector<HTMLElement>(".step-helper");

    return {
      stepColumns: stepNav ? getComputedStyle(stepNav).gridTemplateColumns.split(" ").length : 0,
      guideCardDisplay: guideCard ? getComputedStyle(guideCard).display : "",
      talkTrackDisplay: talkTrack ? getComputedStyle(talkTrack).display : "",
      trustDetailDisplay: trustDetail ? getComputedStyle(trustDetail).display : "",
      trustColumns: trustStrip ? getComputedStyle(trustStrip).gridTemplateColumns.split(" ").length : 0,
      verdictSummaryDisplay: verdictSummary ? getComputedStyle(verdictSummary).display : "",
      verdictFactsDisplay: verdictFacts ? getComputedStyle(verdictFacts).display : "",
      stepHelperDisplay: stepHelper ? getComputedStyle(stepHelper).display : "",
      stageTop: stagePanel ? stagePanel.getBoundingClientRect().top : 9999,
      viewportHeight: window.innerHeight,
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth
    };
  });

  expect(mobileLayout.stepColumns).toBe(4);
  expect(mobileLayout.guideCardDisplay).toBe("none");
  expect(mobileLayout.talkTrackDisplay).toBe("none");
  expect(mobileLayout.trustDetailDisplay).not.toBe("none");
  expect(mobileLayout.trustColumns).toBe(2);
  expect(mobileLayout.verdictSummaryDisplay).not.toBe("none");
  expect(mobileLayout.verdictFactsDisplay).not.toBe("none");
  expect(mobileLayout.stepHelperDisplay).not.toBe("none");
  expect(mobileLayout.scrollWidth).toBeLessThanOrEqual(mobileLayout.clientWidth + 2);
});
