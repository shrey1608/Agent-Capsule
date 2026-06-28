import type { ManifestInspection, PrivacyMap, ReplayComparison, RunSummary, SafeTrace } from "@/lib/types";

const DEFAULT_SIGNATURE_ALGORITHM = "unknown";

export type ConsoleSnapshot = {
  runs: RunSummary[];
  safeTrace: SafeTrace;
  privacyMap: PrivacyMap;
  replayComparison: ReplayComparison;
  manifest: ManifestInspection;
  source: "empty" | "local-api";
  bridgeStatus: BridgeStatus;
  session: BridgeSessionContext;
  latestEvidence?: EvidenceRestoreSummary | null;
};

export type BridgeStatus = {
  state: "not_configured" | "connected" | "no_runs" | "auth_failed" | "bridge_offline" | "not_found" | "server_error" | "invalid_bridge_url";
  title: string;
  message: string;
  detail?: string;
};

export type BridgeSessionContext = {
  ok?: boolean;
  authenticated: boolean;
  auth_scheme: string;
  jwt_verified: boolean;
  jwt_session_bound?: boolean;
  jwt_session_binding_verified?: boolean;
  raw_session_token_allowed?: boolean;
  customer_proof_allowed: boolean;
  diagnostic_mode?: boolean;
  role?: string | null;
  subject?: string | null;
  company?: string | null;
  issuer?: string | null;
  audience?: string | null;
  issued_at?: string | null;
  expires_at?: string | null;
  jwt_id?: string | null;
  bridge_scope?: string;
  payload_policy?: string;
  review_session?: ReviewSessionContext;
};

export type LiveAgentRunResult = {
  ok: boolean;
  message: string;
  run: {
    run_id: string;
    trace_id: string;
    agent: { name?: string; version?: string };
    mode?: string;
    created_at?: string;
    span_count?: number;
    destinations?: unknown[];
  };
  safe_trace: SafeTrace;
  privacy_map: PrivacyMap;
  test_scenario?: {
    id: string;
    name: string;
    description: string;
    expected_result: string;
    data_classes: string[];
    destination_id: string;
  };
  agent_under_test?: {
    execution_mode: string;
    evaluation_path?: string;
    language: string;
    source_file: string;
    entrypoint: string;
    instrumentation: string[];
    scenario_id: string;
  };
  test_result?: {
    status: string;
    summary: string;
    expected_result: string;
    safe_payloads_only: boolean;
    encrypted_payloads: number;
  };
  proof: {
    safe_trace_ready: boolean;
    encrypted_payloads: number;
    redaction_markers: string[];
    policy_findings: number;
  };
  next_actions: string[];
};

export type ScenarioSuiteResult = {
  scenario_id: string;
  scenario_name: string;
  expected_result: string;
  data_classes: string[];
  destination_id: string;
  status: string;
  summary: string;
  run_id: string;
  trace_id: string;
  finding_count: number;
  encrypted_payloads: number;
  safe_payloads_only: boolean;
};

export type ScenarioSuiteRunResult = {
  ok: boolean;
  suite_id: string;
  agent_id: string;
  agent_name: string;
  created_at: string;
  overall_status: string;
  scenario_count: number;
  total_findings: number;
  safe_payloads_only: boolean;
  results: ScenarioSuiteResult[];
  next_action: string;
};

export type OpenedSuiteRunResult = {
  run: RunSummary;
  safe_trace: SafeTrace;
  privacy_map: PrivacyMap;
  replay_comparison: ReplayComparison;
};

export type EvidencePackageResult = {
  ok: boolean;
  evidence_package_version: number;
  package_id: string;
  created_at: string;
  review_session?: ReviewSessionContext;
  download_filename: string;
  run: {
    run_id: string;
    trace_id: string;
    agent?: { name?: string; version?: string };
  };
  selected_policy_response: {
    action: string;
    title: string;
    outcome: string;
    ci_status: string;
    patch_preview: string[];
  };
  ci_gate: {
    status: string;
    summary: string;
    observed_high_risk_findings?: number;
    controlled_high_risk_findings?: number;
    open_high_risk_findings: number;
    real_agent_execution?: boolean;
    requires_real_agent_run?: boolean;
    requires_policy_commit: boolean;
    policy_patch_verified?: boolean;
    policy_patch_path?: string;
    policy_patch_sha256?: string;
    ci_command?: string;
    blocks_plaintext_payloads: boolean;
  };
  policy_patch?: PolicyPatchArtifact;
  coverage?: EvidenceCoverage;
  agent_under_test?: AgentUnderTest;
  redaction_attestation: {
    contains_plaintext_payloads: boolean;
    safe_trace_profile?: string;
    redaction_markers: string[];
    content_hash_count: number;
  };
  artifact?: {
    saved: boolean;
    path?: string;
    relative_path?: string;
    sha256?: string;
    sidecar_relative_path?: string;
    verification_status?: string;
  };
  contents: {
    safe_trace: SafeTrace;
    privacy_map: PrivacyMap;
  };
};

export type PolicyPatchArtifact = {
  patch_version: number;
  selected_action: string;
  destination_count: number;
  blocked_destinations: string[];
  ci_command?: string;
  proposed_patch?: Record<string, unknown>;
  review_notes?: string[];
  artifact?: {
    saved: boolean;
    path?: string;
    relative_path?: string;
    sha256?: string;
    sidecar_relative_path?: string;
    verification_status?: string;
  };
};

export type EvidencePackageVerificationResult = {
  ok: boolean;
  package_id: string;
  checked_at: string;
  verification_status: string;
  sha256: string;
  expected_sha256: string;
  artifact: {
    path?: string;
    relative_path: string;
    sidecar_path?: string;
    sidecar_relative_path: string;
  };
};

export type CustomerVerificationReport = {
  ok: boolean;
  report_version: number;
  package_id: string;
  generated_at: string;
  title: string;
  review_session?: ReviewSessionContext;
  verification: {
    status: string;
    sha256: string;
    sidecar: string;
  };
  customer_summary: {
    headline: string;
    audience: string;
    status: string;
  };
  run: {
    run_id?: string;
    trace_id?: string;
    agent_name?: string;
    agent_version?: string;
    mode?: string;
    span_count?: number;
  };
  policy_response: {
    action: string;
    title: string;
    outcome: string;
    ci_status: string;
    patch_preview: string[];
  };
  agent_under_test?: AgentUnderTest;
  ci_gate: {
    status: string;
    summary: string;
    observed_high_risk_findings?: number;
    controlled_high_risk_findings?: number;
    open_high_risk_findings: number;
    real_agent_execution?: boolean;
    requires_real_agent_run?: boolean;
    requires_policy_commit: boolean;
    policy_patch_verified?: boolean;
    policy_patch_path?: string;
    policy_patch_sha256?: string;
    ci_command?: string;
    blocks_plaintext_payloads: boolean;
  };
  policy_patch?: PolicyPatchArtifact;
  coverage?: EvidenceCoverage;
  scorecard: {
    score: number;
    status: string;
    summary: string;
    checks: Array<{
      id: string;
      label: string;
      status: "pass" | "review" | "fail" | string;
      detail: string;
    }>;
  };
  privacy_summary: {
    destination_count: number;
    finding_count: number;
    observed_high_risk_findings?: number;
    controlled_high_risk_findings?: number;
    open_high_risk_findings?: number;
    redaction_marker_count: number;
    content_hash_count: number;
    plaintext_payloads_included: boolean;
  };
  controls: string[];
  destinations: Array<{
    id: string;
    domain: string | null;
    egress_risk: string;
    declared_in_policy: boolean;
    observed_data_classes: string[];
    findings: string[];
    actions?: string[];
  }>;
  artifact?: {
    saved: boolean;
    path?: string;
    relative_path?: string;
    sha256?: string;
    sidecar_relative_path?: string;
    verification_status?: string;
  };
};

export type ReviewSessionContext = {
  id?: string | null;
  trace_dir?: string;
  artifact_root?: string;
  evidence_dir?: string;
  policy_patches_dir?: string;
  customer_reports_dir?: string;
  trust_records_dir?: string;
};

export type EnterpriseTrustRecordResult = {
  ok: boolean;
  package_id: string;
  trust_record: {
    record_type: string;
    record_version: number;
    created_at: string;
    issuer: string;
    package_id: string;
    review_session?: ReviewSessionContext;
    subject: {
      agent_name?: string;
      agent_version?: string;
      run_id?: string;
      trace_id?: string;
      execution_mode?: string;
      evaluation_path?: string;
      entrypoint?: string;
      source_file?: string;
      instrumentation?: string[];
    };
    assurance: {
      profile: string;
      profile_status: string;
      raw_payloads_excluded: boolean;
      tee_attestation_included: boolean;
      software_only_founder_review: boolean;
    };
    claims: {
      real_agent_execution: boolean;
      plaintext_payloads_included: boolean;
      safe_metadata_only: boolean;
      policy_patch_verified: boolean;
      ci_command?: string;
      coverage_scope?: string;
      manifest_configured?: boolean;
      manifest_hash?: string | null;
      manifest_validation_status?: string;
      manifest_signature_present?: boolean;
      trace_claim_profile?: string;
      trace_claim_sha256?: string;
      gateway_claim_profile?: string;
      gateway_claim_sha256?: string;
      destination_count: number;
      observed_data_classes: string[];
      customer_status?: string;
      customer_headline?: string;
    };
    agent_manifest?: {
      configured: boolean;
      manifest_version?: number;
      manifest_hash?: string | null;
      validation_status?: string;
      agent_name?: string | null;
      agent_version?: string | null;
      language?: string | null;
      runtime_version?: string | null;
      sdk_version?: string | null;
      container_digest?: string | null;
      policy_hash?: string | null;
      policy_version?: number | null;
      signature_present?: boolean;
      signature_algorithm?: string | null;
      signature_key_id?: string | null;
      dependency_hash_count?: number;
      prompt_template_hash_count?: number;
      tool_definition_count?: number;
      model_configuration_present?: boolean;
      retrieval_corpus_hash_count?: number;
      memory_baseline_hash_count?: number;
      delegation_chain_hash_count?: number;
      hitl_approval_policy_hash_count?: number;
      sbom_hash_count?: number;
      aibom_hash_count?: number;
      cbom_hash_count?: number;
      slsa_provenance_hash?: string | null;
      slsa_level?: number | null;
      transparency_log_anchor_count?: number;
      destination_count?: number;
      required_secret_names?: string[];
      usage_meter_names?: string[];
    };
    artifacts: Array<{
      kind: string;
      relative_path: string;
      sha256: string;
      expected_sha256?: string;
      sidecar_sha256?: string | null;
      sidecar_relative_path?: string | null;
      hash_verified: boolean;
    }>;
    trace_claim?: {
      profile: string;
      claim_type: string;
      claim_version: number;
      package_id?: string;
      jwt_relative_path?: string;
      jwt_sha256?: string;
      sidecar_relative_path?: string;
      payload_sha256?: string;
      signature_algorithm?: string;
      key_id?: string;
      external_trace_certified?: boolean;
      trace_tests_status?: string;
    };
    gateway_claim?: {
      profile: string;
      claim_type: string;
      claim_version: number;
      package_id?: string;
      jwt_relative_path?: string;
      jwt_sha256?: string;
      sidecar_relative_path?: string;
      payload_sha256?: string;
      signature_algorithm?: string;
      key_id?: string;
      gateway_mode?: string;
      external_cmcp_certified?: boolean;
      cmcp_gateway_attested?: boolean;
      policy_patch_sha256?: string;
      decision_audit_chain_profile?: string;
      decision_chain_root_sha256?: string;
      decision_chain_tip_sha256?: string;
      decision_count?: number;
    };
    signature: {
      algorithm: string;
      key_id: string;
      signed_record_sha256: string;
      value: string;
    };
  };
  artifact: {
    saved: boolean;
    relative_path: string;
    sha256: string;
    sidecar_relative_path: string;
    verification_status: string;
  };
  verification: {
    ok: boolean;
    verification_status: string;
    record_sha256: string;
    sidecar_sha256?: string | null;
    signature_verified: boolean;
    signed_payload_sha256: string;
    sidecar_verified: boolean;
    package_id: string;
  };
};

export type CustomerReturnPackageResult = {
  ok: boolean;
  package_id: string;
  return_type: "agent_capsule.customer_return_package";
  created_at: string;
  zip: {
    saved: boolean;
    relative_path: string;
    sha256: string;
    sidecar_relative_path: string;
    verification_status: string;
  };
  manifest: {
    return_type: string;
    return_version: number;
    created_at?: string;
    package_id: string;
    send_this_file: string;
    send_only: string[];
    do_not_send: string[];
    trust_record_sha256?: string;
    verification?: {
      all_artifact_hashes_verified?: boolean;
      plaintext_payloads_excluded?: boolean;
      verifier_claim_artifacts_do_not_grant_console_access?: boolean;
    };
  };
  artifacts: Array<{
    kind: string;
    relative_path: string;
    sidecar_relative_path: string;
    package_path: string;
    sidecar_package_path: string;
    sha256: string;
    sidecar_sha256: string;
    hash_verified: boolean;
  }>;
};

export type EvidenceRestoreSummary = {
  package_id: string;
  created_at?: string | null;
  run_id?: string | null;
  trace_id?: string | null;
  evidence_package: EvidencePackageResult;
  verification?: EvidencePackageVerificationResult | null;
  customer_report?: CustomerVerificationReport | null;
  trust_record?: EnterpriseTrustRecordResult | null;
  customer_return?: CustomerReturnPackageResult | null;
};

export type LatestEvidenceResponse = {
  ok: boolean;
  review_session?: ReviewSessionContext;
  packages: EvidenceRestoreSummary[];
  latest?: EvidenceRestoreSummary | null;
};

export class LocalApiBridgeClient {
  private readonly baseUrl: string | null;
  private readonly bridgeUrlError: string | null;

  constructor(
    baseUrl: string | null,
    private readonly sessionToken: string
  ) {
    const normalized = normalizeLoopbackBridgeUrl(baseUrl);
    this.baseUrl = normalized.baseUrl;
    this.bridgeUrlError = normalized.error;
  }

  async loadSnapshot(): Promise<ConsoleSnapshot> {
    if (this.bridgeUrlError) {
      return emptySnapshot({
        state: "invalid_bridge_url",
        title: "Review link blocked",
        message: "Private review links may only connect to the HTTP localhost review service.",
        detail: this.bridgeUrlError
      });
    }

    if (!this.baseUrl) {
      return emptySnapshot({
        state: "not_configured",
        title: "Runtime not connected",
        message: "Start the real-agent review with `bash scripts/start-local-review.sh --` plus the real agent command, then reopen the signed console URL."
      });
    }

    try {
      const session = normalizeBridgeSession(await this.fetchJson<Partial<BridgeSessionContext>>("/session"));
      const apiRuns = normalizeRuns(await this.fetchJson<RunsResponse>("/runs"));
      const runId = apiRuns[0]?.run_id;
      if (!runId) {
        return emptySnapshot({
          state: "no_runs",
          title: "Bridge connected with no runs",
          message: "Run an instrumented agent command, then refresh this console.",
          detail: "The bridge answered, but the trace store did not contain any run metadata."
        }, session);
      }
      const manifestId = encodeURIComponent(apiRuns[0]?.agent_name || runId);
      const [apiTrace, apiPrivacyMap, apiReplay, apiManifest, latestEvidence] = await Promise.all([
        this.fetchJson<SafeTrace>(`/runs/${runId}/timeline`),
        this.fetchJson<PrivacyMap>(`/runs/${runId}/privacy-map`),
        this.fetchJson<ReplayResponse>(`/runs/${runId}/replay`, {
          method: "POST",
          body: { mode: "structural" }
        }).then(normalizeReplay),
        this.fetchJson<Partial<ManifestInspection>>(`/manifests/${manifestId}`)
          .then(normalizeManifest)
          .catch(() => unavailableManifest(apiRuns[0]?.agent_name || "manifest-unavailable")),
        session.customer_proof_allowed
          ? this.fetchJson<LatestEvidenceResponse>("/evidence-packages/latest")
            .then((response) => response.latest ?? null)
            .catch(() => null)
          : Promise.resolve(null)
      ]);
      return {
        runs: apiRuns,
        safeTrace: apiTrace,
        privacyMap: apiPrivacyMap,
        replayComparison: apiReplay,
        manifest: apiManifest,
        source: "local-api",
        bridgeStatus: bridgeStatusFromSession(session),
        session,
        latestEvidence
      };
    } catch (error) {
      return emptySnapshot(bridgeStatusFromError(error));
    }
  }

  async endSession(): Promise<void> {
    if (!this.baseUrl) {
      return;
    }
    try {
      await this.fetchJson<{ ok: boolean }>("/session/end", { method: "POST", keepalive: true });
    } catch {
      // The bridge may already be gone when the browser tab is closing.
    }
  }

  async runLiveAgent(agentId: string, scenarioId: string): Promise<LiveAgentRunResult | null> {
    if (!this.baseUrl) {
      return null;
    }
    return this.fetchJson<LiveAgentRunResult>(`/live-agents/${agentId}/run`, {
      method: "POST",
      body: {
        scenario_id: scenarioId
      }
    });
  }

  async runScenarioSuite(agentId: string): Promise<ScenarioSuiteRunResult | null> {
    if (!this.baseUrl) {
      return null;
    }
    return this.fetchJson<ScenarioSuiteRunResult>(`/live-agents/${agentId}/scenario-suite`, {
      method: "POST",
      body: {}
    });
  }

  async loadRunEvidence(runId: string): Promise<OpenedSuiteRunResult | null> {
    if (!this.baseUrl) {
      return null;
    }
    const [run, safeTrace, privacyMap, replayComparison] = await Promise.all([
      this.fetchJson<Partial<RunSummary> & { agent?: { name?: string }; span_count?: number }>(`/runs/${runId}`),
      this.fetchJson<SafeTrace>(`/runs/${runId}/timeline`),
      this.fetchJson<PrivacyMap>(`/runs/${runId}/privacy-map`),
      this.fetchJson<ReplayResponse>(`/runs/${runId}/replay`, {
        method: "POST",
        body: { mode: "structural" }
      }).then(normalizeReplay)
    ]);
    return {
      run: normalizeRunDetail(run, runId),
      safe_trace: safeTrace,
      privacy_map: privacyMap,
      replay_comparison: replayComparison
    };
  }

  async createEvidencePackage(
    runId: string,
    policyResponse: Record<string, unknown>,
    coverage?: EvidenceCoverage
  ): Promise<EvidencePackageResult | null> {
    if (!this.baseUrl) {
      return null;
    }
    return this.fetchJson<EvidencePackageResult>(`/runs/${runId}/evidence-package`, {
      method: "POST",
      body: {
        policy_response: policyResponse,
        coverage
      }
    });
  }

  async verifyEvidencePackage(packageId: string): Promise<EvidencePackageVerificationResult | null> {
    if (!this.baseUrl) {
      return null;
    }
    return this.fetchJson<EvidencePackageVerificationResult>(`/evidence-packages/${packageId}/verify`);
  }

  async getCustomerVerificationReport(packageId: string): Promise<CustomerVerificationReport | null> {
    if (!this.baseUrl) {
      return null;
    }
    return this.fetchJson<CustomerVerificationReport>(`/evidence-packages/${packageId}/customer-report`);
  }

  async getEnterpriseTrustRecord(packageId: string): Promise<EnterpriseTrustRecordResult | null> {
    if (!this.baseUrl) {
      return null;
    }
    return this.fetchJson<EnterpriseTrustRecordResult>(`/evidence-packages/${packageId}/trust-record`);
  }

  async createCustomerReturnPackage(packageId: string): Promise<CustomerReturnPackageResult | null> {
    if (!this.baseUrl) {
      return null;
    }
    return this.fetchJson<CustomerReturnPackageResult>(`/evidence-packages/${packageId}/customer-return`, {
      method: "POST",
      body: {}
    });
  }

  private async fetchJson<T>(path: string, options: RequestOptions = {}): Promise<T> {
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, {
        method: options.method ?? "GET",
        headers: {
          Authorization: `Bearer ${this.sessionToken}`,
          ...(options.body ? { "Content-Type": "application/json" } : {})
        },
        cache: "no-store",
        keepalive: options.keepalive,
        body: options.body ? JSON.stringify(options.body) : undefined
      });
    } catch (error) {
      throw new LocalApiRequestError(path, 0, safeErrorMessage(error));
    }
    if (!response.ok) {
      throw new LocalApiRequestError(path, response.status, await response.text().catch(() => ""));
    }
    return (await response.json()) as T;
  }
}

export class LocalApiRequestError extends Error {
  constructor(
    readonly path: string,
    readonly status: number,
    detail: string
  ) {
    void detail;
    const message = status === 0
      ? `Local API request failed at ${path}: network connection failed`
      : `Local API request failed (${status}) at ${path}`;
    super(message);
  }
}

type RequestOptions = {
  method?: "GET" | "POST";
  body?: Record<string, unknown>;
  keepalive?: boolean;
};

export function normalizeLoopbackBridgeUrl(value: string | null | undefined): {
  baseUrl: string | null;
  error: string | null;
} {
  const raw = (value ?? "").trim();
  if (!raw) {
    return { baseUrl: null, error: null };
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { baseUrl: null, error: "Review link service URL is not a valid absolute URL." };
  }

  const loopbackHosts = new Set(["127.0.0.1", "localhost", "[::1]"]);
  if (parsed.protocol !== "http:") {
    return { baseUrl: null, error: "Review link service URL must use http:// on loopback." };
  }
  if (!loopbackHosts.has(parsed.hostname)) {
    return { baseUrl: null, error: "Review link service URL host must be 127.0.0.1, localhost, or [::1]." };
  }
  if (!parsed.port) {
    return { baseUrl: null, error: "Review link service URL must include the localhost port." };
  }
  if (parsed.username || parsed.password) {
    return { baseUrl: null, error: "Review link service URL must not include credentials." };
  }

  return { baseUrl: parsed.origin, error: null };
}

export type EvidenceCoverage = {
  scope: "single_run" | "scenario_suite" | string;
  scenario_suite_reviewed: boolean;
  suite_id?: string | null;
  scenario_count: number;
  total_findings: number;
  safe_payloads_only: boolean;
};

export type AgentUnderTest = {
  execution_mode: string;
  evaluation_path?: string;
  language?: string;
  source_file?: string;
  entrypoint?: string;
  instrumentation?: string[];
  scenario_id?: string;
};

type RunsResponse = RunSummary[] | { ok?: boolean; runs?: RunSummary[] };

type ReplayResponse = ReplayComparison | {
  source_trace_id?: string;
  workflow?: { span_count?: number };
  spans?: unknown[];
};

function normalizeRuns(response: RunsResponse): RunSummary[] {
  const values = Array.isArray(response) ? response : response.runs ?? [];
  return values.map((run) => ({
    ...run,
    status: run.status ?? "ok"
  }));
}

function normalizeRunDetail(
  response: Partial<RunSummary> & { agent?: { name?: string }; span_count?: number },
  runId: string
): RunSummary {
  return {
    run_id: response.run_id ?? runId,
    trace_id: response.trace_id ?? "local-trace",
    agent_name: response.agent_name ?? response.agent?.name ?? "agent",
    status: response.status ?? "prepared",
    span_count: response.span_count ?? 0,
    created_at: response.created_at ?? new Date().toISOString(),
    agent_under_test: response.agent_under_test,
    execution_capabilities: response.execution_capabilities
  };
}

function normalizeReplay(response: ReplayResponse): ReplayComparison {
  if ("comparison_version" in response) {
    return response;
  }
  return {
    comparison_version: 1,
    source_trace_id: response.source_trace_id ?? "local-trace",
    candidate_replay_source_trace_id: response.source_trace_id ?? "local-trace",
    status: "prepared",
    summary: {
      difference_count: 0,
      span_count: response.workflow?.span_count ?? response.spans?.length ?? 0
    },
    differences: []
  };
}

function normalizeManifest(response: Partial<ManifestInspection>): ManifestInspection {
  const configured = Boolean(
    response.configured ||
    (response.manifest_version !== undefined && response.manifest_version > 0) ||
    response.signature?.present ||
    (response.manifest_hash && response.manifest_hash !== "unavailable")
  );
  return {
    configured,
    manifest_version: response.manifest_version ?? 0,
    manifest_hash: response.manifest_hash ?? "unavailable",
    validation_status: response.validation_status ?? (configured ? "unknown" : "missing"),
    validation_errors: response.validation_errors ?? [],
    agent_name: response.agent_name ?? "unknown-agent",
    agent_version: response.agent_version ?? "unknown",
    language: response.language ?? "unknown",
    runtime_version: response.runtime_version ?? "unknown",
    sdk_version: response.sdk_version ?? "unknown",
    container_digest: response.container_digest ?? "unavailable",
    dependency_hashes: response.dependency_hashes ?? {},
    prompt_template_hashes: response.prompt_template_hashes ?? {},
    tool_definitions: response.tool_definitions ?? [],
    model_configuration: response.model_configuration ?? {},
    retrieval_corpus_hashes: response.retrieval_corpus_hashes ?? {},
    memory_baseline_hashes: response.memory_baseline_hashes ?? {},
    delegation_chain_hashes: response.delegation_chain_hashes ?? {},
    hitl_approval_policy_hashes: response.hitl_approval_policy_hashes ?? {},
    sbom_hashes: response.sbom_hashes ?? {},
    aibom_hashes: response.aibom_hashes ?? {},
    cbom_hashes: response.cbom_hashes ?? {},
    slsa_provenance_hash: response.slsa_provenance_hash ?? null,
    slsa_level: response.slsa_level ?? null,
    transparency_log_anchors: response.transparency_log_anchors ?? {},
    policy_hash: response.policy_hash ?? "unavailable",
    policy_version: response.policy_version ?? 0,
    network_destinations: response.network_destinations ?? [],
    required_secrets: response.required_secrets ?? [],
    usage_meters: response.usage_meters ?? [],
    signature: {
      algorithm: response.signature?.algorithm ?? DEFAULT_SIGNATURE_ALGORITHM,
      key_id: response.signature?.key_id ?? "unavailable",
      present: Boolean(response.signature?.present)
    }
  };
}

function unavailableManifest(agentName: string): ManifestInspection {
  return {
    configured: false,
    manifest_version: 0,
    manifest_hash: "unavailable",
    validation_status: "missing",
    validation_errors: [],
    agent_name: agentName,
    agent_version: "unknown",
    language: "unknown",
    runtime_version: "unknown",
    sdk_version: "unknown",
    container_digest: "unavailable",
    dependency_hashes: {},
    prompt_template_hashes: {},
    tool_definitions: [],
    model_configuration: {},
    retrieval_corpus_hashes: {},
    memory_baseline_hashes: {},
    delegation_chain_hashes: {},
    hitl_approval_policy_hashes: {},
    sbom_hashes: {},
    aibom_hashes: {},
    cbom_hashes: {},
    slsa_provenance_hash: null,
    slsa_level: null,
    transparency_log_anchors: {},
    policy_hash: "unavailable",
    policy_version: 0,
    network_destinations: [],
    required_secrets: [],
    usage_meters: [],
    signature: {
      algorithm: DEFAULT_SIGNATURE_ALGORITHM,
      key_id: "unavailable",
      present: false
    }
  };
}

export function emptySnapshot(status?: BridgeStatus, session?: BridgeSessionContext): ConsoleSnapshot {
  const createdAt = new Date().toISOString();
  return {
    runs: [],
    safeTrace: {
      safe_trace_version: 1,
      source_trace_id: "not-connected",
      created_at: createdAt,
      created_by: "agent-capsule-console",
      redaction_profile: "safe_metadata",
      workflow_graph: {
        nodes: [],
        edges: []
      },
      spans: [],
      component_versions: {},
      policy_decisions: [],
      content_hashes: [],
      redaction_markers: [],
      diagnostic_summary: {
        status: "not_connected",
        failure_span_id: null,
        summary: "Connect through `bash scripts/start-local-review.sh --` to review safe trace metadata from a real local run."
      }
    },
    privacyMap: {
      trace_id: "not-connected",
      run_id: "not-connected",
      policy_version: 0,
      destinations: [],
      findings: [],
      policy_suggestions: []
    },
    replayComparison: {
      comparison_version: 1,
      source_trace_id: "not-connected",
      candidate_replay_source_trace_id: "not-connected",
      status: "not_connected",
      summary: {
        difference_count: 0,
        span_count: 0
      },
      differences: []
    },
    manifest: unavailableManifest("not-connected"),
    source: "empty",
    bridgeStatus: status ?? {
      state: "not_configured",
      title: "Runtime not connected",
      message: "Connect through `bash scripts/start-local-review.sh --` to review safe trace metadata from a real local run."
    },
    session: session ?? unverifiedBridgeSession(),
    latestEvidence: null
  };
}

function unverifiedBridgeSession(): BridgeSessionContext {
  return {
    authenticated: false,
    auth_scheme: "none",
    jwt_verified: false,
    jwt_session_bound: false,
    jwt_session_binding_verified: false,
    raw_session_token_allowed: false,
    customer_proof_allowed: false,
    diagnostic_mode: false,
    bridge_scope: "localhost-only",
    payload_policy: "safe_metadata_only"
  };
}

function normalizeBridgeSession(response: Partial<BridgeSessionContext>): BridgeSessionContext {
  return {
    authenticated: Boolean(response.authenticated),
    auth_scheme: typeof response.auth_scheme === "string" ? response.auth_scheme : "unknown",
    jwt_verified: Boolean(response.jwt_verified),
    jwt_session_bound: Boolean(response.jwt_session_bound),
    jwt_session_binding_verified: Boolean(response.jwt_session_binding_verified),
    raw_session_token_allowed: Boolean(response.raw_session_token_allowed),
    customer_proof_allowed: Boolean(response.customer_proof_allowed),
    diagnostic_mode: Boolean(response.diagnostic_mode),
    role: stringOrNull(response.role),
    subject: stringOrNull(response.subject),
    company: stringOrNull(response.company),
    issuer: stringOrNull(response.issuer),
    audience: stringOrNull(response.audience),
    issued_at: stringOrNull(response.issued_at),
    expires_at: stringOrNull(response.expires_at),
    jwt_id: stringOrNull(response.jwt_id),
    bridge_scope: typeof response.bridge_scope === "string" ? response.bridge_scope : "localhost-only",
    payload_policy: typeof response.payload_policy === "string" ? response.payload_policy : "safe_metadata_only",
    review_session: response.review_session
  };
}

function stringOrNull(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function bridgeStatusFromSession(session: BridgeSessionContext): BridgeStatus {
  if (session.customer_proof_allowed) {
    return {
      state: "connected",
      title: "Review link connected",
      message: "Safe run metadata loaded from the private local review session."
    };
  }
  if (session.authenticated) {
    return {
      state: "connected",
      title: "Diagnostic review link connected",
      message: "Safe run metadata loaded, but customer proof actions are disabled for this session.",
      detail: `${session.auth_scheme} is accepted for local diagnostics only. Reopen the private review link before sharing customer proof.`
    };
  }
  return {
    state: "auth_failed",
    title: "Review link rejected the evaluation token",
    message: "Open the private review link from the packet, or rerun the real-agent review command."
  };
}

function bridgeStatusFromError(error: unknown): BridgeStatus {
  if (error instanceof LocalApiRequestError) {
    const diagnosticDetail = `Local diagnostics: ${error.path} returned ${error.status || "no response"}. Server response body is hidden from the reviewer view.`;
    if (error.status === 401 || error.status === 403) {
      return {
        state: "auth_failed",
        title: "Review link rejected the evaluation token",
        message: "Open the private review link from the packet, or rerun the real-agent review command.",
        detail: diagnosticDetail
      };
    }
    if (error.status === 404) {
      return {
        state: "not_found",
        title: "Review service route was not found",
        message: "The console reached the local review service, but the expected route is missing.",
        detail: diagnosticDetail
      };
    }
    if (error.status === 0) {
      return {
        state: "bridge_offline",
        title: "Review service is offline or blocked",
        message: "Rerun the populated real-agent review command, then reopen the private review link.",
        detail: diagnosticDetail
      };
    }
    return {
      state: "server_error",
      title: "Review service returned an error",
      message: "The local review service answered but could not load the selected evidence.",
      detail: diagnosticDetail
    };
  }
  return {
    state: "server_error",
    title: "Console could not load runtime evidence",
    message: "Run the instrumented agent through `bash scripts/start-local-review.sh --`, then refresh the signed console URL.",
    detail: "Local diagnostics: unexpected console-side runtime evidence load failure. Raw error text is hidden from the reviewer view."
  };
}

function safeErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
