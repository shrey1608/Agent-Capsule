import type {
  BridgeStatus,
  CustomerReturnPackageResult,
  CustomerVerificationReport,
  EnterpriseTrustRecordResult,
  ScenarioSuiteResult
} from "@/lib/api-client";

export type StepId = "overview" | "agents" | "flow" | "proof";
export type AgentStatus = "Ready" | "Needs review" | "Blocked";
export type AgentRisk = "Low" | "Medium" | "High" | "Critical";

export type AgentRecord = {
  id: string;
  name: string;
  work: string;
  owner: string;
  language: string;
  status: AgentStatus;
  risk: AgentRisk;
  runsToday: number;
  findings: number;
  policyAction: string;
  destination: string;
  dataClasses: string[];
  sourceFile?: string;
  entrypoint?: string;
  instrumentation?: string[];
  canRunScenarioSuite?: boolean;
  isBundledExample?: boolean;
};

export type LiveTestScenario = {
  id: string;
  title: string;
  body: string;
  expectedResult: string;
  dataClasses: string[];
};

export type LiveRunStatus = {
  state: "idle" | "running" | "ready" | "error";
  message: string;
  agentId?: string;
  scenarioId?: string;
  scenarioName?: string;
  resultStatus?: string;
  resultSummary?: string;
  expectedResult?: string;
  encryptedPayloads?: number;
  safePayloadsOnly?: boolean;
  runId?: string;
  traceId?: string;
  spanCount?: number;
  findings?: number;
  agentExecutionMode?: string;
  agentSourceFile?: string;
  agentEntrypoint?: string;
  agentInstrumentation?: string[];
};

export type ScenarioSuiteStatus = {
  state: "idle" | "running" | "ready" | "error";
  message: string;
  suiteId?: string;
  agentId?: string;
  overallStatus?: string;
  scenarioCount?: number;
  totalFindings?: number;
  safePayloadsOnly?: boolean;
  results?: ScenarioSuiteResult[];
  nextAction?: string;
};

export type EvidencePackageStatus = {
  state: "idle" | "building" | "ready" | "verifying" | "error";
  message: string;
  packageId?: string;
  filename?: string;
  relativePath?: string;
  sha256?: string;
  sidecarPath?: string;
  verificationStatus?: string;
  ciStatus?: string;
  ciCommand?: string;
  policyPatchPath?: string;
  policyPatchSha256?: string;
  policyPatchVerificationStatus?: string;
  policyPatchVerified?: boolean;
  policyPatchAction?: string;
  policyPatchDestinationCount?: number;
  customerReportStatus?: string;
  customerReportHeadline?: string;
  customerReportDestinations?: number;
  customerReportFindings?: number;
  customerReportControls?: number;
  customerReportPath?: string;
  customerReportSha256?: string;
  customerReportSidecarPath?: string;
  customerReportVerificationStatus?: string;
  customerReport?: CustomerVerificationReport;
  trustRecordStatus?: string;
  trustRecordPath?: string;
  trustRecordSha256?: string;
  trustRecordSidecarPath?: string;
  trustRecordVerificationStatus?: string;
  trustRecordSignatureVerified?: boolean;
  trustRecord?: EnterpriseTrustRecordResult;
  traceClaimPath?: string;
  traceClaimSha256?: string;
  traceClaimSidecarPath?: string;
  traceClaimProfile?: string;
  gatewayClaimPath?: string;
  gatewayClaimSha256?: string;
  gatewayClaimSidecarPath?: string;
  gatewayClaimProfile?: string;
  gatewayClaimMode?: string;
  customerReturnPackagePath?: string;
  customerReturnPackageSha256?: string;
  customerReturnPackageSidecarPath?: string;
  customerReturnPackageStatus?: string;
  customerReturnPackage?: CustomerReturnPackageResult;
  source?: "local-api";
};

export type BadgeTone = "neutral" | "green" | "amber" | "red" | "blue";

export type PolicyDecisionId = "allow" | "allow_fields" | "redact" | "require_approval" | "block";

export type PolicyDecisionOption = {
  id: PolicyDecisionId;
  title: string;
  body: string;
  outcome: string;
  ciStatus: string;
  proofStatus: string;
  patchLines: string[];
  tone: BadgeTone;
};

export type ReleaseGateCheckStatus = "pass" | "review" | "fail";

export type ReleaseGateStatus = "ready" | "review" | "blocked";

export type ReleaseGateCheck = {
  label: string;
  status: ReleaseGateCheckStatus;
  detail: string;
};

export type ReleaseGate = {
  status: ReleaseGateStatus;
  label: string;
  summary: string;
  tone: "green" | "amber" | "red";
  checks: ReleaseGateCheck[];
};

export type StandardsPostureRow = {
  label: string;
  value: string;
  detail: string;
  tone: BadgeTone;
};

export type EnterpriseReleaseChecklist = {
  heading: string;
  summary: string;
  tone: BadgeTone;
  status: string;
  rows: EnterpriseRemediationRow[];
};

export type EnterpriseRemediationRow = {
  label: string;
  status: string;
  detail: string;
  tone: BadgeTone;
  command?: string;
  commandMode?: "copyable" | "preview";
  copyLabel?: string;
};

export type EnterpriseCommandRow = EnterpriseRemediationRow & {
  command: string;
};

export type ProductionReviewCommand = {
  label: string;
  copyLabel: string;
  command: string;
  detail: string;
  copyable: boolean;
};

export function hasEnterpriseCommand(row: EnterpriseRemediationRow): row is EnterpriseCommandRow {
  return typeof row.command === "string" && row.command.length > 0;
}

export type RecommendedPolicyResponse = {
  id: PolicyDecisionId;
  reason: string;
};

export type AccessContext = {
  company?: string;
  subject?: string;
  role?: string;
  expiresAt?: string;
  signed?: boolean;
};

export type WorkspaceContext = {
  name: string;
  description: string;
  environment: string;
  reviewer: string;
};

export const steps: Array<{ id: StepId; title: string; plainTitle: string; helper: string }> = [
  {
    id: "overview",
    title: "Workspace context",
    plainTitle: "Context",
    helper: "Review the signed session, runtime, and gate state."
  },
  {
    id: "agents",
    title: "Connected runs",
    plainTitle: "Runs",
    helper: "Open the captured agent run under review."
  },
  {
    id: "flow",
    title: "Review data flow",
    plainTitle: "Data flow",
    helper: "Check destinations, data classes, and policy status without plaintext."
  },
  {
    id: "proof",
    title: "Evidence packet",
    plainTitle: "Evidence",
    helper: "Create the customer-safe evidence and trust record."
  }
];

export const defaultWorkspace: WorkspaceContext = {
  name: "Waiting for private review link",
  description: "Open a private local review link to inspect safe trace metadata from the instrumented agent under review.",
  environment: "Private local review",
  reviewer: "No reviewer loaded"
};

export const primaryAgentId = "claims-triage";
export const primarySourceFile = "examples/claims-triage-python/claims_triage.py";
export const primaryEntrypoint = "run_claims_triage";
export const primaryInstrumentation = ["Capsule.wrap_model_client", "Capsule.wrap_tool"];
export const operatorPacketControlsEnabled = false;

export const liveTestScenarios: LiveTestScenario[] = [
  {
    id: "sensitive-crm-egress",
    title: "Sensitive CRM egress",
    body: "Contact and account-note data reaches an external CRM.",
    expectedResult: "High-risk destination review",
    dataClasses: ["email", "account_notes"]
  },
  {
    id: "metadata-only-check",
    title: "Metadata-only update",
    body: "Operational metadata moves through the same tool path.",
    expectedResult: "Destination declaration review",
    dataClasses: ["operational_metadata"]
  },
  {
    id: "approval-required",
    title: "Approval-required note",
    body: "Sensitive notes are prepared for a human approval gate.",
    expectedResult: "Human approval control",
    dataClasses: ["email", "account_notes", "medical_context"]
  }
];

export const defaultAgentTemplate: AgentRecord = {
  id: "connected-agent",
  name: "No run loaded",
  work: "Open a private review link after the real-agent launcher records a run.",
  owner: "Waiting for verified access",
  language: "Not loaded",
  status: "Needs review",
  risk: "High",
  runsToday: 0,
  findings: 0,
  policyAction: "Review observed destinations and data classes before sharing customer evidence.",
  destination: "waiting for trace",
  dataClasses: [],
  sourceFile: "No source loaded",
  entrypoint: "Waiting for launcher",
  instrumentation: ["Agent Capsule SDK trace metadata"],
  canRunScenarioSuite: false,
  isBundledExample: false
};

export const bundledAgentTemplate: AgentRecord = {
  ...defaultAgentTemplate,
  id: primaryAgentId,
  sourceFile: primarySourceFile,
  entrypoint: primaryEntrypoint,
  instrumentation: primaryInstrumentation,
  canRunScenarioSuite: true,
  isBundledExample: true
};

export const sourceCheckoutExamplesEnabled =
  process.env.NODE_ENV !== "production" &&
  (
    process.env.NEXT_PUBLIC_AGENT_CAPSULE_SOURCE_CHECKOUT_EXAMPLES === "1" ||
    process.env.NEXT_PUBLIC_AGENT_CAPSULE_SOURCE_CHECKOUT_EXAMPLES === "true"
  );

export const policyDecisionOptions: PolicyDecisionOption[] = [
  {
    id: "allow",
    title: "Allow destination",
    body: "Declare this destination and allow the observed data classes.",
    outcome: "Destination allowed after security review.",
    ciStatus: "CI command will require reviewer sign-off for high-risk data.",
    proofStatus: "Policy update prepared",
    patchLines: ["observed_destination:", "  allowed_data: [observed_data_classes]", "  redact: []"],
    tone: "amber"
  },
  {
    id: "allow_fields",
    title: "Allow reviewed classes",
    body: "Keep the destination and allow the observed data classes shown in this run.",
    outcome: "Reviewed observed classes may leave the agent.",
    ciStatus: "CI command will check that unapproved fields are absent.",
    proofStatus: "Observed-class allowlist prepared",
    patchLines: ["observed_destination:", "  allowed_data: [observed_data_classes]", "  redact: []"],
    tone: "blue"
  },
  {
    id: "redact",
    title: "Redact fields",
    body: "Hash or remove sensitive fields before tool egress.",
    outcome: "Proposed: redact observed sensitive fields before destination egress.",
    ciStatus: "CI command will check that redaction markers are present.",
    proofStatus: "Redaction policy ready",
    patchLines: ["observed_destination:", "  allowed_data: []", "  redact: [observed_data_classes]"],
    tone: "green"
  },
  {
    id: "require_approval",
    title: "Require human approval",
    body: "Pause risky egress until an approved reviewer allows it.",
    outcome: "Human approval is required before the destination receives observed data.",
    ciStatus: "CI command will check that the approval control is recorded.",
    proofStatus: "Approval control ready",
    patchLines: ["observed_destination:", "  require_approval: [observed_data_classes]", "  allowed_data: []"],
    tone: "amber"
  },
  {
    id: "block",
    title: "Block tool",
    body: "Stop this tool from receiving the observed data.",
    outcome: "The destination is blocked for this data movement.",
    ciStatus: "CI command will check that high-risk egress is blocked.",
    proofStatus: "Block rule ready",
    patchLines: ["observed_destination:", "  allowed_data: []", "  action: block"],
    tone: "red"
  }
];

export const policyDecisionById = Object.fromEntries(
  policyDecisionOptions.map((option) => [option.id, option])
) as Record<PolicyDecisionId, PolicyDecisionOption>;

export function releaseGateCheckTone(status: ReleaseGateCheckStatus): "green" | "amber" | "red" {
  if (status === "pass") {
    return "green";
  }
  if (status === "fail") {
    return "red";
  }
  return "amber";
}

export function liveRunLabel(state: LiveRunStatus["state"]) {
  if (state === "running") {
    return "Running";
  }
  if (state === "ready") {
    return "Captured";
  }
  if (state === "error") {
    return "Local service offline";
  }
  return "Ready";
}

export function liveRunTone(state: LiveRunStatus["state"]): "neutral" | "green" | "amber" | "red" | "blue" {
  if (state === "ready") {
    return "green";
  }
  if (state === "running") {
    return "blue";
  }
  if (state === "error") {
    return "amber";
  }
  return "neutral";
}

export function bridgeBadgeTone(status: BridgeStatus): "neutral" | "green" | "amber" | "red" | "blue" {
  if (status.state === "connected") {
    return "green";
  }
  if (status.state === "auth_failed" || status.state === "server_error" || status.state === "invalid_bridge_url") {
    return "red";
  }
  if (status.state === "bridge_offline" || status.state === "not_found" || status.state === "no_runs") {
    return "amber";
  }
  return "blue";
}

export function scorecardTone(status: string): "neutral" | "green" | "amber" | "red" | "blue" {
  if (status === "pass") {
    return "green";
  }
  if (status === "fail") {
    return "red";
  }
  if (status === "review") {
    return "amber";
  }
  return "blue";
}

export function talkTrack(step: StepId, selectedAgent: AgentRecord) {
  if (step === "overview") {
    return "This workspace reviews local AI-agent evidence from an instrumented run. Agent Capsule shows privacy behavior without exposing private logs.";
  }
  if (step === "agents") {
    return `Pick ${selectedAgent.name}. The point is that every agent has a clear risk, owner, and privacy status.`;
  }
  if (step === "flow") {
    return "Here we show where data went, which data classes moved, and what policy decided. We do not show plaintext payloads.";
  }
  return "Now we build share-safe evidence: a verified package and customer report for enterprise review.";
}

export function riskTone(risk: AgentRisk): "neutral" | "green" | "amber" | "red" | "blue" {
  if (risk === "Critical" || risk === "High") {
    return "red";
  }
  if (risk === "Medium") {
    return "amber";
  }
  return "green";
}

export function formatNumber(value: number) {
  return new Intl.NumberFormat("en-US").format(value);
}

export function formatCount(value: number | undefined, singular: string) {
  if (value === undefined) {
    return "Pending";
  }
  return `${formatNumber(value)} ${value === 1 ? singular : `${singular}s`}`;
}

export function formatDurationMs(value: number) {
  if (value <= 0) {
    return "Captured";
  }
  if (value < 1000) {
    return `${formatNumber(value)} ms`;
  }
  return `${(value / 1000).toFixed(value >= 10000 ? 0 : 1)} s`;
}

export function formatBytes(value: number) {
  if (value >= 1024) {
    return `${Math.round(value / 1024)} KB`;
  }
  return `${value} B`;
}

export function bridgeHostLabel(value: string | null) {
  if (!value) {
    return "Not connected";
  }
  try {
    return new URL(value).host;
  } catch {
    return "Invalid local service URL";
  }
}

export function formatDateTime(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "unknown";
  }
  return new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  }).format(date);
}

export function compactIdentifier(value: string) {
  if (value.length <= 24) {
    return value;
  }
  return `${value.slice(0, 14)}...${value.slice(-7)}`;
}

export function artifactHashLabel(value?: string) {
  if (!value) {
    return "SHA-256 pending";
  }
  return `SHA-256 ${compactIdentifier(value)}`;
}
