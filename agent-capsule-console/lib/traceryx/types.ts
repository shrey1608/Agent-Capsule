import type { ReviewerGapCategory } from "@/lib/traceryx/reviewer-gaps";

export type DataClass = "PII" | "secret" | "payment" | "internal" | "public";
export type Disposition = "allowed" | "redacted" | "hashed" | "blocked";
export type RunStatus = "completed" | "blocked" | "failed";
export type SpanKind = "agent" | "workflow" | "model" | "tool" | "egress" | "policy";

export type BoundaryPolicy = {
  version: number;
  /** "enforce" applies boundary actions; "shadow" records every decision but lets calls through unmodified. Absent means "enforce". */
  enforcementMode?: "enforce" | "shadow";
  destinationAllowlist: string[];
  piiEgress: "redact" | "block";
  secretEgress: "block";
  paymentEgress: "hash" | "block";
  actionCeilings: {
    maxPaymentCents: number;
    maxWebhookPayloadBytes: number;
  };
  promptInjectionScreens: string[];
};

export type RuntimeUser = {
  id: string;
  orgId: string;
  email: string;
  name: string;
  passwordHash: string;
  createdAt: string;
};

export type RuntimeOrganization = {
  id: string;
  name: string;
  policy: BoundaryPolicy;
  createdAt: string;
};

export type RuntimeSession = {
  userId: string;
  orgId: string;
  email: string;
  name: string;
};

export type OTelSpan = {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: SpanKind;
  startTime: string;
  endTime: string;
  status: { code: "OK" | "ERROR"; message?: string };
  attributes: Record<string, string | number | boolean | string[]>;
};

export type PolicyDecision = {
  id: string;
  toolName: string;
  destination: string;
  action: Disposition;
  allowed: boolean;
  dataClasses: DataClass[];
  reason: string;
  /** Ordered rule ids that produced this decision, e.g. "egress.secret.block". Absent on runs recorded before rule tracing. */
  matchedRules?: string[];
  /** True when the policy ran in shadow mode: the decision was recorded but the call was not transformed or blocked. */
  shadowed?: boolean;
  at: string;
};

export type ToolExecution = {
  id: string;
  toolCallId: string;
  toolName: string;
  destination: string;
  inputHash: string;
  payloadBytes: number;
  decision: PolicyDecision;
  output: unknown;
  startedAt: string;
  endedAt: string;
};

export type LineageEdge = {
  id: string;
  from: string;
  to: string;
  dataClasses: DataClass[];
  disposition: Disposition;
  count: number;
};

export type LineageNode = {
  id: string;
  label: string;
  type: "agent" | "tool" | "destination";
};

export type EgressLedgerEntry = {
  destination: string;
  allowed: boolean;
  disposition: Disposition;
  dataClasses: DataClass[];
  count: number;
  reason: string;
};

export type ControlResult = {
  framework: "SOC 2" | "GDPR Article 32" | "PCI-DSS" | "EU AI Act" | "HIPAA 164.312";
  control: string;
  status: "pass" | "fail" | "not_applicable";
  evidence: string;
  evidencePointer: {
    type: "decision" | "span" | "ledger" | "run";
    id: string;
    field?: string;
  };
};

export type RuntimeRun = {
  id: string;
  orgId: string;
  userId: string;
  traceId: string;
  agentName: string;
  scenarioId: string;
  prompt: string;
  model: string;
  executionMode: "llm-tool-loop" | "local-deterministic-loop" | "otel-ingest";
  source: "openai-chatgpt" | "local-ci" | "otel-ingest";
  policyVersion: number;
  status: RunStatus;
  summary: string;
  finalAnswer: string;
  createdAt: string;
  completedAt: string;
  spans: OTelSpan[];
  lineage: { nodes: LineageNode[]; edges: LineageEdge[] };
  egressLedger: EgressLedgerEntry[];
  policyDecisions: PolicyDecision[];
  toolExecutions: ToolExecution[];
  controls: ControlResult[];
  evidencePacketId?: string;
  error?: string;
};

export type TraceTrustRecord = {
  schema: "trace.trust_record.v0";
  eat_profile: string;
  subject: {
    id: string;
    trace_id: string;
    run_id: string;
    agent_name: string;
    created_at: string;
    completed_at: string;
    status: RunStatus;
  };
  model: {
    provider: string;
    name: string;
  };
  runtime: {
    execution_mode: RuntimeRun["executionMode"];
    source: RuntimeRun["source"];
    environment: "in-vpc-sidecar" | "hosted-viewer" | "local-ci";
    span_count: number;
    tool_call_count: number;
    otel_exported: boolean;
  };
  policy: {
    version: number;
    decisions: Array<{
      id: string;
      tool: string;
      destination: string;
      action: Disposition;
      allowed: boolean;
      data_class: DataClass[];
      reason: string;
      at: string;
    }>;
  };
  data_class: Array<{
    name: DataClass;
    decisions: Array<{
      decision_id: string;
      destination: string;
      disposition: Disposition;
      allowed: boolean;
    }>;
  }>;
  tool_transcript: Array<{
    id: string;
    tool_call_id: string;
    tool_name: string;
    destination: string;
    input_hash: string;
    payload_bytes: number;
    decision_id: string;
    started_at: string;
    ended_at: string;
  }>;
  build_provenance: {
    generator: "traceryx";
    packet_schema: EvidencePacketBody["schema"];
    previous_packet_hash: string | null;
    generated_at: string;
  };
  appraisal: {
    verdict: "pass" | "fail";
    control_pass_count: number;
    control_fail_count: number;
    controls: Array<{
      framework: ControlResult["framework"];
      control: string;
      status: ControlResult["status"];
      evidence_pointer: ControlResult["evidencePointer"];
    }>;
    limitations: string[];
  };
  transparency: {
    public_verify_path: string;
    offline_verifier_path: string;
    packet_spec_path: string;
    threat_model_path: string;
    tamper_evident_not_tamper_proof: true;
  };
  cnf: {
    kid: string;
    alg: "Ed25519";
  };
};

export type EvidencePacketBody = {
  schema: "traceryx.evidence.v1" | "traceryx.evidence.v2";
  run: {
    id: string;
    traceId: string;
    agentName: string;
    status: RunStatus;
    model: string;
    executionMode: RuntimeRun["executionMode"];
    source: RuntimeRun["source"];
    policyVersion: number;
    createdAt: string;
    completedAt: string;
  };
  chain: {
    prevPacketHash: string | null;
  };
  timeline: Array<{ at: string; spanId: string; name: string; kind: SpanKind; status: string }>;
  lineage: RuntimeRun["lineage"];
  egressLedger: EgressLedgerEntry[];
  policyControls: PolicyDecision[];
  complianceControls: ControlResult[];
  otel: unknown;
  traceClaim: TraceTrustRecord;
  limitations: string[];
};

export type EvidencePacket = {
  id: string;
  runId: string;
  orgId: string;
  createdAt: string;
  canonicalHash: string;
  prevPacketHash: string | null;
  signature: string;
  signatureAlgorithm: "Ed25519";
  keyId: string;
  packet: EvidencePacketBody;
};

export type PolicyAuditEntry = {
  id: string;
  orgId: string;
  actorUserId: string;
  actorEmail: string;
  previousVersion: number;
  nextVersion: number;
  changedAt: string;
  changes: Array<{ field: string; before: unknown; after: unknown }>;
};

export type SigningKeyRecord = {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
  createdAt: string;
};

export type OrgApiKey = {
  id: string;
  orgId: string;
  label: string;
  tokenHash: string;
  prefix: string;
  createdByUserId: string;
  createdAt: string;
  lastUsedAt?: string;
  revokedAt?: string;
};

export type RuntimeData = {
  users: RuntimeUser[];
  organizations: RuntimeOrganization[];
  runs: RuntimeRun[];
  evidencePackets: EvidencePacket[];
  policyAudit: PolicyAuditEntry[];
  reviewerFeedback: ReviewerFeedback[];
  reviewerShares: ReviewerShare[];
  orgApiKeys: OrgApiKey[];
  signingKey: SigningKeyRecord;
};

export type RuntimeScenario = {
  id: string;
  title: string;
  prompt: string;
  expectedDataClasses: DataClass[];
};

export type ReviewerRole = "startup-founder" | "ciso-buyer" | "platform-engineer" | "security-reviewer" | "procurement";
export type ReviewerVerdict = "approve" | "needs-changes" | "blocked";

export type ReviewerFeedback = {
  id: string;
  orgId: string;
  userId: string;
  shareId?: string;
  source?: "dashboard" | "external-review";
  targetRole?: ReviewerRole;
  role: ReviewerRole;
  company: string;
  gapCategory?: ReviewerGapCategory;
  blocker: string;
  requestedProof: string;
  priority: "critical" | "high" | "medium";
  verdict?: ReviewerVerdict;
  readinessScore?: number;
  status: "open" | "triaged" | "resolved";
  resolution?: string;
  createdAt: string;
  updatedAt?: string;
  resolvedAt?: string;
};

export type ReviewerShare = {
  id: string;
  orgId: string;
  createdByUserId: string;
  label: string;
  tokenHash: string;
  targetRole?: ReviewerRole;
  createdAt: string;
  expiresAt: string;
  lastViewedAt?: string;
  disabledAt?: string;
};
