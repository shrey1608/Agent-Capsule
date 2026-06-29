import type { ReviewerGapCategory } from "@/lib/traceryx/reviewer-gaps";

export type DataClass = "PII" | "secret" | "payment" | "internal" | "public";
export type Disposition = "allowed" | "redacted" | "hashed" | "blocked";
export type RunStatus = "completed" | "blocked" | "failed";
export type SpanKind = "agent" | "workflow" | "model" | "tool" | "egress" | "policy";

export type BoundaryPolicy = {
  version: number;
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
  framework: "SOC 2" | "GDPR Article 32" | "PCI-DSS" | "EU AI Act";
  control: string;
  status: "pass" | "fail" | "not_applicable";
  evidence: string;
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
  executionMode: "llm-tool-loop" | "local-deterministic-loop";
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

export type EvidencePacketBody = {
  schema: "traceryx.evidence.v1";
  run: {
    id: string;
    traceId: string;
    agentName: string;
    status: RunStatus;
    model: string;
    executionMode: RuntimeRun["executionMode"];
    createdAt: string;
    completedAt: string;
  };
  timeline: Array<{ at: string; spanId: string; name: string; kind: SpanKind; status: string }>;
  lineage: RuntimeRun["lineage"];
  egressLedger: EgressLedgerEntry[];
  policyControls: PolicyDecision[];
  complianceControls: ControlResult[];
  otel: { resource: Record<string, string>; spans: OTelSpan[] };
  limitations: string[];
};

export type EvidencePacket = {
  id: string;
  runId: string;
  orgId: string;
  createdAt: string;
  canonicalHash: string;
  signature: string;
  signatureAlgorithm: "Ed25519";
  keyId: string;
  packet: EvidencePacketBody;
};

export type SigningKeyRecord = {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
  createdAt: string;
};

export type RuntimeData = {
  users: RuntimeUser[];
  organizations: RuntimeOrganization[];
  runs: RuntimeRun[];
  evidencePackets: EvidencePacket[];
  reviewerFeedback: ReviewerFeedback[];
  reviewerShares: ReviewerShare[];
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
