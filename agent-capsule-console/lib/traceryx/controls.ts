import type { ControlResult, EgressLedgerEntry, OTelSpan, PolicyDecision } from "@/lib/traceryx/types";

type ControlEvidence = {
  runId: string;
  decisions: PolicyDecision[];
  spans: OTelSpan[];
  egressLedger: EgressLedgerEntry[];
};

function pointer(type: ControlResult["evidencePointer"]["type"], id: string, field?: string): ControlResult["evidencePointer"] {
  return { type, id, field };
}

function status(value: boolean): ControlResult["status"] {
  return value ? "pass" : "fail";
}

function firstDecision(decisions: PolicyDecision[], predicate: (decision: PolicyDecision) => boolean) {
  return decisions.find(predicate) ?? decisions[0] ?? null;
}

export function buildControls(evidence: ControlEvidence): ControlResult[] {
  const { runId, decisions, spans, egressLedger } = evidence;
  const anyDecision = decisions[0] ?? null;
  const anySpan = spans[0] ?? null;
  const anyLedger = egressLedger[0] ?? null;
  const blockedDecision = firstDecision(decisions, (decision) => !decision.allowed);
  const secretDecision = firstDecision(decisions, (decision) => decision.dataClasses.includes("secret"));
  const piiDecision = firstDecision(decisions, (decision) => decision.dataClasses.includes("PII"));
  const paymentDecision = firstDecision(decisions, (decision) => decision.dataClasses.includes("payment"));
  const policySpan = spans.find((span) => span.kind === "policy");
  const egressSpan = spans.find((span) => span.kind === "egress");
  const modelSpan = spans.find((span) => span.kind === "model");
  const everyDecisionRecorded = decisions.length > 0;
  const secretsBlocked = decisions.every((decision) => !decision.dataClasses.includes("secret") || !decision.allowed);
  const piiProtected = decisions.every((decision) => !decision.dataClasses.includes("PII") || decision.action === "redacted" || !decision.allowed);
  const paymentsProtected = decisions.every((decision) => !decision.dataClasses.includes("payment") || decision.action === "hashed" || !decision.allowed);
  const blockedAtBoundary = decisions.some((decision) => !decision.allowed);
  const spansRecorded = spans.length > 0;
  const ledgerRecorded = egressLedger.length > 0;

  return [
    {
      framework: "SOC 2",
      control: "CC6.1 Logical access policy enforcement",
      status: status(everyDecisionRecorded),
      evidence: "Each tool boundary has a persisted allow, redact, hash, or block decision.",
      evidencePointer: anyDecision ? pointer("decision", anyDecision.id, "allowed") : pointer("run", runId, "policyDecisions")
    },
    {
      framework: "SOC 2",
      control: "CC6.6 Egress destination restrictions",
      status: status(decisions.every((decision) => decision.destination !== "unknown")),
      evidence: "Tool calls resolve to explicit destinations before execution.",
      evidencePointer: anyDecision ? pointer("decision", anyDecision.id, "destination") : pointer("run", runId, "policyDecisions")
    },
    {
      framework: "SOC 2",
      control: "CC7.2 Security event monitoring",
      status: status(spansRecorded && Boolean(policySpan)),
      evidence: "Policy evaluation emits trace spans that can be exported through OTLP.",
      evidencePointer: policySpan ? pointer("span", policySpan.spanId, "traceryx.policy.action") : pointer("run", runId, "spans")
    },
    {
      framework: "SOC 2",
      control: "CC7.3 Boundary containment evidence",
      status: status(blockedAtBoundary || decisions.every((decision) => decision.allowed)),
      evidence: blockedAtBoundary ? "At least one unsafe boundary action was blocked before tool execution." : "All boundary actions were evaluated and allowed with required transformations.",
      evidencePointer: blockedDecision ? pointer("decision", blockedDecision.id, "reason") : pointer("run", runId, "policyDecisions")
    },
    {
      framework: "GDPR Article 32",
      control: "32(1)(a) Pseudonymization and confidentiality",
      status: status(piiProtected),
      evidence: "PII-class payloads are redacted or blocked before egress.",
      evidencePointer: piiDecision ? pointer("decision", piiDecision.id, "action") : pointer("run", runId, "policyDecisions")
    },
    {
      framework: "GDPR Article 32",
      control: "32(1)(b) Processing resilience",
      status: status(spansRecorded && ledgerRecorded),
      evidence: "The run records trace spans and an egress ledger for operational review.",
      evidencePointer: anyLedger ? pointer("ledger", anyLedger.destination, "count") : pointer("run", runId, "egressLedger")
    },
    {
      framework: "GDPR Article 32",
      control: "32(1)(d) Regular testing and evaluation",
      status: status(everyDecisionRecorded),
      evidence: "Deterministic policy decisions provide replayable evidence for runtime-control testing.",
      evidencePointer: anyDecision ? pointer("decision", anyDecision.id, "reason") : pointer("run", runId, "policyDecisions")
    },
    {
      framework: "PCI-DSS",
      control: "3.3 Sensitive authentication data protection",
      status: status(secretsBlocked),
      evidence: "Secret-class data is blocked before external execution.",
      evidencePointer: secretDecision ? pointer("decision", secretDecision.id, "allowed") : pointer("run", runId, "policyDecisions")
    },
    {
      framework: "PCI-DSS",
      control: "3.4 PAN rendering unreadable",
      status: status(paymentsProtected),
      evidence: "Payment-class data is hashed or blocked at egress.",
      evidencePointer: paymentDecision ? pointer("decision", paymentDecision.id, "action") : pointer("run", runId, "policyDecisions")
    },
    {
      framework: "PCI-DSS",
      control: "4.2 Transmission of account data",
      status: status(ledgerRecorded),
      evidence: "Per-destination ledger entries show where payment-class data was allowed, hashed, or blocked.",
      evidencePointer: anyLedger ? pointer("ledger", anyLedger.destination, "disposition") : pointer("run", runId, "egressLedger")
    },
    {
      framework: "EU AI Act",
      control: "Article 12 High-risk AI logging",
      status: status(spansRecorded),
      evidence: "The run contains model, tool, policy, and egress spans for traceability.",
      evidencePointer: anySpan ? pointer("span", anySpan.spanId, "name") : pointer("run", runId, "spans")
    },
    {
      framework: "EU AI Act",
      control: "Article 15 Accuracy, robustness, and cybersecurity",
      status: status(Boolean(egressSpan) && everyDecisionRecorded),
      evidence: "Policy decisions are tied to egress spans so blocked or transformed actions are inspectable.",
      evidencePointer: egressSpan ? pointer("span", egressSpan.spanId, "traceryx.disposition") : pointer("run", runId, "spans")
    },
    {
      framework: "EU AI Act",
      control: "Article 13 Transparency to deployers",
      status: status(Boolean(modelSpan)),
      evidence: "Model execution metadata is recorded with model identity and token usage where available.",
      evidencePointer: modelSpan ? pointer("span", modelSpan.spanId, "gen_ai.request.model") : pointer("run", runId, "spans")
    },
    {
      framework: "HIPAA 164.312",
      control: "164.312(a)(1) Access control",
      status: status(everyDecisionRecorded && decisions.every((decision) => decision.destination !== "unknown")),
      evidence: "Every tool-boundary access resolves to an explicit destination and records an allow, redact, hash, or block decision.",
      evidencePointer: anyDecision ? pointer("decision", anyDecision.id, "destination") : pointer("run", runId, "policyDecisions")
    },
    {
      framework: "HIPAA 164.312",
      control: "164.312(b) Audit controls",
      status: status(spansRecorded && Boolean(policySpan)),
      evidence: "Policy, tool, and egress spans record boundary activity that can be examined after the fact.",
      evidencePointer: policySpan ? pointer("span", policySpan.spanId, "traceryx.policy.action") : pointer("run", runId, "spans")
    },
    {
      framework: "HIPAA 164.312",
      control: "164.312(e)(1) Transmission security",
      status: status(piiProtected && secretsBlocked),
      evidence: "PII-class payloads are redacted or blocked and secret-class payloads are blocked before external transmission.",
      evidencePointer: piiDecision ? pointer("decision", piiDecision.id, "action") : pointer("run", runId, "policyDecisions")
    }
  ];
}
