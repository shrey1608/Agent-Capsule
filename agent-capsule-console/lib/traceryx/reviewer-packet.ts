import {
  getRuntimeOrganization,
  getRuntimeSigningKey,
  listEvidencePackets,
  listReviewerFeedback,
  listRuntimeRuns
} from "@/lib/traceryx/store";
import { buildReviewLaunchChecklist, summarizeScenarioCoverage } from "@/lib/traceryx/review-readiness";
import { isOpenReviewerObjection, isReviewerObjection, summarizeReviewerGapThemes } from "@/lib/traceryx/reviewer-gaps";
import type { ReviewerFeedback, ReviewerRole } from "@/lib/traceryx/types";

const reviewerCoverageRoles: Array<{ role: ReviewerRole; label: string }> = [
  { role: "startup-founder", label: "Startup founder" },
  { role: "ciso-buyer", label: "CISO buyer" },
  { role: "platform-engineer", label: "Agent-platform founder" },
  { role: "security-reviewer", label: "Security reviewer" },
  { role: "procurement", label: "Procurement" }
];

export async function buildReviewerPacket(orgId: string, options?: {
  includeFeedbackDetail?: boolean;
  includeEvidenceDownloadPath?: boolean;
}) {
  const [organization, signingKey, runs, evidencePackets, reviewerFeedback] = await Promise.all([
    getRuntimeOrganization(orgId),
    getRuntimeSigningKey(),
    listRuntimeRuns(orgId),
    listEvidencePackets(orgId),
    listReviewerFeedback(orgId)
  ]);
  const evidenceByRun = new Map(evidencePackets.map((packet) => [packet.runId, packet]));
  const feedbackSummary = summarizeReviewerFeedback(reviewerFeedback);
  const missingProofThemes = summarizeReviewerGapThemes(reviewerFeedback);
  const reviewerCoverage = summarizeReviewerCoverage(reviewerFeedback);
  const scenarioCoverage = summarizeScenarioCoverage(runs);
  const launchChecklist = buildReviewLaunchChecklist(runs, evidencePackets, reviewerFeedback);
  const humanOnlyGaps = [
    "Real named design partners, buyer logos, and customer metrics must be supplied by the human team.",
    "A published SOC 2 Type II report is not claimed by this runtime packet.",
    "Production database, VPC sidecar architecture, and deployment controls must be verified in the target environment.",
    "Confidential-compute attestation requires real CPU/GPU TEE hardware and attestation-gated key release before it can be claimed."
  ];
  return {
    schema: "traceryx.reviewer_packet.v1",
    generatedAt: new Date().toISOString(),
    organization: {
      id: organization.id,
      name: organization.name
    },
    productSurface: {
      runtimePath: "/runtime",
      trustPath: "/runtime/trust",
      publicKeyEndpoint: "/api/traceryx/trust/public-key",
      note: "Generated from persisted runtime runs and reviewer feedback. No password hashes, private keys, raw prompts, or raw tool payloads are included."
    },
    signingPublicKey: {
      keyId: signingKey.keyId,
      algorithm: "Ed25519",
      publicKeyPem: signingKey.publicKeyPem
    },
    policy: organization.policy,
    generatedFrom: {
      runs: runs.length,
      evidencePackets: evidencePackets.length,
      reviewerFeedback: reviewerFeedback.length,
      openFeedback: reviewerFeedback.filter((item) => item.status !== "resolved").length,
      resolvedFeedback: reviewerFeedback.filter((item) => item.status === "resolved").length,
      reviewerSignal: feedbackSummary,
      reviewerCoverage,
      missingProofThemes,
      scenarioCoverage,
      launchChecklist
    },
    reviewLoop: buildReviewLoopSnapshot({
      feedback: reviewerFeedback,
      reviewerCoverage,
      launchChecklist,
      missingProofThemes,
      humanOnlyGaps,
      includeFeedbackDetail: options?.includeFeedbackDetail !== false
    }),
    runs: runs.map((run) => {
      const evidencePacket = evidenceByRun.get(run.id);
      return {
        id: run.id,
        traceId: run.traceId,
        agentName: run.agentName,
        scenarioId: run.scenarioId,
        model: run.model,
        executionMode: run.executionMode,
        status: run.status,
        summary: run.summary,
        createdAt: run.createdAt,
        completedAt: run.completedAt,
        lineage: run.lineage,
        egressLedger: run.egressLedger,
        policyDecisions: run.policyDecisions,
        controls: run.controls,
        spanCount: run.spans.length,
        toolCallCount: run.toolExecutions.length,
        evidence: evidencePacket
          ? {
              packetId: evidencePacket.id,
              canonicalHash: evidencePacket.canonicalHash,
              signatureAlgorithm: evidencePacket.signatureAlgorithm,
              keyId: evidencePacket.keyId,
              publicVerifyPath: `/runtime/verify/${evidencePacket.id}`,
              downloadPath: options?.includeEvidenceDownloadPath === false ? undefined : `/api/traceryx/evidence/${evidencePacket.id}/download`
            }
          : null
      };
    }),
    reviewerFeedback: options?.includeFeedbackDetail === false
      ? []
      : reviewerFeedback.map((item) => ({
          id: item.id,
          role: item.role,
          company: item.company,
          gapCategory: item.gapCategory,
          blocker: item.blocker,
          requestedProof: item.requestedProof,
          priority: item.priority,
          verdict: item.verdict,
          readinessScore: item.readinessScore,
          status: item.status,
          resolution: item.resolution,
          source: item.source ?? "dashboard",
          createdAt: item.createdAt,
          updatedAt: item.updatedAt,
          resolvedAt: item.resolvedAt
        })),
    humanOnlyGaps,
    reviewerChecklist: [
      "Open the external review link or authenticated runtime workspace.",
      "Inspect at least one allowed run and one containment run.",
      "Inspect the lineage graph, egress ledger, policy decisions, and compliance control mapping.",
      "Verify signed evidence through the public verification path.",
      "Record any startup, platform, CISO, security, or procurement blocker in the reviewer loop."
    ]
  };
}

export type ReviewerPacket = Awaited<ReturnType<typeof buildReviewerPacket>>;

function summarizeReviewerFeedback(feedback: ReviewerFeedback[]) {
  const scored = feedback
    .map((item) => item.readinessScore)
    .filter((score): score is number => typeof score === "number");
  const scoreTotal = scored.reduce((total, score) => total + score, 0);
  return {
    approvalCount: feedback.filter((item) => item.verdict === "approve").length,
    needsChangesCount: feedback.filter((item) => item.verdict === "needs-changes" || !item.verdict).length,
    blockedCount: feedback.filter((item) => item.verdict === "blocked").length,
    averageReadinessScore: scored.length ? Number((scoreTotal / scored.length).toFixed(1)) : null
  };
}

function summarizeReviewerCoverage(feedback: ReviewerFeedback[]) {
  const roles = reviewerCoverageRoles.map((role) => {
    const rows = feedback.filter((item) => item.role === role.role);
    const openObjections = rows.filter(isOpenReviewerObjection).length;
    const objections = rows.filter(isReviewerObjection);
    return {
      role: role.role,
      label: role.label,
      total: rows.length,
      external: rows.filter((item) => item.source === "external-review").length,
      dashboard: rows.filter((item) => (item.source ?? "dashboard") === "dashboard").length,
      approvals: rows.filter((item) => item.verdict === "approve").length,
      objections: objections.length,
      openObjections,
      resolvedObjections: objections.filter((item) => item.status === "resolved").length,
      status: rows.length === 0 ? "missing" : openObjections > 0 ? "needs-follow-up" : "covered"
    };
  });
  return {
    requiredRoles: roles.length,
    coveredRoles: roles.filter((role) => role.total > 0).length,
    externalCoveredRoles: roles.filter((role) => role.external > 0).length,
    missingRoles: roles.filter((role) => role.total === 0).map((role) => role.label),
    missingExternalRoles: roles.filter((role) => role.external === 0).map((role) => role.label),
    openObjectionRoles: roles.filter((role) => role.openObjections > 0).map((role) => role.label),
    roles
  };
}

function buildReviewLoopSnapshot(input: {
  feedback: ReviewerFeedback[];
  reviewerCoverage: ReturnType<typeof summarizeReviewerCoverage>;
  launchChecklist: ReturnType<typeof buildReviewLaunchChecklist>;
  missingProofThemes: ReturnType<typeof summarizeReviewerGapThemes>;
  humanOnlyGaps: string[];
  includeFeedbackDetail: boolean;
}) {
  const openObjections = input.feedback.filter(isOpenReviewerObjection);
  const criticalOpenFeedback = openObjections.filter((item) => item.priority === "critical" || item.verdict === "blocked");
  const readyForNextExternalReview = input.launchChecklist.every((item) => item.status === "ready");
  const status = criticalOpenFeedback.length
    ? "blocked-by-reviewer-feedback"
    : openObjections.length
      ? "iterating-on-feedback"
      : readyForNextExternalReview
        ? "ready-for-next-review"
        : "collecting-runtime-evidence";
  const checklistActions = input.launchChecklist
    .filter((item) => item.status !== "ready")
    .map((item) => ({
      type: "launch-checklist" as const,
      label: item.label,
      priority: "high",
      requestedProof: item.detail
    }));
  const feedbackActions = input.includeFeedbackDetail
    ? openObjections.slice(0, 6).map((item) => ({
        type: "reviewer-feedback" as const,
        label: item.company,
        priority: item.priority,
        gapCategory: item.gapCategory,
        reviewerRole: item.role,
        verdict: item.verdict ?? "needs-changes",
        requestedProof: item.requestedProof,
        status: item.status
      }))
    : input.missingProofThemes.filter((theme) => theme.open > 0).slice(0, 6).map((theme) => ({
        type: "missing-proof-theme" as const,
        label: theme.label,
        priority: theme.critical > 0 || theme.blocked > 0 ? "critical" : "high",
        gapCategory: theme.category,
        open: theme.open,
        requestedProof: theme.proofPrompt
      }));
  return {
    status,
    readyForNextExternalReview,
    openFeedback: openObjections.length,
    criticalOpenFeedback: criticalOpenFeedback.length,
    resolvedFeedback: input.feedback.filter((item) => item.status === "resolved").length,
    unresolvedByPriority: {
      critical: openObjections.filter((item) => item.priority === "critical").length,
      high: openObjections.filter((item) => item.priority === "high").length,
      medium: openObjections.filter((item) => item.priority === "medium").length
    },
    resolvedImprovements: input.missingProofThemes.filter((theme) => theme.resolved > 0).map((theme) => ({
      type: "missing-proof-theme" as const,
      gapCategory: theme.category,
      label: theme.label,
      proofPrompt: theme.proofPrompt,
      total: theme.total,
      resolved: theme.resolved,
      open: theme.open,
      status: theme.open > 0 ? "partially-resolved" : "resolved",
      evidence: theme.open > 0
        ? `${theme.resolved} resolved with ${theme.open} still open.`
        : `${theme.resolved} resolved and no open blocker remains.`
    })),
    nextReviewerTargets: buildNextReviewerTargets(input.reviewerCoverage),
    nextActions: [...checklistActions, ...feedbackActions],
    humanValidationRequired: input.humanOnlyGaps
  };
}

function buildNextReviewerTargets(reviewerCoverage: ReturnType<typeof summarizeReviewerCoverage>) {
  return reviewerCoverage.roles
    .filter((role) => role.openObjections > 0 || role.external === 0)
    .map((role) => {
      const hasNoSignals = role.total === 0;
      const needsObjectionFollowUp = role.openObjections > 0;
      return {
        role: role.role,
        label: role.label,
        status: needsObjectionFollowUp ? "needs-follow-up" : hasNoSignals ? "missing" : "needs-external-review",
        priority: needsObjectionFollowUp || hasNoSignals ? "high" : "medium",
        totalSignals: role.total,
        externalSignals: role.external,
        openObjections: role.openObjections,
        reason: needsObjectionFollowUp
          ? `${role.openObjections} open objection${role.openObjections === 1 ? "" : "s"} still need follow-up for this role.`
          : hasNoSignals
            ? `No ${role.label} signal has been recorded yet.`
            : `${role.label} has only dashboard feedback; invite an external reviewer for this role.`,
        requestedProof: needsObjectionFollowUp
          ? "Resolve the open objection, then ask this reviewer persona to inspect the updated packet."
          : hasNoSignals
            ? "Invite this reviewer persona to inspect the safe packet and record an approval or concrete missing proof."
            : "Send the external review link to this persona and capture their approval or blocker."
      };
    });
}
