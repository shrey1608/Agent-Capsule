import {
  getRuntimeOrganization,
  getRuntimeSigningKey,
  listEvidencePackets,
  listReviewerFeedback,
  listReviewerShares,
  listRuntimeRuns
} from "@/lib/traceryx/store";
import { buildReviewLaunchChecklist, summarizeScenarioCoverage } from "@/lib/traceryx/review-readiness";
import { buildReviewerImprovementLedger, isOpenReviewerObjection, summarizeResolvedReviewerImprovements, summarizeReviewerGapThemes } from "@/lib/traceryx/reviewer-gaps";
import { buildNextReviewerTargets, reviewerRoleRubrics, summarizeReviewerCoverage } from "@/lib/traceryx/reviewer-coverage";
import { buildReviewerShareLedger, summarizePendingReviewerShares } from "@/lib/traceryx/reviewer-share";
import type { ReviewerFeedback } from "@/lib/traceryx/types";

export async function buildReviewerPacket(orgId: string, options?: {
  includeFeedbackDetail?: boolean;
  includeEvidenceDownloadPath?: boolean;
}) {
  const [organization, signingKey, runs, evidencePackets, reviewerFeedback, reviewerShares] = await Promise.all([
    getRuntimeOrganization(orgId),
    getRuntimeSigningKey(),
    listRuntimeRuns(orgId),
    listEvidencePackets(orgId),
    listReviewerFeedback(orgId),
    listReviewerShares(orgId)
  ]);
  const evidenceByRun = new Map(evidencePackets.map((packet) => [packet.runId, packet]));
  const feedbackSummary = summarizeReviewerFeedback(reviewerFeedback);
  const openReviewSignals = reviewerFeedback.filter((item) => item.status !== "resolved");
  const openReviewerObjections = reviewerFeedback.filter(isOpenReviewerObjection);
  const missingProofThemes = summarizeReviewerGapThemes(reviewerFeedback);
  const reviewerCoverage = summarizeReviewerCoverage(reviewerFeedback);
  const pendingReviewerInvitations = summarizePendingReviewerShares(reviewerShares, reviewerFeedback);
  const includeFeedbackDetail = options?.includeFeedbackDetail !== false;
  const reviewLinkLedger = buildReviewerShareLedger(reviewerShares, reviewerFeedback, {
    includeResponseDetail: includeFeedbackDetail
  });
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
      note: "Generated from persisted runtime runs, reviewer feedback, and safe review-link metadata. No password hashes, private keys, link tokens, raw prompts, or raw tool payloads are included."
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
      openFeedback: openReviewSignals.length,
      openReviewSignals: openReviewSignals.length,
      openReviewerObjections: openReviewerObjections.length,
      resolvedFeedback: reviewerFeedback.filter((item) => item.status === "resolved").length,
      reviewerSignal: feedbackSummary,
      reviewerCoverage,
      pendingReviewerInvitations,
      reviewLinkLedger,
      reviewerRubrics: reviewerRoleRubrics,
      missingProofThemes,
      scenarioCoverage,
      launchChecklist
    },
    reviewLoop: buildReviewLoopSnapshot({
      feedback: reviewerFeedback,
      reviewerCoverage,
      pendingReviewerInvitations,
      reviewLinkLedger,
      reviewerRubrics: reviewerRoleRubrics,
      launchChecklist,
      missingProofThemes,
      humanOnlyGaps,
      includeFeedbackDetail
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
          targetRole: item.targetRole,
          company: item.company,
          gapCategory: item.gapCategory,
          objection: item.blocker,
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
      "Record any startup, platform, CISO, security, or procurement approval or objection in the reviewer loop."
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

function buildReviewLoopSnapshot(input: {
  feedback: ReviewerFeedback[];
  reviewerCoverage: ReturnType<typeof summarizeReviewerCoverage>;
  pendingReviewerInvitations: ReturnType<typeof summarizePendingReviewerShares>;
  reviewLinkLedger: ReturnType<typeof buildReviewerShareLedger>;
  reviewerRubrics: typeof reviewerRoleRubrics;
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
    openObjections: openObjections.length,
    criticalOpenFeedback: criticalOpenFeedback.length,
    criticalOpenObjections: criticalOpenFeedback.length,
    resolvedFeedback: input.feedback.filter((item) => item.status === "resolved").length,
    unresolvedByPriority: {
      critical: openObjections.filter((item) => item.priority === "critical").length,
      high: openObjections.filter((item) => item.priority === "high").length,
      medium: openObjections.filter((item) => item.priority === "medium").length
    },
    resolvedImprovements: summarizeResolvedReviewerImprovements(input.missingProofThemes),
    improvementLedger: buildReviewerImprovementLedger(input.feedback, { includeReviewerDetail: input.includeFeedbackDetail }),
    pendingReviewerInvitations: input.pendingReviewerInvitations,
    reviewLinkLedger: input.reviewLinkLedger,
    reviewerRubrics: input.reviewerRubrics,
    nextReviewerTargets: buildNextReviewerTargets(input.reviewerCoverage, input.pendingReviewerInvitations),
    nextActions: [...checklistActions, ...feedbackActions],
    humanValidationRequired: input.humanOnlyGaps
  };
}
