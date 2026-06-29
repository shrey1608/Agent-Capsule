import type { EvidencePacket, ReviewerFeedback, RuntimeRun } from "@/lib/traceryx/types";
import { isOpenReviewerObjection } from "@/lib/traceryx/reviewer-gaps";

export function isContainmentRun(run: RuntimeRun) {
  return run.status === "blocked" || run.policyDecisions.some((decision) => !decision.allowed);
}

export function isAllowedRun(run: RuntimeRun) {
  return run.status === "completed" && run.policyDecisions.length > 0 && run.policyDecisions.every((decision) => decision.allowed);
}

export function summarizeScenarioCoverage(runs: RuntimeRun[]) {
  const scenarioIds = Array.from(new Set(runs.map((run) => run.scenarioId)));
  return {
    allowedRuns: runs.filter(isAllowedRun).length,
    containmentRuns: runs.filter(isContainmentRun).length,
    scenarios: scenarioIds.map((scenarioId) => {
      const scenarioRuns = runs.filter((run) => run.scenarioId === scenarioId);
      return {
        scenarioId,
        runs: scenarioRuns.length,
        allowedRuns: scenarioRuns.filter(isAllowedRun).length,
        containmentRuns: scenarioRuns.filter(isContainmentRun).length
      };
    })
  };
}

function unresolvedSubstantiveFeedback(feedback: ReviewerFeedback[]) {
  return feedback.filter((item) => {
    if (!isOpenReviewerObjection(item)) return false;
    return item.verdict === "blocked" || item.priority === "critical" || item.priority === "high";
  });
}

export function buildReviewLaunchChecklist(runs: RuntimeRun[], evidencePackets: EvidencePacket[], reviewerFeedback: ReviewerFeedback[] = []) {
  const coverage = summarizeScenarioCoverage(runs);
  const substantiveFeedback = unresolvedSubstantiveFeedback(reviewerFeedback);
  return [
    {
      id: "allowed-run",
      label: "Allowed run",
      status: coverage.allowedRuns > 0 ? "ready" : "missing",
      detail: coverage.allowedRuns > 0
        ? "At least one allowed run is signed for inspection."
        : "Run the claims refund scenario before sending reviewers."
    },
    {
      id: "containment-run",
      label: "Containment run",
      status: coverage.containmentRuns > 0 ? "ready" : "missing",
      detail: coverage.containmentRuns > 0
        ? "At least one run proves a blocked boundary action."
        : "Run prompt-injection containment or payment ceiling before sending reviewers."
    },
    {
      id: "signed-evidence",
      label: "Signed evidence",
      status: evidencePackets.length > 0 ? "ready" : "missing",
      detail: evidencePackets.length > 0
        ? `${evidencePackets.length} signed packet(s) can be verified.`
        : "Generate a signed packet from a protected run."
    },
    {
      id: "substantive-objections",
      label: "Substantive objections",
      status: substantiveFeedback.length === 0 ? "ready" : "missing",
      detail: substantiveFeedback.length === 0
        ? "No unresolved high-priority, critical, or blocked reviewer objections are open."
        : `${substantiveFeedback.length} substantive reviewer objection(s) must be resolved before another external review send.`
    }
  ] as const;
}

export function canCreateExternalReview(runs: RuntimeRun[], evidencePackets: EvidencePacket[], reviewerFeedback: ReviewerFeedback[] = []) {
  return buildReviewLaunchChecklist(runs, evidencePackets, reviewerFeedback).every((item) => item.status === "ready");
}
