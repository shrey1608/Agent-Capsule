import type { EvidencePacket, RuntimeRun } from "@/lib/traceryx/types";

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

export function buildReviewLaunchChecklist(runs: RuntimeRun[], evidencePackets: EvidencePacket[]) {
  const coverage = summarizeScenarioCoverage(runs);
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
    }
  ] as const;
}

export function canCreateExternalReview(runs: RuntimeRun[], evidencePackets: EvidencePacket[]) {
  return buildReviewLaunchChecklist(runs, evidencePackets).every((item) => item.status === "ready");
}
