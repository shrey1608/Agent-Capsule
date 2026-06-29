import { isOpenReviewerObjection, isReviewerObjection } from "@/lib/traceryx/reviewer-gaps";
import type { ReviewerFeedback, ReviewerRole } from "@/lib/traceryx/types";

export const reviewerCoverageRoles: Array<{ role: ReviewerRole; label: string }> = [
  { role: "startup-founder", label: "Startup founder" },
  { role: "ciso-buyer", label: "CISO buyer" },
  { role: "platform-engineer", label: "Agent-platform founder" },
  { role: "security-reviewer", label: "Security reviewer" },
  { role: "procurement", label: "Procurement" }
];

export function summarizeReviewerCoverage(feedback: ReviewerFeedback[]) {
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

export function buildNextReviewerTargets(reviewerCoverage: ReturnType<typeof summarizeReviewerCoverage>) {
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
            : "Send the external review link to this persona and capture their approval or concrete objection."
      };
    });
}
