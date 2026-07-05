import { isOpenReviewerObjection, isReviewerObjection } from "@/lib/traceryx/reviewer-gaps";
import type { ReviewerFeedback, ReviewerRole } from "@/lib/traceryx/types";

export const reviewerCoverageRoles: Array<{ role: ReviewerRole; label: string }> = [
  { role: "startup-founder", label: "Startup founder" },
  { role: "ciso-buyer", label: "CISO buyer" },
  { role: "platform-engineer", label: "Agent-platform founder" },
  { role: "security-reviewer", label: "Security reviewer" },
  { role: "procurement", label: "Procurement" }
];

export type ReviewerRoleRubric = {
  role: ReviewerRole;
  label: string;
  reviewFocus: string;
  approvalBar: string;
  challengeQuestions: string[];
  missingProofPrompts: string[];
};

export const reviewerRoleRubrics: ReviewerRoleRubric[] = [
  {
    role: "startup-founder",
    label: "Startup founder",
    reviewFocus: "Decide whether the problem, deployment path, and buyer proof are strong enough for a design-partner pilot.",
    approvalBar: "Approve only if the packet proves a real runtime security wedge and clearly labels any human-only customer proof.",
    challengeQuestions: [
      "Would this remove enough security-review friction to justify a pilot?",
      "What design-partner, integration, or usage proof is still missing?",
      "Does any metric, logo, SOC 2, or confidential-compute claim sound unsupported?"
    ],
    missingProofPrompts: [
      "Named design-partner interest or a clear human-only note that no real logos are claimed.",
      "Concrete VPC sidecar or inline boundary integration path for a first production agent.",
      "Signed evidence for at least one allowed run and one blocked boundary run."
    ]
  },
  {
    role: "ciso-buyer",
    label: "CISO buyer",
    reviewFocus: "Decide whether TracerYX gives security leadership enough containment and audit proof to unblock enterprise AI agents.",
    approvalBar: "Approve only if boundary enforcement, policy controls, and signed evidence are specific enough for a security-review packet.",
    challengeQuestions: [
      "Can the packet prove TracerYX stops unsafe agent actions instead of only observing them?",
      "Are data classes, dispositions, destinations, and control mappings inspectable enough for audit?",
      "Which security-review objection would still block vendor approval?"
    ],
    missingProofPrompts: [
      "Policy decisions that show allowed, redacted, hashed, and blocked boundary outcomes.",
      "Signed evidence with public verification and key provenance.",
      "Clear SOC 2-aligned control mapping without claiming a Type II report."
    ]
  },
  {
    role: "platform-engineer",
    label: "Agent-platform founder",
    reviewFocus: "Decide whether the runtime model can integrate with real agent stacks without replacing existing observability.",
    approvalBar: "Approve only if the OTel shape, tool-call interception, and deployment path are credible for production teams.",
    challengeQuestions: [
      "Can this sit beside existing observability, DLP, and GRC tools through OpenTelemetry?",
      "Is the tool-call boundary explicit enough to intercept before egress happens?",
      "What production integration detail is missing before an engineer can try it?"
    ],
    missingProofPrompts: [
      "OTel-shaped export for a persisted run.",
      "Documented VPC sidecar, inline boundary, or proxy integration path.",
      "Evidence that raw prompts and raw tool payloads are excluded from safe packets."
    ]
  },
  {
    role: "security-reviewer",
    label: "Security reviewer",
    reviewFocus: "Decide whether the packet is safe to share and cryptographically strong enough for independent verification.",
    approvalBar: "Approve only if secrets stay out of public packets and signatures, hashes, and auth boundaries are verifiable.",
    challengeQuestions: [
      "Can a reviewer verify the evidence without private keys, tokens, passwords, raw prompts, or raw tool payloads?",
      "Are redaction, hashing, and blocked egress outcomes deterministic and inspectable?",
      "What abuse path remains for review links, sessions, or packet downloads?"
    ],
    missingProofPrompts: [
      "Public key endpoint and unauthenticated verification path.",
      "Safe packet metadata proving no token hashes or private keys are exposed.",
      "One-time external review response behavior for each review link."
    ]
  },
  {
    role: "procurement",
    label: "Procurement",
    reviewFocus: "Decide whether the claims, compliance posture, and human-only milestones are clean enough for vendor diligence.",
    approvalBar: "Approve only if current capabilities are separated from roadmap claims and missing enterprise artifacts are explicit.",
    challengeQuestions: [
      "Which missing artifact would block procurement or legal review?",
      "Are SOC 2, customer logos, deployment architecture, and TEE attestation claims honest?",
      "Can a buyer export enough evidence to attach to a diligence workflow?"
    ],
    missingProofPrompts: [
      "Human-supplied SOC 2 Type II status or a clear SOC 2-aligned-only statement.",
      "Actual deployment architecture if it differs from the documented sidecar path.",
      "Real CPU/GPU TEE attestation before any confidential-compute capability claim."
    ]
  }
];

export function getReviewerRoleRubric(role?: ReviewerRole) {
  return reviewerRoleRubrics.find((rubric) => rubric.role === role);
}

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

type PendingReviewerInvitations = {
  roles: Array<{ role: ReviewerRole; activeLinks: number }>;
};

export function buildNextReviewerTargets(reviewerCoverage: ReturnType<typeof summarizeReviewerCoverage>, pendingReviewerInvitations?: PendingReviewerInvitations) {
  const pendingByRole = new Map(pendingReviewerInvitations?.roles.map((role) => [role.role, role.activeLinks]) ?? []);
  return reviewerCoverage.roles
    .filter((role) => role.openObjections > 0 || role.external === 0)
    .map((role) => {
      const hasNoSignals = role.total === 0;
      const needsObjectionFollowUp = role.openObjections > 0;
      const pendingExternalLinks = pendingByRole.get(role.role) ?? 0;
      const hasPendingExternalInvite = pendingExternalLinks > 0;
      return {
        role: role.role,
        label: role.label,
        status: needsObjectionFollowUp ? "needs-follow-up" : hasPendingExternalInvite ? "awaiting-external-response" : hasNoSignals ? "missing" : "needs-external-review",
        priority: needsObjectionFollowUp || (!hasPendingExternalInvite && hasNoSignals) ? "high" : "medium",
        totalSignals: role.total,
        externalSignals: role.external,
        openObjections: role.openObjections,
        pendingExternalLinks,
        reason: needsObjectionFollowUp
          ? `${role.openObjections} open objection${role.openObjections === 1 ? "" : "s"} still need follow-up for this role.`
          : hasPendingExternalInvite
            ? hasNoSignals
              ? `${role.label} has an active external review link but no response yet.`
              : `${role.label} has dashboard feedback and an active external review link awaiting response.`
          : hasNoSignals
            ? `No ${role.label} signal has been recorded yet.`
            : `${role.label} has only dashboard feedback; invite an external reviewer for this role.`,
        requestedProof: needsObjectionFollowUp
          ? "Resolve the open objection, then ask this reviewer persona to inspect the updated packet."
          : hasPendingExternalInvite
            ? "Wait for the invited reviewer to approve or record concrete missing proof, or send another link if needed."
          : hasNoSignals
            ? "Invite this reviewer persona to inspect the safe packet and record an approval or concrete missing proof."
            : "Send the external review link to this persona and capture their approval or concrete objection."
      };
    });
}
