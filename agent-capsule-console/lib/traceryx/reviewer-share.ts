import { reviewerCoverageRoles } from "@/lib/traceryx/reviewer-coverage";
import type { ReviewerFeedback, ReviewerShare } from "./types";

export type PublicReviewerShare = Omit<ReviewerShare, "tokenHash">;
export type PublicReviewerReceipt = {
  role: ReviewerFeedback["role"];
  targetRole?: ReviewerFeedback["role"];
  company: string;
  gapCategory?: ReviewerFeedback["gapCategory"];
  priority: ReviewerFeedback["priority"];
  verdict: NonNullable<ReviewerFeedback["verdict"]>;
  readinessScore: number;
  status: ReviewerFeedback["status"];
  source: NonNullable<ReviewerFeedback["source"]>;
  createdAt: string;
};

export function publicReviewerShare(share: ReviewerShare): PublicReviewerShare {
  return {
    id: share.id,
    orgId: share.orgId,
    createdByUserId: share.createdByUserId,
    label: share.label,
    targetRole: share.targetRole,
    createdAt: share.createdAt,
    expiresAt: share.expiresAt,
    lastViewedAt: share.lastViewedAt,
    disabledAt: share.disabledAt
  };
}

export function publicReviewerReceipt(feedback: ReviewerFeedback): PublicReviewerReceipt {
  return {
    role: feedback.role,
    company: feedback.company,
    gapCategory: feedback.gapCategory,
    targetRole: feedback.targetRole,
    priority: feedback.priority,
    verdict: feedback.verdict ?? "needs-changes",
    readinessScore: feedback.readinessScore ?? 3,
    status: feedback.status,
    source: feedback.source ?? "external-review",
    createdAt: feedback.createdAt
  };
}

export function summarizePendingReviewerShares(
  shares: Array<Pick<ReviewerShare, "id" | "targetRole" | "disabledAt" | "expiresAt" | "lastViewedAt">>,
  feedback: Array<Pick<ReviewerFeedback, "shareId" | "createdAt">> = []
) {
  const nowMs = Date.now();
  const respondedShareIds = new Set(feedback.map((item) => item.shareId).filter((shareId): shareId is string => Boolean(shareId)));
  const pendingByRole = new Map<NonNullable<ReviewerShare["targetRole"]>, { activeLinks: number; lastViewedAt?: string; latestExpiresAt?: string }>();
  const sharesById = new Map(shares.map((share) => [share.id, share]));
  const respondedByRole = new Map<NonNullable<ReviewerShare["targetRole"]>, { respondedShareIds: Set<string>; responses: number; lastRespondedAt?: string }>();
  shares.forEach((share) => {
    if (!share.targetRole || share.disabledAt || respondedShareIds.has(share.id) || Date.parse(share.expiresAt) <= nowMs) return;
    const current = pendingByRole.get(share.targetRole) ?? { activeLinks: 0 };
    const lastViewedAt = [current.lastViewedAt, share.lastViewedAt].filter((value): value is string => Boolean(value)).sort().at(-1);
    const latestExpiresAt = [current.latestExpiresAt, share.expiresAt].filter((value): value is string => Boolean(value)).sort().at(-1);
    pendingByRole.set(share.targetRole, {
      activeLinks: current.activeLinks + 1,
      lastViewedAt,
      latestExpiresAt
    });
  });
  feedback.forEach((item) => {
    if (!item.shareId) return;
    const share = sharesById.get(item.shareId);
    if (!share?.targetRole) return;
    const current = respondedByRole.get(share.targetRole) ?? { respondedShareIds: new Set<string>(), responses: 0 };
    current.respondedShareIds.add(item.shareId);
    current.responses += 1;
    current.lastRespondedAt = [current.lastRespondedAt, item.createdAt].filter((value): value is string => Boolean(value)).sort().at(-1);
    respondedByRole.set(share.targetRole, current);
  });
  const roles = reviewerCoverageRoles
    .map((role) => {
      const pending = pendingByRole.get(role.role);
      return pending ? { role: role.role, label: role.label, ...pending } : null;
    })
    .filter((role): role is NonNullable<typeof role> => Boolean(role));
  const respondedRoles = reviewerCoverageRoles
    .map((role) => {
      const responded = respondedByRole.get(role.role);
      return responded
        ? {
            role: role.role,
            label: role.label,
            respondedLinks: responded.respondedShareIds.size,
            responses: responded.responses,
            lastRespondedAt: responded.lastRespondedAt
          }
        : null;
    })
    .filter((role): role is NonNullable<typeof role> => Boolean(role));
  return {
    activeLinks: roles.reduce((total, role) => total + role.activeLinks, 0),
    respondedLinks: respondedRoles.reduce((total, role) => total + role.respondedLinks, 0),
    roles,
    respondedRoles
  };
}

export function buildReviewerShareLedger(
  shares: Array<Pick<ReviewerShare, "id" | "label" | "targetRole" | "createdAt" | "disabledAt" | "expiresAt" | "lastViewedAt">>,
  feedback: Array<Pick<ReviewerFeedback, "shareId" | "company" | "role" | "targetRole" | "verdict" | "readinessScore" | "source" | "status" | "createdAt">> = [],
  options?: { includeResponseDetail?: boolean }
) {
  const nowMs = Date.now();
  const responseByShareId = new Map<string, (typeof feedback)[number]>();
  feedback.forEach((item) => {
    if (item.shareId && !responseByShareId.has(item.shareId)) responseByShareId.set(item.shareId, item);
  });
  const links = shares.map((share) => {
    const response = responseByShareId.get(share.id);
    const status = share.disabledAt
      ? "disabled"
      : response
        ? "responded"
        : Date.parse(share.expiresAt) <= nowMs
          ? "expired"
          : "awaiting-response";
    return {
      shareId: share.id,
      label: share.label,
      targetRole: share.targetRole,
      status,
      responseRecorded: Boolean(response),
      createdAt: share.createdAt,
      expiresAt: share.expiresAt,
      lastViewedAt: share.lastViewedAt,
      disabledAt: share.disabledAt,
      response: response && options?.includeResponseDetail !== false
        ? {
            company: response.company,
            role: response.role,
            targetRole: response.targetRole,
            verdict: response.verdict ?? "needs-changes",
            readinessScore: response.readinessScore ?? 3,
            source: response.source ?? "external-review",
            status: response.status,
            createdAt: response.createdAt
          }
        : undefined
    };
  });
  return {
    totalLinks: links.length,
    awaitingResponseLinks: links.filter((link) => link.status === "awaiting-response").length,
    respondedLinks: links.filter((link) => link.responseRecorded).length,
    disabledLinks: links.filter((link) => link.status === "disabled").length,
    expiredLinks: links.filter((link) => link.status === "expired").length,
    links
  };
}
