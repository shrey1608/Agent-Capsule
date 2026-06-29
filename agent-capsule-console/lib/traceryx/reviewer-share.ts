import { reviewerCoverageRoles } from "@/lib/traceryx/reviewer-coverage";
import type { ReviewerShare } from "./types";

export type PublicReviewerShare = Omit<ReviewerShare, "tokenHash">;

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

export function summarizePendingReviewerShares(shares: Array<Pick<ReviewerShare, "targetRole" | "disabledAt" | "expiresAt" | "lastViewedAt">>) {
  const nowMs = Date.now();
  const pendingByRole = new Map<NonNullable<ReviewerShare["targetRole"]>, { activeLinks: number; lastViewedAt?: string; latestExpiresAt?: string }>();
  shares.forEach((share) => {
    if (!share.targetRole || share.disabledAt || Date.parse(share.expiresAt) <= nowMs) return;
    const current = pendingByRole.get(share.targetRole) ?? { activeLinks: 0 };
    const lastViewedAt = [current.lastViewedAt, share.lastViewedAt].filter((value): value is string => Boolean(value)).sort().at(-1);
    const latestExpiresAt = [current.latestExpiresAt, share.expiresAt].filter((value): value is string => Boolean(value)).sort().at(-1);
    pendingByRole.set(share.targetRole, {
      activeLinks: current.activeLinks + 1,
      lastViewedAt,
      latestExpiresAt
    });
  });
  const roles = reviewerCoverageRoles
    .map((role) => {
      const pending = pendingByRole.get(role.role);
      return pending ? { role: role.role, label: role.label, ...pending } : null;
    })
    .filter((role): role is NonNullable<typeof role> => Boolean(role));
  return {
    activeLinks: roles.reduce((total, role) => total + role.activeLinks, 0),
    roles
  };
}
