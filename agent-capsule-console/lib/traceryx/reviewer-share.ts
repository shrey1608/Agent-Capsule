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
