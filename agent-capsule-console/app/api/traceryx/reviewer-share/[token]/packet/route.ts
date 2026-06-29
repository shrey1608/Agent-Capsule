import { NextResponse } from "next/server";

import { getReviewerRoleRubric } from "@/lib/traceryx/reviewer-coverage";
import { buildReviewerPacket } from "@/lib/traceryx/reviewer-packet";
import { getReviewerShareByToken, recordReviewerShareView } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_request: Request, context: { params: Promise<{ token: string }> }) {
  const { token } = await context.params;
  const share = await getReviewerShareByToken(token);
  if (!share) return NextResponse.json({ error: "Review link is invalid or expired." }, { status: 404 });
  await recordReviewerShareView(share.id);
  const packet = await buildReviewerPacket(share.orgId, {
    includeFeedbackDetail: false,
    includeEvidenceDownloadPath: false
  });
  const shareContext = {
    shareId: share.id,
    label: share.label,
    targetRole: share.targetRole,
    reviewerRubric: getReviewerRoleRubric(share.targetRole),
    expiresAt: share.expiresAt,
    generatedFor: "external-review-link" as const
  };
  return new NextResponse(JSON.stringify({ ...packet, shareContext }, null, 2), {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "content-disposition": `attachment; filename="traceryx-public-review-packet-${share.id}.json"`
    }
  });
}
