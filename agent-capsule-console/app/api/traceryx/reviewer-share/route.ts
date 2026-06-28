import { NextResponse } from "next/server";
import { z } from "zod";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { buildReviewLaunchChecklist, canCreateExternalReview } from "@/lib/traceryx/review-readiness";
import { createReviewerShare, listEvidencePackets, listReviewerShares, listRuntimeRuns } from "@/lib/traceryx/store";
import type { ReviewerShare } from "@/lib/traceryx/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const shareSchema = z.object({
  label: z.string().trim().min(2).max(120).optional(),
  expiresInDays: z.number().int().min(1).max(90).optional()
});

export async function GET() {
  try {
    const session = await requireRuntimeSession();
    const shares = await listReviewerShares(session.orgId);
    return NextResponse.json({ shares: shares.map(publicShare) });
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}

export async function POST(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const body = shareSchema.parse(await request.json().catch(() => ({})));
    const [runs, evidencePackets] = await Promise.all([
      listRuntimeRuns(session.orgId),
      listEvidencePackets(session.orgId)
    ]);
    if (!canCreateExternalReview(runs, evidencePackets)) {
      return NextResponse.json({
        error: "Run one allowed scenario and one containment scenario before creating an external review link.",
        checklist: buildReviewLaunchChecklist(runs, evidencePackets)
      }, { status: 409 });
    }
    const { share, token } = await createReviewerShare({
      orgId: session.orgId,
      createdByUserId: session.userId,
      label: body.label,
      expiresInDays: body.expiresInDays
    });
    return NextResponse.json({ share: publicShare(share), reviewPath: `/runtime/review/${token}` });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Could not create review link." },
      { status: 400 }
    );
  }
}

function publicShare(share: ReviewerShare) {
  const { tokenHash: _tokenHash, ...safeShare } = share;
  return safeShare;
}
