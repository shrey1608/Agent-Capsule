import { NextResponse } from "next/server";
import { z } from "zod";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { buildReviewLaunchChecklist, canCreateExternalReview } from "@/lib/traceryx/review-readiness";
import { publicReviewerShare } from "@/lib/traceryx/reviewer-share";
import { createReviewerShare, disableReviewerShare, listEvidencePackets, listReviewerFeedback, listReviewerShares, listRuntimeRuns } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const shareSchema = z.object({
  label: z.string().trim().min(2).max(120).optional(),
  targetRole: z.enum(["startup-founder", "ciso-buyer", "platform-engineer", "security-reviewer", "procurement"]).optional(),
  expiresInDays: z.number().int().min(1).max(90).optional()
});

const shareUpdateSchema = z.object({
  id: z.string().min(1),
  disabled: z.literal(true)
});

export async function GET() {
  try {
    const session = await requireRuntimeSession();
    const shares = await listReviewerShares(session.orgId);
    return NextResponse.json({ shares: shares.map(publicReviewerShare) });
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}

export async function POST(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const rawBody = await request.text();
    const parsedBody = rawBody.trim() ? JSON.parse(rawBody) : {};
    const body = shareSchema.parse(parsedBody ?? {});
    const [runs, evidencePackets, reviewerFeedback] = await Promise.all([
      listRuntimeRuns(session.orgId),
      listEvidencePackets(session.orgId),
      listReviewerFeedback(session.orgId)
    ]);
    if (!canCreateExternalReview(runs, evidencePackets, reviewerFeedback)) {
      return NextResponse.json({
        error: "Clear the external review launch checklist before creating a review link.",
        checklist: buildReviewLaunchChecklist(runs, evidencePackets, reviewerFeedback)
      }, { status: 409 });
    }
    const { share, token } = await createReviewerShare({
      orgId: session.orgId,
      createdByUserId: session.userId,
      label: body.label,
      targetRole: body.targetRole,
      expiresInDays: body.expiresInDays
    });
    return NextResponse.json({ share: publicReviewerShare(share), reviewPath: `/runtime/review/${token}` });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Could not create review link." },
      { status: 400 }
    );
  }
}

export async function PATCH(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const body = shareUpdateSchema.parse(await request.json());
    const share = await disableReviewerShare({ orgId: session.orgId, shareId: body.id });
    if (!share) return NextResponse.json({ error: "Review link not found." }, { status: 404 });
    return NextResponse.json({ share: publicReviewerShare(share) });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Could not update review link." },
      { status: 400 }
    );
  }
}
