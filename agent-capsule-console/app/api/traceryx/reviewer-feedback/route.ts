import { NextResponse } from "next/server";
import { z } from "zod";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { id } from "@/lib/traceryx/crypto";
import { parseReviewerFeedbackInput } from "@/lib/traceryx/reviewer-feedback-input";
import { listReviewerFeedback, saveReviewerFeedback, updateReviewerFeedback } from "@/lib/traceryx/store";
import type { ReviewerFeedback } from "@/lib/traceryx/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const feedbackUpdateSchema = z.object({
  id: z.string().min(1),
  status: z.enum(["open", "triaged", "resolved"]),
  resolution: z.string().trim().max(700).optional()
});

export async function GET() {
  try {
    const session = await requireRuntimeSession();
    return NextResponse.json({ feedback: await listReviewerFeedback(session.orgId) });
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}

export async function POST(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const body = parseReviewerFeedbackInput(await request.json());
    const feedback: ReviewerFeedback = {
      id: id("fb"),
      orgId: session.orgId,
      userId: session.userId,
      source: "dashboard",
      role: body.role,
      company: body.company,
      gapCategory: body.gapCategory,
      blocker: body.blocker,
      requestedProof: body.requestedProof,
      priority: body.priority,
      verdict: body.verdict,
      readinessScore: body.readinessScore,
      status: "open",
      createdAt: new Date().toISOString()
    };
    await saveReviewerFeedback(feedback);
    return NextResponse.json({ feedback });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Feedback submission failed." },
      { status: 400 }
    );
  }
}

export async function PATCH(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const body = feedbackUpdateSchema.parse(await request.json());
    const feedback = await updateReviewerFeedback({
      orgId: session.orgId,
      feedbackId: body.id,
      status: body.status,
      resolution: body.resolution
    });
    if (!feedback) return NextResponse.json({ error: "Feedback not found." }, { status: 404 });
    return NextResponse.json({ feedback });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Feedback update failed." },
      { status: 400 }
    );
  }
}
