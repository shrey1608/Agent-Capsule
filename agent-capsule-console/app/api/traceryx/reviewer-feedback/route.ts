import { NextResponse } from "next/server";
import { z } from "zod";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { id } from "@/lib/traceryx/crypto";
import { reviewerGapCategoryIds } from "@/lib/traceryx/reviewer-gaps";
import { listReviewerFeedback, saveReviewerFeedback, updateReviewerFeedback } from "@/lib/traceryx/store";
import type { ReviewerFeedback } from "@/lib/traceryx/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const feedbackSchema = z.object({
  role: z.enum(["startup-founder", "ciso-buyer", "platform-engineer", "security-reviewer", "procurement"]),
  company: z.string().trim().min(2).max(120),
  gapCategory: z.enum(reviewerGapCategoryIds).default("runtime-evidence"),
  blocker: z.string().trim().min(8).max(700),
  requestedProof: z.string().trim().min(4).max(500),
  priority: z.enum(["critical", "high", "medium"]),
  verdict: z.enum(["approve", "needs-changes", "blocked"]).default("needs-changes"),
  readinessScore: z.coerce.number().int().min(1).max(5).default(3)
});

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
    const body = feedbackSchema.parse(await request.json());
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
