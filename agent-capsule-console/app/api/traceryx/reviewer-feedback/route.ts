import { NextResponse } from "next/server";
import { z } from "zod";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { id } from "@/lib/traceryx/crypto";
import { listReviewerFeedback, saveReviewerFeedback } from "@/lib/traceryx/store";
import type { ReviewerFeedback } from "@/lib/traceryx/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const feedbackSchema = z.object({
  role: z.enum(["startup-founder", "ciso-buyer", "platform-engineer", "security-reviewer", "procurement"]),
  company: z.string().trim().min(2).max(120),
  blocker: z.string().trim().min(8).max(700),
  requestedProof: z.string().trim().min(4).max(500),
  priority: z.enum(["critical", "high", "medium"])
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
      blocker: body.blocker,
      requestedProof: body.requestedProof,
      priority: body.priority,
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
