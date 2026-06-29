import { NextResponse } from "next/server";
import { z } from "zod";

import { reviewerGapCategoryIds } from "@/lib/traceryx/reviewer-gaps";
import { saveExternalReviewerFeedback } from "@/lib/traceryx/store";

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

export async function POST(request: Request, context: { params: Promise<{ token: string }> }) {
  try {
    const { token } = await context.params;
    const body = feedbackSchema.parse(await request.json());
    const feedback = await saveExternalReviewerFeedback(token, body);
    if (!feedback) return NextResponse.json({ error: "Review link is invalid or expired." }, { status: 404 });
    return NextResponse.json({ feedback });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Feedback submission failed." },
      { status: 400 }
    );
  }
}
