import { NextResponse } from "next/server";

import { parseReviewerFeedbackInput } from "@/lib/traceryx/reviewer-feedback-input";
import { ReviewerShareAlreadyRespondedError, saveExternalReviewerFeedback } from "@/lib/traceryx/store";
import type { ReviewerFeedback } from "@/lib/traceryx/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request, context: { params: Promise<{ token: string }> }) {
  try {
    const { token } = await context.params;
    const body = parseReviewerFeedbackInput(await request.json());
    const feedback = await saveExternalReviewerFeedback(token, body);
    if (!feedback) return NextResponse.json({ error: "Review link is invalid or expired." }, { status: 404 });
    return NextResponse.json({ receipt: publicReviewerReceipt(feedback) });
  } catch (error) {
    if (error instanceof ReviewerShareAlreadyRespondedError) {
      return NextResponse.json({ error: error.message }, { status: 409 });
    }
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Feedback submission failed." },
      { status: 400 }
    );
  }
}

function publicReviewerReceipt(feedback: ReviewerFeedback) {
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
