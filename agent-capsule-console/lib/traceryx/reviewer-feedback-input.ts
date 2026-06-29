import { z } from "zod";

import { reviewerGapCategoryIds } from "@/lib/traceryx/reviewer-gaps";

const reviewerFeedbackInputSchema = z.object({
  role: z.enum(["startup-founder", "ciso-buyer", "platform-engineer", "security-reviewer", "procurement"]),
  company: z.string().trim().min(2).max(120),
  gapCategory: z.enum(reviewerGapCategoryIds).default("runtime-evidence"),
  blocker: z.string().trim().max(700).optional().default(""),
  requestedProof: z.string().trim().max(500).optional().default(""),
  priority: z.enum(["critical", "high", "medium"]).default("high"),
  verdict: z.enum(["approve", "needs-changes", "blocked"]).default("needs-changes"),
  readinessScore: z.coerce.number().int().min(1).max(5).default(3)
}).superRefine((input, context) => {
  if (input.verdict === "approve") return;
  if (input.blocker.length < 8) {
    context.addIssue({
      code: "custom",
      message: "Describe the blocker before submitting an objection.",
      path: ["blocker"]
    });
  }
  if (input.requestedProof.length < 4) {
    context.addIssue({
      code: "custom",
      message: "Describe the requested proof before submitting an objection.",
      path: ["requestedProof"]
    });
  }
});

export function parseReviewerFeedbackInput(input: unknown) {
  const feedback = reviewerFeedbackInputSchema.parse(input);
  if (feedback.verdict !== "approve") return feedback;
  return {
    ...feedback,
    blocker: feedback.blocker || "Approved after reviewing the external TracerYX evidence.",
    requestedProof: feedback.requestedProof || "Reviewer reported no blocking missing proof in this review round.",
    priority: "medium" as const
  };
}
