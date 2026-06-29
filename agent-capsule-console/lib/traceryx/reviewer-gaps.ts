export const reviewerGapCategoryIds = [
  "runtime-evidence",
  "boundary-containment",
  "compliance-mapping",
  "integration-deployment",
  "commercial-proof",
  "confidential-compute"
] as const;

export type ReviewerGapCategory = (typeof reviewerGapCategoryIds)[number];

export const reviewerGapCategories: Array<{
  id: ReviewerGapCategory;
  label: string;
  proofPrompt: string;
}> = [
  {
    id: "runtime-evidence",
    label: "Runtime evidence",
    proofPrompt: "Lineage, egress ledger, OTel export, or signed packet evidence is missing or unclear."
  },
  {
    id: "boundary-containment",
    label: "Boundary containment",
    proofPrompt: "The reviewer needs proof that unsafe tool calls are blocked or redacted before execution."
  },
  {
    id: "compliance-mapping",
    label: "Compliance mapping",
    proofPrompt: "The reviewer needs clearer SOC 2, GDPR, PCI-DSS, or EU AI Act control mapping."
  },
  {
    id: "integration-deployment",
    label: "Integration and deployment",
    proofPrompt: "The reviewer needs deployment, database, VPC, sidecar, or observability integration detail."
  },
  {
    id: "commercial-proof",
    label: "Customer proof",
    proofPrompt: "The reviewer needs real design-partner names, logos, references, or production metrics."
  },
  {
    id: "confidential-compute",
    label: "Confidential compute",
    proofPrompt: "The reviewer needs real CPU/GPU TEE attestation and attestation-gated key release proof."
  }
];

type ReviewerGapThemeFeedback = {
  gapCategory?: ReviewerGapCategory;
  role: string;
  priority: "critical" | "high" | "medium";
  status: "open" | "triaged" | "resolved";
  verdict?: "approve" | "needs-changes" | "blocked";
};

type ReviewerImprovementFeedback = ReviewerGapThemeFeedback & {
  id: string;
  company: string;
  blocker: string;
  requestedProof: string;
  source?: "dashboard" | "external-review";
  resolution?: string;
  readinessScore?: number;
  createdAt: string;
  updatedAt?: string;
  resolvedAt?: string;
};

export function isReviewerObjection(feedback: { verdict?: "approve" | "needs-changes" | "blocked" }) {
  return feedback.verdict !== "approve";
}

export function isOpenReviewerObjection(feedback: { status: "open" | "triaged" | "resolved"; verdict?: "approve" | "needs-changes" | "blocked" }) {
  return feedback.status !== "resolved" && isReviewerObjection(feedback);
}

export function reviewerGapCategoryLabel(category?: ReviewerGapCategory) {
  return reviewerGapCategories.find((item) => item.id === category)?.label ?? "Unclassified";
}

export function summarizeReviewerGapThemes(feedback: ReviewerGapThemeFeedback[]) {
  return reviewerGapCategories
    .map((category) => {
      const rows = feedback.filter((item) => item.gapCategory === category.id && isReviewerObjection(item));
      return {
        category: category.id,
        label: category.label,
        proofPrompt: category.proofPrompt,
        total: rows.length,
        open: rows.filter((item) => item.status !== "resolved").length,
        resolved: rows.filter((item) => item.status === "resolved").length,
        critical: rows.filter((item) => item.priority === "critical").length,
        blocked: rows.filter((item) => item.verdict === "blocked").length,
        roles: Array.from(new Set(rows.map((item) => item.role))).sort()
      };
    })
    .filter((theme) => theme.total > 0)
    .sort((a, b) => b.open - a.open || b.critical - a.critical || b.total - a.total || a.label.localeCompare(b.label));
}

export function summarizeResolvedReviewerImprovements(themes: ReturnType<typeof summarizeReviewerGapThemes>) {
  return themes.filter((theme) => theme.resolved > 0).map((theme) => ({
    type: "missing-proof-theme" as const,
    gapCategory: theme.category,
    label: theme.label,
    proofPrompt: theme.proofPrompt,
    total: theme.total,
    resolved: theme.resolved,
    open: theme.open,
    status: theme.open > 0 ? "partially-resolved" : "resolved",
    evidence: theme.open > 0
      ? `${theme.resolved} resolved with ${theme.open} still open.`
      : `${theme.resolved} resolved and no open objection remains.`
  }));
}

export function buildReviewerImprovementLedger(feedback: ReviewerImprovementFeedback[], options?: { includeReviewerDetail?: boolean }) {
  return feedback
    .filter((item) => item.status === "resolved" && isReviewerObjection(item) && Boolean(item.resolution?.trim()))
    .sort((a, b) => (b.resolvedAt ?? b.updatedAt ?? b.createdAt).localeCompare(a.resolvedAt ?? a.updatedAt ?? a.createdAt))
    .map((item) => {
      const label = reviewerGapCategoryLabel(item.gapCategory);
      return {
        type: "reviewer-improvement" as const,
        id: item.id,
        gapCategory: item.gapCategory,
        label,
        reviewerRole: item.role,
        source: item.source ?? "dashboard",
        priority: item.priority,
        verdict: item.verdict ?? "needs-changes",
        requestedProof: item.requestedProof,
        resolution: item.resolution?.trim() ?? "",
        status: "resolved" as const,
        readinessScore: item.readinessScore,
        resolvedAt: item.resolvedAt ?? item.updatedAt ?? item.createdAt,
        evidence: `Resolved ${label} objection with reviewer-visible resolution evidence.`,
        company: options?.includeReviewerDetail ? item.company : undefined,
        objection: options?.includeReviewerDetail ? item.blocker : undefined,
        blocker: options?.includeReviewerDetail ? item.blocker : undefined
      };
    });
}
