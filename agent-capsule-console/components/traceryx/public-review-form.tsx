"use client";

import { Send } from "lucide-react";
import { useState } from "react";

import { reviewerCoverageRoles, type ReviewerRoleRubric } from "@/lib/traceryx/reviewer-coverage";
import { reviewerGapCategories, reviewerGapCategoryLabel } from "@/lib/traceryx/reviewer-gaps";
import type { PublicReviewerReceipt } from "@/lib/traceryx/reviewer-share";
import type { ReviewerFeedback } from "@/lib/traceryx/types";

export function PublicReviewForm({ token, targetRole, initialReceipt, rubric }: { token: string; targetRole?: ReviewerFeedback["role"]; initialReceipt?: PublicReviewerReceipt; rubric?: ReviewerRoleRubric }) {
  const [form, setForm] = useState<{
    role: ReviewerFeedback["role"];
    company: string;
    gapCategory: NonNullable<ReviewerFeedback["gapCategory"]>;
    blocker: string;
    requestedProof: string;
    priority: ReviewerFeedback["priority"];
    verdict: NonNullable<ReviewerFeedback["verdict"]>;
    readinessScore: number;
  }>({
    role: targetRole ?? "ciso-buyer",
    company: "",
    gapCategory: "runtime-evidence",
    blocker: "",
    requestedProof: "",
    priority: "high",
    verdict: "needs-changes",
    readinessScore: 3
  });
  const [status, setStatus] = useState<"idle" | "saving" | "saved" | "error">(initialReceipt ? "saved" : "idle");
  const [error, setError] = useState("");
  const [receipt, setReceipt] = useState<PublicReviewerReceipt | null>(initialReceipt ?? null);
  const isApproval = form.verdict === "approve";
  const isRoleLocked = Boolean(targetRole);

  function applyMissingProofPrompt(prompt: string) {
    setStatus("idle");
    setError("");
    setForm((current) => ({
      ...current,
      verdict: "needs-changes",
      priority: current.priority === "critical" ? "critical" : "high",
      readinessScore: Math.min(current.readinessScore, 2),
      requestedProof: prompt,
      blocker: `Missing proof: ${prompt}`
    }));
  }

  function updateVerdict(verdict: NonNullable<ReviewerFeedback["verdict"]>) {
    setForm((current) => verdict === "approve"
      ? {
          ...current,
          verdict,
          priority: "medium",
          blocker: "",
          requestedProof: ""
        }
      : { ...current, verdict });
  }

  async function submit() {
    setStatus("saving");
    setError("");
    setReceipt(null);
    const response = await fetch(`/api/traceryx/reviewer-share/${encodeURIComponent(token)}/feedback`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(form)
    });
    const payload = (await response.json()) as { receipt?: PublicReviewerReceipt; error?: string };
    if (!response.ok) {
      setStatus("error");
      setError(payload.error ?? "Feedback submission failed.");
      return;
    }
    setReceipt(payload.receipt ?? null);
    setStatus("saved");
    setForm((current) => ({ ...current, blocker: "", requestedProof: "" }));
  }

  return (
    <section className="rounded-lg border bg-white/85 p-5">
      <p className="font-mono text-xs font-semibold uppercase text-emerald-700">Reviewer response</p>
      <h2 className="mt-1 text-2xl font-semibold">Share approval or objections.</h2>
      {rubric && status !== "saved" ? <div className="mt-4 rounded-lg border bg-slate-50 p-3" data-public-review-prompt-actions><p className="text-sm font-semibold">Use a rubric prompt as missing proof</p><div className="mt-2 flex flex-wrap gap-2">{rubric.missingProofPrompts.map((prompt) => <button className="rounded-lg border bg-white px-3 py-2 text-left text-xs font-semibold text-slate-700" key={prompt} onClick={() => applyMissingProofPrompt(prompt)} type="button">Use proof prompt: {prompt}</button>)}</div></div> : null}
      <div className="mt-4 grid grid-cols-2 gap-3 max-md:grid-cols-1">
        <label className="grid gap-1 text-sm font-semibold">Reviewer role<select className="h-10 rounded-lg border px-2 disabled:bg-slate-100 disabled:text-slate-600" disabled={isRoleLocked} value={form.role} onChange={(event) => setForm((current) => ({ ...current, role: event.target.value as ReviewerFeedback["role"] }))}>{reviewerCoverageRoles.map((role) => <option key={role.role} value={role.role}>{role.label}</option>)}</select></label>
        <label className="grid gap-1 text-sm font-semibold">Company<input className="h-10 rounded-lg border px-2" value={form.company} onChange={(event) => setForm((current) => ({ ...current, company: event.target.value }))} /></label>
        <label className="grid gap-1 text-sm font-semibold">{isApproval ? "Evidence area" : "Missing proof area"}<select className="h-10 rounded-lg border px-2" value={form.gapCategory} onChange={(event) => setForm((current) => ({ ...current, gapCategory: event.target.value as NonNullable<ReviewerFeedback["gapCategory"]> }))}>{reviewerGapCategories.map((category) => <option key={category.id} value={category.id}>{category.label}</option>)}</select></label>
        {isApproval ? null : <label className="grid gap-1 text-sm font-semibold">Objection priority<select className="h-10 rounded-lg border px-2" value={form.priority} onChange={(event) => setForm((current) => ({ ...current, priority: event.target.value as ReviewerFeedback["priority"] }))}><option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option></select></label>}
        <div className="grid gap-1 text-sm font-semibold"><label htmlFor="public-review-verdict">Verdict</label><select className="h-10 rounded-lg border px-2" id="public-review-verdict" value={form.verdict} onChange={(event) => updateVerdict(event.target.value as NonNullable<ReviewerFeedback["verdict"]>)}><option value="approve">approve</option><option value="needs-changes">needs changes</option><option value="blocked">blocked</option></select></div>
        <div className="grid gap-1 text-sm font-semibold"><label htmlFor="public-review-score">Readiness score</label><input className="h-10 rounded-lg border px-2" id="public-review-score" max={5} min={1} type="number" value={form.readinessScore} onChange={(event) => setForm((current) => ({ ...current, readinessScore: Number(event.target.value) }))} /></div>
        <label className="grid gap-1 text-sm font-semibold">{isApproval ? "Evidence inspected" : "Requested proof"}<input className="h-10 rounded-lg border px-2" placeholder={isApproval ? "Optional" : ""} value={form.requestedProof} onChange={(event) => setForm((current) => ({ ...current, requestedProof: event.target.value }))} /></label>
        <label className="col-span-2 grid gap-1 text-sm font-semibold max-md:col-span-1">{isApproval ? "Approval note" : "Objection"}<textarea className="min-h-28 rounded-lg border p-2" placeholder={isApproval ? "Optional" : ""} value={form.blocker} onChange={(event) => setForm((current) => ({ ...current, blocker: event.target.value }))} /></label>
      </div>
      <button className="mt-4 inline-flex h-10 items-center gap-2 rounded-lg bg-slate-950 px-4 font-semibold text-white disabled:opacity-60" onClick={submit} disabled={status === "saving" || status === "saved"}><Send size={16} />{status === "saving" ? "Saving feedback" : status === "saved" ? "Feedback submitted" : "Submit feedback"}</button>
      {status === "saved" ? <div className="mt-3 grid gap-3 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-emerald-900"><p>{initialReceipt ? "Feedback already recorded for this review link." : "Feedback recorded. The product team can now see this review signal in the runtime workspace."}</p>{receipt ? <div className="grid grid-cols-4 gap-2 rounded-lg border bg-white/75 p-3 text-sm max-lg:grid-cols-2 max-sm:grid-cols-1" data-public-review-receipt><ReceiptMetric label="Company" value={receipt.company} /><ReceiptMetric label="Role" value={formatReviewValue(receipt.role)} />{receipt.targetRole ? <ReceiptMetric label="Target role" value={formatReviewValue(receipt.targetRole)} /> : null}<ReceiptMetric label="Verdict" value={formatReviewValue(receipt.verdict)} /><ReceiptMetric label="Score" value={`${receipt.readinessScore}/5`} /><ReceiptMetric label="Area" value={reviewerGapCategoryLabel(receipt.gapCategory)} /><ReceiptMetric label="Priority" value={receipt.priority} /><ReceiptMetric label="Status" value={receipt.status} /><ReceiptMetric label="Source" value={formatReviewValue(receipt.source)} /></div> : null}</div> : null}
      {status === "error" ? <p className="mt-3 rounded-lg border border-red-200 bg-red-50 p-3 text-red-700">{error}</p> : null}
    </section>
  );
}

function ReceiptMetric({ label, value }: { label: string; value: string }) {
  return <div className="grid min-h-16 content-between rounded-lg border bg-white p-2"><span className="text-xs font-semibold uppercase text-slate-500">{label}</span><strong className="text-sm">{value}</strong></div>;
}

function formatReviewValue(value: string) {
  return value.replaceAll("-", " ");
}
