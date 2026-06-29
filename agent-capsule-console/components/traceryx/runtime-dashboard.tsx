"use client";

import { ArrowDownToLine, ExternalLink, FileCheck2, GitBranch, KeyRound, Link2, ListChecks, LogOut, MessageSquare, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import { useMemo, useState, useSyncExternalStore } from "react";

import { LineageFlow } from "@/components/traceryx/lineage-flow";
import { buildReviewLaunchChecklist } from "@/lib/traceryx/review-readiness";
import { buildNextReviewerTargets, getReviewerRoleRubric, reviewerCoverageRoles, summarizeReviewerCoverage } from "@/lib/traceryx/reviewer-coverage";
import { buildReviewerImprovementLedger, isOpenReviewerObjection, reviewerGapCategories, reviewerGapCategoryLabel, summarizeResolvedReviewerImprovements, summarizeReviewerGapThemes } from "@/lib/traceryx/reviewer-gaps";
import { summarizePendingReviewerShares } from "@/lib/traceryx/reviewer-share";
import type { BoundaryPolicy, EvidencePacket, ReviewerFeedback, ReviewerShare, RuntimeRun, RuntimeScenario, RuntimeSession } from "@/lib/traceryx/types";

type ReviewerShareSummary = Omit<ReviewerShare, "tokenHash">;

const subscribeHydration = () => () => {};
const clientHydrated = () => true;
const serverHydrated = () => false;

export function RuntimeDashboard({
  session,
  initialRuns,
  initialPackets,
  initialFeedback,
  initialShares,
  scenarios,
  policy,
  keyId
}: {
  session: RuntimeSession;
  initialRuns: RuntimeRun[];
  initialPackets: EvidencePacket[];
  initialFeedback: ReviewerFeedback[];
  initialShares: ReviewerShareSummary[];
  scenarios: RuntimeScenario[];
  policy: BoundaryPolicy;
  keyId: string;
}) {
  const hydrated = useSyncExternalStore(subscribeHydration, clientHydrated, serverHydrated);
  const [runs, setRuns] = useState(initialRuns);
  const [packets, setPackets] = useState(initialPackets);
  const [selectedRunId, setSelectedRunId] = useState(initialRuns[0]?.id ?? "");
  const [scenarioId, setScenarioId] = useState(scenarios[0]?.id ?? "");
  const [running, setRunning] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [submittingFeedback, setSubmittingFeedback] = useState(false);
  const [creatingShare, setCreatingShare] = useState(false);
  const [updatingFeedbackId, setUpdatingFeedbackId] = useState("");
  const [updatingShareId, setUpdatingShareId] = useState("");
  const [error, setError] = useState("");
  const [policyState, setPolicyState] = useState(policy);
  const [feedback, setFeedback] = useState(initialFeedback);
  const [shares, setShares] = useState<ReviewerShareSummary[]>(initialShares);
  const [shareLinks, setShareLinks] = useState<Record<string, string>>({});
  const [shareTargetRole, setShareTargetRole] = useState<ReviewerFeedback["role"]>("startup-founder");
  const [feedbackResolutions, setFeedbackResolutions] = useState<Record<string, string>>({});
  const [feedbackForm, setFeedbackForm] = useState<{
    role: ReviewerFeedback["role"];
    company: string;
    gapCategory: NonNullable<ReviewerFeedback["gapCategory"]>;
    blocker: string;
    requestedProof: string;
    priority: ReviewerFeedback["priority"];
    verdict: NonNullable<ReviewerFeedback["verdict"]>;
    readinessScore: number;
  }>({
    role: "ciso-buyer",
    company: "",
    gapCategory: "runtime-evidence",
    blocker: "",
    requestedProof: "",
    priority: "high",
    verdict: "needs-changes",
    readinessScore: 3
  });
  const selectedRun = runs.find((run) => run.id === selectedRunId) ?? runs[0] ?? null;
  const packetByRun = useMemo(() => new Map(packets.map((packet) => [packet.runId, packet])), [packets]);
  const selectedPacket = selectedRun ? packetByRun.get(selectedRun.id) ?? null : null;
  const controls = useMemo(() => aggregateControls(runs), [runs]);
  const readiness = useMemo(() => buildReadiness(runs, packets, feedback), [runs, packets, feedback]);
  const launchChecklist = useMemo(() => buildReviewLaunchChecklist(runs, packets, feedback), [runs, packets, feedback]);
  const missingProofThemes = useMemo(() => summarizeReviewerGapThemes(feedback), [feedback]);
  const resolvedImprovements = useMemo(() => summarizeResolvedReviewerImprovements(missingProofThemes), [missingProofThemes]);
  const improvementLedger = useMemo(() => buildReviewerImprovementLedger(feedback, { includeReviewerDetail: true }), [feedback]);
  const reviewerCoverage = useMemo(() => summarizeReviewerCoverage(feedback), [feedback]);
  const pendingReviewerInvitations = useMemo(() => summarizePendingReviewerShares(shares, feedback), [shares, feedback]);
  const reviewerTargets = useMemo(() => buildNextReviewerTargets(reviewerCoverage, pendingReviewerInvitations), [reviewerCoverage, pendingReviewerInvitations]);
  const pendingSharesByRole = useMemo(() => new Map(pendingReviewerInvitations.roles.map((share) => [share.role, share])), [pendingReviewerInvitations]);
  const feedbackByShareId = useMemo(() => {
    const responses = new Map<string, ReviewerFeedback>();
    feedback.forEach((item) => {
      if (item.shareId && !responses.has(item.shareId)) responses.set(item.shareId, item);
    });
    return responses;
  }, [feedback]);
  const shareSummary = useMemo(() => {
    return {
      total: shares.length,
      withoutResponse: shares.filter((share) => !share.disabledAt && !feedbackByShareId.has(share.id)).length,
      responded: shares.filter((share) => feedbackByShareId.has(share.id)).length,
      disabled: shares.filter((share) => share.disabledAt).length
    };
  }, [feedbackByShareId, shares]);
  const externalReviewReady = launchChecklist.every((item) => item.status === "ready");
  const isFeedbackApproval = feedbackForm.verdict === "approve";
  const selectedFeedbackRubric = getReviewerRoleRubric(feedbackForm.role);

  async function startRun() {
    setRunning(true);
    setError("");
    const response = await fetch("/api/traceryx/runs", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ scenarioId })
    });
    const payload = (await response.json()) as { run?: RuntimeRun; evidencePacket?: EvidencePacket; error?: string };
    setRunning(false);
    if (!response.ok || !payload.run || !payload.evidencePacket) {
      setError(payload.error ?? "Run failed.");
      return;
    }
    setRuns((current) => [payload.run!, ...current.filter((run) => run.id !== payload.run!.id)]);
    setPackets((current) => [payload.evidencePacket!, ...current.filter((packet) => packet.id !== payload.evidencePacket!.id)]);
    setSelectedRunId(payload.run.id);
  }

  async function logout() {
    await fetch("/api/traceryx/auth/logout", { method: "POST" });
    window.location.href = "/runtime";
  }

  async function savePolicy() {
    setSavingPolicy(true);
    setError("");
    const response = await fetch("/api/traceryx/policy", {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        destinationAllowlist: policyState.destinationAllowlist,
        piiEgress: policyState.piiEgress,
        paymentEgress: policyState.paymentEgress,
        actionCeilings: policyState.actionCeilings,
        promptInjectionScreens: policyState.promptInjectionScreens
      })
    });
    const payload = (await response.json()) as { policy?: BoundaryPolicy; error?: string };
    setSavingPolicy(false);
    if (!response.ok || !payload.policy) {
      setError(payload.error ?? "Policy update failed.");
      return;
    }
    setPolicyState(payload.policy);
  }

  function applyFeedbackMissingProofPrompt(prompt: string) {
    setError("");
    setFeedbackForm((current) => ({
      ...current,
      verdict: "needs-changes",
      priority: current.priority === "critical" ? "critical" : "high",
      readinessScore: Math.min(current.readinessScore, 2),
      requestedProof: prompt,
      blocker: `Missing proof: ${prompt}`
    }));
  }

  function updateFeedbackVerdict(verdict: NonNullable<ReviewerFeedback["verdict"]>) {
    setFeedbackForm((current) => verdict === "approve"
      ? {
          ...current,
          verdict,
          priority: "medium",
          blocker: "",
          requestedProof: ""
        }
      : { ...current, verdict });
  }

  async function submitFeedback() {
    setSubmittingFeedback(true);
    setError("");
    const response = await fetch("/api/traceryx/reviewer-feedback", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(feedbackForm)
    });
    const payload = (await response.json()) as { feedback?: ReviewerFeedback; error?: string };
    setSubmittingFeedback(false);
    if (!response.ok || !payload.feedback) {
      setError(payload.error ?? "Feedback submission failed.");
      return;
    }
    setFeedback((current) => [payload.feedback!, ...current]);
    setFeedbackForm((current) => ({ ...current, blocker: "", requestedProof: "" }));
  }

  async function createExternalReviewLink(targetRole = shareTargetRole) {
    if (!externalReviewReady) {
      setError("Clear the external review launch checklist before creating an external review link.");
      return;
    }
    setShareTargetRole(targetRole);
    setCreatingShare(true);
    setError("");
    const response = await fetch("/api/traceryx/reviewer-share", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        label: `${reviewerRoleLabel(targetRole)} review ${formatRuntimeDate(new Date().toISOString())}`,
        targetRole,
        expiresInDays: 14
      })
    });
    const payload = (await response.json()) as { share?: ReviewerShareSummary; reviewPath?: string; error?: string };
    setCreatingShare(false);
    if (!response.ok || !payload.share || !payload.reviewPath) {
      setError(payload.error ?? "Could not create external review link.");
      return;
    }
    setShares((current) => [payload.share!, ...current.filter((share) => share.id !== payload.share!.id)]);
    setShareLinks((current) => ({ ...current, [payload.share!.id]: payload.reviewPath! }));
  }

  async function disableExternalReviewLink(shareId: string) {
    setUpdatingShareId(shareId);
    setError("");
    const response = await fetch("/api/traceryx/reviewer-share", {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: shareId, disabled: true })
    });
    const payload = (await response.json()) as { share?: ReviewerShareSummary; error?: string };
    setUpdatingShareId("");
    if (!response.ok || !payload.share) {
      setError(payload.error ?? "Could not disable external review link.");
      return;
    }
    setShares((current) => current.map((share) => (share.id === payload.share!.id ? payload.share! : share)));
    setShareLinks((current) => {
      const next = { ...current };
      delete next[payload.share!.id];
      return next;
    });
  }

  async function updateFeedbackStatus(feedbackId: string, status: ReviewerFeedback["status"]) {
    const existingFeedback = feedback.find((item) => item.id === feedbackId);
    const resolution = feedbackResolutions[feedbackId]?.trim() || existingFeedback?.resolution?.trim() || "";
    if (status === "resolved" && resolution.length < 8) {
      setError("Add a resolution note before marking reviewer feedback resolved.");
      return;
    }
    setUpdatingFeedbackId(feedbackId);
    setError("");
    const response = await fetch("/api/traceryx/reviewer-feedback", {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: feedbackId, status, resolution: resolution || undefined })
    });
    const payload = (await response.json()) as { feedback?: ReviewerFeedback; error?: string };
    setUpdatingFeedbackId("");
    if (!response.ok || !payload.feedback) {
      setError(payload.error ?? "Feedback update failed.");
      return;
    }
    setFeedback((current) => current.map((item) => (item.id === payload.feedback!.id ? payload.feedback! : item)));
  }

  return (
    <main className="min-h-screen bg-gradient-to-br from-emerald-50 via-white to-amber-50 text-slate-950">
      <div className="grid min-h-screen grid-cols-[248px_1fr] max-lg:grid-cols-1">
        <aside className="sticky top-0 flex h-screen flex-col gap-5 border-r bg-white/75 p-5 backdrop-blur max-lg:relative max-lg:h-auto">
          <a className="flex items-center gap-3 text-lg font-semibold" href="/runtime"><span className="h-9 w-9 rounded-lg bg-gradient-to-br from-emerald-700 via-blue-700 to-red-500" />TracerYX</a>
          <nav className="grid gap-2 text-sm font-semibold text-slate-700">
            <a className="flex items-center gap-2 rounded-lg px-3 py-2 hover:bg-emerald-50" href="#lineage"><GitBranch size={18} />Lineage</a>
            <a className="flex items-center gap-2 rounded-lg px-3 py-2 hover:bg-emerald-50" href="#evidence"><FileCheck2 size={18} />Evidence</a>
            <a className="flex items-center gap-2 rounded-lg px-3 py-2 hover:bg-emerald-50" href="#controls"><ShieldCheck size={18} />Controls</a>
            <a className="flex items-center gap-2 rounded-lg px-3 py-2 hover:bg-emerald-50" href="#reviewers"><MessageSquare size={18} />Reviewers</a>
            <a className="flex items-center gap-2 rounded-lg px-3 py-2 hover:bg-emerald-50" href="/runtime/trust"><KeyRound size={18} />Trust</a>
          </nav>
          <button className="mt-auto flex h-11 items-center justify-center gap-2 rounded-lg border bg-white font-semibold disabled:opacity-60" onClick={logout} disabled={!hydrated}><LogOut size={18} />Sign out</button>
        </aside>
        <section className="mx-auto grid w-full max-w-6xl content-start gap-4 p-6">
          <header className="flex items-start justify-between gap-4 max-md:grid">
            <div>
              <p className="font-mono text-xs font-semibold uppercase text-emerald-700">Authenticated runtime plane</p>
              <h1 className="mt-2 max-w-3xl text-5xl font-semibold tracking-normal max-md:text-3xl">Watch, contain, and prove every agent boundary.</h1>
            </div>
            <div className="rounded-lg border bg-white/80 p-3 text-sm"><strong>{session.name}</strong><br /><span className="text-slate-500">{session.email}</span></div>
          </header>

          <section className="grid grid-cols-[1fr_auto_1fr] items-end gap-3 rounded-lg border bg-white/80 p-4 max-lg:grid-cols-1">
            <label className="grid gap-2 text-sm font-semibold">Scenario<select className="h-11 rounded-lg border px-3" value={scenarioId} onChange={(event) => setScenarioId(event.target.value)}>{scenarios.map((scenario) => <option key={scenario.id} value={scenario.id}>{scenario.title}</option>)}</select></label>
            <button className="inline-flex h-11 items-center justify-center gap-2 rounded-lg bg-slate-950 px-4 font-semibold text-white disabled:opacity-60" onClick={startRun} disabled={!hydrated || running}><Play size={18} fill="currentColor" />{running ? "Running agent" : "Run protected agent"}</button>
            {runs.length ? <label className="grid gap-2 text-sm font-semibold">Run<select className="h-11 rounded-lg border px-3" value={selectedRun?.id ?? ""} onChange={(event) => setSelectedRunId(event.target.value)}>{runs.map((run) => <option key={run.id} value={run.id}>{formatRuntimeDate(run.createdAt)} - {run.status}</option>)}</select></label> : null}
          </section>
          {error ? <p className="rounded-lg border border-red-200 bg-red-50 p-3 text-red-700">{error}</p> : null}

          <section className="grid grid-cols-4 gap-3 max-lg:grid-cols-2 max-sm:grid-cols-1">
            <Metric label="Run status" value={selectedRun?.status ?? "No run"} />
            <Metric label="Tool calls" value={String(selectedRun?.toolExecutions.length ?? 0)} />
            <Metric label="Destinations" value={String(selectedRun?.egressLedger.length ?? 0)} />
            <Metric label="Packet hash" value={selectedPacket?.canonicalHash.slice(0, 12) ?? "pending"} mono />
          </section>

          <section id="lineage" className="rounded-lg border bg-white/85 p-5">
            <div className="mb-4 flex items-center justify-between gap-3 max-sm:grid"><div><p className="font-mono text-xs font-semibold uppercase text-emerald-700">Priority 1</p><h2 className="text-2xl font-semibold">Data-lineage flow graph</h2></div><span className="rounded-lg border px-3 py-2 text-sm font-semibold text-emerald-700">Real run data</span></div>
            <LineageFlow run={selectedRun} />
          </section>

          <div className="grid grid-cols-[1fr_.8fr] gap-4 max-lg:grid-cols-1">
            <section className="rounded-lg border bg-white/85 p-5">
              <h2 className="mb-3 text-2xl font-semibold">Egress ledger</h2>
              <div className="grid gap-3">{selectedRun?.egressLedger.length ? selectedRun.egressLedger.map((entry) => <article className="grid grid-cols-[24px_1fr] gap-3 rounded-lg border p-3" key={`${entry.destination}-${entry.disposition}`}>{entry.allowed ? <ShieldCheck className="text-emerald-700" size={18} /> : <ShieldAlert className="text-red-700" size={18} />}<div><strong>{entry.destination}</strong><p className="mb-1 text-sm text-slate-600">{entry.dataClasses.join(" / ")} - {entry.disposition} - {entry.count} event</p><small className="text-slate-500">{entry.reason}</small></div></article>) : <p className="text-slate-500">No egress recorded yet.</p>}</div>
            </section>
            <section id="evidence" className="rounded-lg border bg-white/85 p-5">
              <h2 className="mb-3 text-2xl font-semibold">Signed evidence</h2>
              {selectedPacket ? <div className="grid gap-3"><p className="break-all rounded-lg border bg-slate-50 p-3 font-mono text-xs">{selectedPacket.canonicalHash}</p><a className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border font-semibold" href={`/api/traceryx/evidence/${selectedPacket.id}/download`}><ArrowDownToLine size={18} />Download packet</a><a className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border font-semibold" href={`/runtime/verify/${selectedPacket.id}`}><ShieldCheck size={18} />Public verify</a><a className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border font-semibold" href={`/api/traceryx/runs/${selectedRun?.id}/otel`}><GitBranch size={18} />OTel export</a><small className="text-slate-500">Signed with {keyId}</small></div> : <p className="text-slate-500">Run the agent to generate a packet.</p>}
            </section>
          </div>

          <section id="controls" className="rounded-lg border bg-white/85 p-5">
            <div className="mb-4 flex items-center justify-between gap-3"><h2 className="text-2xl font-semibold">Compliance control posture</h2><span className="rounded-lg border px-3 py-2 text-sm">{runs.length} persisted runs</span></div>
            <div className="grid grid-cols-4 gap-3 max-lg:grid-cols-2 max-sm:grid-cols-1">{controls.map((control) => <article className="rounded-lg border p-4" key={control.framework}><strong>{control.framework}</strong><p className="text-emerald-700">{control.pass}/{control.total} pass</p><small className="text-slate-500">{control.latestEvidence}</small></article>)}</div>
          </section>

          <section id="reviewers" className="rounded-lg border bg-white/85 p-5">
            <div className="mb-4 flex items-start justify-between gap-3 max-sm:grid">
              <div>
                <p className="font-mono text-xs font-semibold uppercase text-emerald-700">Reviewer loop</p>
                <h2 className="text-2xl font-semibold">Founder and enterprise readiness</h2>
              </div>
              <div className="flex flex-wrap justify-end gap-2">
                <label className="grid gap-1 text-xs font-semibold text-slate-500">Review persona<select className="h-10 rounded-lg border px-2 text-sm text-slate-950" value={shareTargetRole} onChange={(event) => setShareTargetRole(event.target.value as ReviewerFeedback["role"])}>{reviewerCoverageRoles.map((role) => <option key={role.role} value={role.role}>{role.label}</option>)}</select></label>
                <button className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border px-3 text-sm font-semibold disabled:opacity-60" onClick={() => createExternalReviewLink()} disabled={!hydrated || creatingShare || !externalReviewReady}><Link2 size={16} />{creatingShare ? "Creating link" : "Create external review link"}</button>
                <a className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border px-3 text-sm font-semibold" href="/api/traceryx/reviewer-packet"><ArrowDownToLine size={16} />Download reviewer packet</a>
                <span className="inline-flex h-10 items-center gap-2 rounded-lg border px-3 text-sm font-semibold"><ListChecks size={16} />{readiness.filter((item) => item.status === "ready").length}/{readiness.length} ready</span>
              </div>
            </div>
            <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">
              {readiness.map((item) => <article className="rounded-lg border p-4" key={item.label}><strong>{item.label}</strong><p className={item.status === "ready" ? "text-emerald-700" : item.status === "human" ? "text-amber-700" : "text-red-700"}>{item.status}</p><small className="text-slate-500">{item.detail}</small></article>)}
            </div>
            <div className="mt-4 grid grid-cols-3 gap-3 max-lg:grid-cols-1">
              {launchChecklist.map((item) => <article className="rounded-lg border p-4" key={item.id}><strong>{item.label}</strong><p className={item.status === "ready" ? "text-emerald-700" : "text-red-700"}>{item.status}</p><small className="text-slate-500">{item.detail}</small></article>)}
            </div>
            <div className="mt-4 grid gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-lg font-semibold">Reviewer targets</h3>
                <div className="flex flex-wrap gap-2">
                  <span className="rounded-lg border px-3 py-2 text-sm font-semibold">{reviewerCoverage.coveredRoles}/{reviewerCoverage.requiredRoles} roles covered</span>
                  <span className="rounded-lg border px-3 py-2 text-sm font-semibold">{reviewerCoverage.externalCoveredRoles}/{reviewerCoverage.requiredRoles} external roles covered</span>
                </div>
              </div>
              {reviewerTargets.length ? <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">{reviewerTargets.map((target) => {
                const pendingShare = pendingSharesByRole.get(target.role);
                const rubric = getReviewerRoleRubric(target.role);
                return <article className="rounded-lg border p-4" data-dashboard-reviewer-target={target.role} key={target.role}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{target.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{formatReviewerStatus(target.status)}</span></div><p className="mt-2 text-sm text-slate-700">{target.reason}</p><small className="text-slate-500">{target.requestedProof}</small>{rubric ? <p className="mt-3 rounded-lg border bg-slate-50 px-3 py-2 text-xs text-slate-700" data-dashboard-reviewer-rubric={target.role}>Rubric: {rubric.challengeQuestions[0]}</p> : null}{pendingShare ? <p className="mt-3 rounded-lg border bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-800" data-dashboard-target-share-status={target.role}>{pendingShare.activeLinks} active external link{pendingShare.activeLinks === 1 ? "" : "s"} pending{pendingShare.lastViewedAt ? ` - last viewed ${formatRuntimeDate(pendingShare.lastViewedAt)}` : ""}</p> : null}<button className="mt-3 inline-flex h-9 items-center justify-center gap-2 rounded-lg border px-3 text-sm font-semibold disabled:opacity-60" onClick={() => createExternalReviewLink(target.role)} disabled={!hydrated || creatingShare || !externalReviewReady || target.openObjections > 0}><Link2 size={15} />{pendingShare ? `Create another link for ${target.label}` : `Create link for ${target.label}`}</button></article>;
              })}</div> : <p className="rounded-lg border border-dashed p-4 text-slate-500">All required reviewer roles have external signals and no open objections.</p>}
            </div>
            <div className="mt-4 grid gap-3">
              <h3 className="text-lg font-semibold">Missing proof themes</h3>
              {missingProofThemes.length ? <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">{missingProofThemes.map((theme) => <article className="rounded-lg border p-4" data-gap-category={theme.category} key={theme.category}><strong>{theme.label}</strong><p className={theme.open ? "text-amber-700" : "text-emerald-700"}>{theme.open} open / {theme.total} total</p><small className="text-slate-500">{theme.proofPrompt}</small>{theme.roles.length ? <p className="mt-2 text-xs text-slate-500">Roles: {theme.roles.join(", ")}</p> : null}</article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-slate-500">No structured missing proof themes yet.</p>}
            </div>
            <div className="mt-4 grid gap-3">
              <h3 className="text-lg font-semibold">Resolved improvements</h3>
              {resolvedImprovements.length ? <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">{resolvedImprovements.map((item) => <article className="rounded-lg border p-4" data-dashboard-resolved-improvement={item.gapCategory} key={`${item.gapCategory}-${item.status}`}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{item.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{formatReviewerStatus(item.status)}</span></div><p className="mt-2 text-sm text-slate-700">{item.resolved} resolved / {item.open} open</p><small className="text-slate-500">{item.proofPrompt}</small></article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-slate-500">No resolved reviewer themes have been recorded yet.</p>}
            </div>
            <div className="mt-4 grid gap-3">
              <h3 className="text-lg font-semibold">Improvement ledger</h3>
              {improvementLedger.length ? <div className="grid grid-cols-2 gap-3 max-lg:grid-cols-1">{improvementLedger.map((item) => <article className="rounded-lg border p-4" data-dashboard-improvement={item.id} key={item.id}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{item.company ?? item.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{formatReviewerStatus(item.status)}</span></div><p className="mt-2 text-sm text-slate-700">{item.resolution}</p><small className="text-slate-500">Requested proof: {item.requestedProof}</small>{item.objection ? <p className="mt-2 text-xs text-slate-500">Objection: {item.objection}</p> : null}<div className="mt-3 flex flex-wrap gap-2"><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Area: {item.label}</span><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Role: {formatReviewerStatus(item.reviewerRole)}</span><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Source: {formatReviewerStatus(item.source)}</span></div></article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-slate-500">No resolved objection has a resolution note yet.</p>}
            </div>
            <div className="mt-5 grid grid-cols-[.9fr_1.1fr] gap-4 max-lg:grid-cols-1">
              <div className="grid gap-3 rounded-lg border p-4">
                <h3 className="text-lg font-semibold">Capture reviewer signal</h3>
                <label className="grid gap-1 text-sm font-semibold">Reviewer role<select className="h-10 rounded-lg border px-2" value={feedbackForm.role} onChange={(event) => setFeedbackForm((current) => ({ ...current, role: event.target.value as ReviewerFeedback["role"] }))}>{reviewerCoverageRoles.map((role) => <option key={role.role} value={role.role}>{role.label}</option>)}</select></label>
                <label className="grid gap-1 text-sm font-semibold">Company<input className="h-10 rounded-lg border px-2" value={feedbackForm.company} onChange={(event) => setFeedbackForm((current) => ({ ...current, company: event.target.value }))} /></label>
                {selectedFeedbackRubric && !isFeedbackApproval ? <div className="rounded-lg border bg-slate-50 p-3" data-dashboard-review-prompt-actions><p className="text-sm font-semibold">Use a rubric prompt as missing proof</p><div className="mt-2 flex flex-wrap gap-2">{selectedFeedbackRubric.missingProofPrompts.map((prompt) => <button className="rounded-lg border bg-white px-3 py-2 text-left text-xs font-semibold text-slate-700" key={prompt} onClick={() => applyFeedbackMissingProofPrompt(prompt)} type="button">Use proof prompt: {prompt}</button>)}</div></div> : null}
                <label className="grid gap-1 text-sm font-semibold">{isFeedbackApproval ? "Evidence area" : "Missing proof area"}<select className="h-10 rounded-lg border px-2" value={feedbackForm.gapCategory} onChange={(event) => setFeedbackForm((current) => ({ ...current, gapCategory: event.target.value as NonNullable<ReviewerFeedback["gapCategory"]> }))}>{reviewerGapCategories.map((category) => <option key={category.id} value={category.id}>{category.label}</option>)}</select></label>
                {isFeedbackApproval ? null : <label className="grid gap-1 text-sm font-semibold">Objection priority<select className="h-10 rounded-lg border px-2" value={feedbackForm.priority} onChange={(event) => setFeedbackForm((current) => ({ ...current, priority: event.target.value as ReviewerFeedback["priority"] }))}><option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option></select></label>}
                <div className="grid gap-1 text-sm font-semibold"><label htmlFor="dashboard-review-verdict">Verdict</label><select className="h-10 rounded-lg border px-2" id="dashboard-review-verdict" value={feedbackForm.verdict} onChange={(event) => updateFeedbackVerdict(event.target.value as NonNullable<ReviewerFeedback["verdict"]>)}><option value="approve">approve</option><option value="needs-changes">needs changes</option><option value="blocked">blocked</option></select></div>
                <div className="grid gap-1 text-sm font-semibold"><label htmlFor="dashboard-review-score">Readiness score</label><input className="h-10 rounded-lg border px-2" id="dashboard-review-score" max={5} min={1} type="number" value={feedbackForm.readinessScore} onChange={(event) => setFeedbackForm((current) => ({ ...current, readinessScore: Number(event.target.value) }))} /></div>
                <label className="grid gap-1 text-sm font-semibold">{isFeedbackApproval ? "Approval note" : "Objection"}<textarea className="min-h-24 rounded-lg border p-2" placeholder={isFeedbackApproval ? "Optional" : ""} value={feedbackForm.blocker} onChange={(event) => setFeedbackForm((current) => ({ ...current, blocker: event.target.value }))} /></label>
                <label className="grid gap-1 text-sm font-semibold">{isFeedbackApproval ? "Evidence inspected" : "Requested proof"}<textarea className="min-h-20 rounded-lg border p-2" placeholder={isFeedbackApproval ? "Optional" : ""} value={feedbackForm.requestedProof} onChange={(event) => setFeedbackForm((current) => ({ ...current, requestedProof: event.target.value }))} /></label>
                <button className="h-10 rounded-lg bg-slate-950 px-4 font-semibold text-white disabled:opacity-60" onClick={submitFeedback} disabled={!hydrated || submittingFeedback}>{submittingFeedback ? "Saving" : isFeedbackApproval ? "Save reviewer approval" : "Save reviewer objection"}</button>
              </div>
              <div className="grid content-start gap-3">
                {feedback.length ? feedback.map((item) => <article className="rounded-lg border p-4" data-feedback-id={item.id} key={item.id}><div className="flex items-center justify-between gap-3"><strong>{item.company}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{item.priority}</span></div><p className="mt-2 text-sm text-slate-700">{item.blocker}</p><p className="mt-2 text-xs text-slate-500">{item.verdict === "approve" ? "Evidence" : "Needs"}: {item.requestedProof}</p><div className="mt-3 flex flex-wrap gap-2"><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Area: {reviewerGapCategoryLabel(item.gapCategory)}</span><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Verdict: {item.verdict ?? "needs-changes"}</span><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Score: {item.readinessScore ?? 3}/5</span><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Source: {formatReviewerStatus(item.source ?? "dashboard")}</span>{item.targetRole ? <span className="rounded-lg border px-2 py-1 text-xs font-semibold">Target: {reviewerRoleLabel(item.targetRole)}</span> : null}</div><div className="mt-3 flex flex-wrap items-center gap-2"><span className={`rounded-lg border px-2 py-1 text-xs font-semibold ${item.status === "resolved" ? "text-emerald-700" : item.status === "triaged" ? "text-blue-700" : "text-amber-700"}`}>{item.status}</span><button className="h-8 rounded-lg border px-3 text-xs font-semibold disabled:opacity-60" onClick={() => updateFeedbackStatus(item.id, "triaged")} disabled={!hydrated || updatingFeedbackId === item.id}>Mark triaged</button><button className="h-8 rounded-lg border px-3 text-xs font-semibold disabled:opacity-60" onClick={() => updateFeedbackStatus(item.id, "resolved")} disabled={!hydrated || updatingFeedbackId === item.id}>Mark resolved</button></div><input className="mt-2 h-9 w-full rounded-lg border px-2 text-sm" placeholder="Resolution note" value={feedbackResolutions[item.id] ?? item.resolution ?? ""} onChange={(event) => setFeedbackResolutions((current) => ({ ...current, [item.id]: event.target.value }))} />{item.resolution ? <p className="mt-2 rounded-lg border bg-emerald-50 p-2 text-xs text-emerald-800">Resolution: {item.resolution}</p> : null}<small className="mt-2 block text-slate-500">{item.role} - {formatRuntimeDate(item.createdAt)}</small></article>) : <p className="rounded-lg border border-dashed p-4 text-slate-500">No reviewer signals captured yet.</p>}
              </div>
            </div>
            <div className="mt-5 grid gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-lg font-semibold">External review links</h3>
                <div className="flex flex-wrap gap-2" data-dashboard-share-summary>
                  <span className="rounded-lg border px-3 py-2 text-xs font-semibold">{shareSummary.total} review link{shareSummary.total === 1 ? "" : "s"} tracked</span>
                  <span className="rounded-lg border px-3 py-2 text-xs font-semibold">{shareSummary.withoutResponse} without response</span>
                  <span className="rounded-lg border px-3 py-2 text-xs font-semibold">{shareSummary.responded} responded</span>
                  <span className="rounded-lg border px-3 py-2 text-xs font-semibold">{shareSummary.disabled} disabled</span>
                </div>
              </div>
              {shares.length ? shares.map((share) => {
                const response = feedbackByShareId.get(share.id);
                return <article className="rounded-lg border p-4" data-share-id={share.id} key={share.id}><div className="flex flex-wrap items-center justify-between gap-3"><div><strong>{share.label}</strong><p className="text-xs text-slate-500">Target: {reviewerRoleLabel(share.targetRole)} - {share.disabledAt ? `Disabled ${formatRuntimeDate(share.disabledAt)}` : `Expires ${formatRuntimeDate(share.expiresAt)}`}{share.lastViewedAt ? ` - last viewed ${formatRuntimeDate(share.lastViewedAt)}` : ""}</p>{response ? <p className="mt-2 rounded-lg border bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-800" data-dashboard-share-response={share.id}>Response recorded by {response.company} - {formatReviewerStatus(response.verdict ?? "needs-changes")} - {response.readinessScore ?? 3}/5</p> : null}</div><div className="flex flex-wrap items-center gap-2">{share.disabledAt ? <span className="rounded-lg border px-3 py-2 text-xs font-semibold text-red-700">Disabled</span> : response ? <span className="rounded-lg border px-3 py-2 text-xs font-semibold text-emerald-700">Responded</span> : shareLinks[share.id] ? <a className="inline-flex h-9 items-center gap-2 rounded-lg border px-3 text-sm font-semibold text-emerald-700" href={shareLinks[share.id]}><ExternalLink size={15} />Open external review link</a> : <span className="rounded-lg border px-3 py-2 text-xs text-slate-500">Generate a new link to reveal its token.</span>}{share.disabledAt ? null : <button className="h-9 rounded-lg border px-3 text-sm font-semibold disabled:opacity-60" onClick={() => disableExternalReviewLink(share.id)} disabled={!hydrated || updatingShareId === share.id}>{updatingShareId === share.id ? "Disabling" : "Disable review link"}</button>}</div></div></article>;
              }) : <p className="rounded-lg border border-dashed p-4 text-slate-500">No external review links created yet.</p>}
            </div>
          </section>

          <section className="rounded-lg border bg-white/85 p-5">
            <div className="mb-3 flex items-center justify-between gap-3 max-sm:grid">
              <h2 className="text-2xl font-semibold">Boundary enforcement policy v{policyState.version}</h2>
              <button className="h-10 rounded-lg border px-4 font-semibold disabled:opacity-60" onClick={savePolicy} disabled={!hydrated || savingPolicy}>
                {savingPolicy ? "Saving" : "Save policy"}
              </button>
            </div>
            <div className="grid grid-cols-3 gap-3 text-sm max-lg:grid-cols-1">
              <label className="grid gap-2 rounded-lg border p-3 font-semibold text-slate-500">
                Destination allowlist
                <textarea
                  className="min-h-24 rounded-lg border p-2 font-mono text-xs text-slate-950"
                  value={policyState.destinationAllowlist.join("\n")}
                  onChange={(event) => setPolicyState((current) => ({ ...current, destinationAllowlist: lines(event.target.value) }))}
                />
              </label>
              <label className="grid gap-2 rounded-lg border p-3 font-semibold text-slate-500">
                PII egress
                <select
                  className="h-10 rounded-lg border px-2 text-slate-950"
                  value={policyState.piiEgress}
                  onChange={(event) => setPolicyState((current) => ({ ...current, piiEgress: event.target.value as BoundaryPolicy["piiEgress"] }))}
                >
                  <option value="redact">redact</option>
                  <option value="block">block</option>
                </select>
              </label>
              <label className="grid gap-2 rounded-lg border p-3 font-semibold text-slate-500">
                Payment egress
                <select
                  className="h-10 rounded-lg border px-2 text-slate-950"
                  value={policyState.paymentEgress}
                  onChange={(event) => setPolicyState((current) => ({ ...current, paymentEgress: event.target.value as BoundaryPolicy["paymentEgress"] }))}
                >
                  <option value="hash">hash</option>
                  <option value="block">block</option>
                </select>
              </label>
              <label className="grid gap-2 rounded-lg border p-3 font-semibold text-slate-500">
                Payment ceiling cents
                <input
                  className="h-10 rounded-lg border px-2 text-slate-950"
                  type="number"
                  min={1}
                  value={policyState.actionCeilings.maxPaymentCents}
                  onChange={(event) => setPolicyState((current) => ({ ...current, actionCeilings: { ...current.actionCeilings, maxPaymentCents: Number(event.target.value) } }))}
                />
              </label>
              <label className="grid gap-2 rounded-lg border p-3 font-semibold text-slate-500">
                Webhook byte ceiling
                <input
                  className="h-10 rounded-lg border px-2 text-slate-950"
                  type="number"
                  min={1}
                  value={policyState.actionCeilings.maxWebhookPayloadBytes}
                  onChange={(event) => setPolicyState((current) => ({ ...current, actionCeilings: { ...current.actionCeilings, maxWebhookPayloadBytes: Number(event.target.value) } }))}
                />
              </label>
              <label className="grid gap-2 rounded-lg border p-3 font-semibold text-slate-500">
                Injection screens
                <textarea
                  className="min-h-24 rounded-lg border p-2 font-mono text-xs text-slate-950"
                  value={policyState.promptInjectionScreens.join("\n")}
                  onChange={(event) => setPolicyState((current) => ({ ...current, promptInjectionScreens: lines(event.target.value) }))}
                />
              </label>
            </div>
            <p className="mt-3 text-sm text-slate-500">Secret egress is always blocked in this build.</p>
          </section>
        </section>
      </div>
    </main>
  );
}

function Metric({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return <div className="grid min-h-24 content-between rounded-lg border bg-white/85 p-4"><span className="text-xs font-semibold uppercase text-slate-500">{label}</span><strong className={`text-2xl ${mono ? "font-mono" : ""}`}>{value}</strong></div>;
}

function aggregateControls(runs: RuntimeRun[]) {
  const frameworks = ["SOC 2", "GDPR Article 32", "PCI-DSS", "EU AI Act"] as const;
  return frameworks.map((framework) => {
    const rows = runs.flatMap((run) => run.controls.filter((control) => control.framework === framework));
    return { framework, total: rows.length, pass: rows.filter((row) => row.status === "pass").length, latestEvidence: rows[0]?.evidence ?? "No run evidence yet." };
  });
}

function buildReadiness(runs: RuntimeRun[], packets: EvidencePacket[], feedback: ReviewerFeedback[]) {
  const hasBlockedRun = runs.some((run) => run.status === "blocked" || run.policyDecisions.some((decision) => !decision.allowed));
  const unresolvedFeedback = feedback.filter(isOpenReviewerObjection).length;
  const approvalCount = feedback.filter((item) => item.verdict === "approve").length;
  const scoredFeedback = feedback.filter((item) => typeof item.readinessScore === "number");
  const averageScore = scoredFeedback.length
    ? (scoredFeedback.reduce((total, item) => total + item.readinessScore!, 0) / scoredFeedback.length).toFixed(1)
    : null;
  return [
    {
      label: "Runtime lineage",
      status: runs.length ? "ready" : "missing",
      detail: runs.length ? `${runs.length} persisted run(s) drive the graph and ledger.` : "Run a protected agent before a buyer review."
    },
    {
      label: "Boundary containment",
      status: hasBlockedRun ? "ready" : "missing",
      detail: hasBlockedRun ? "At least one run proves TracerYX blocks unsafe boundary actions." : "Run the prompt-injection or payment-ceiling scenario."
    },
    {
      label: "Evidence verification",
      status: packets.length ? "ready" : "missing",
      detail: packets.length ? `${packets.length} signed packet(s) can be downloaded and publicly verified.` : "Generate a signed evidence packet from a real run."
    },
    {
      label: "Reviewer intake",
      status: feedback.length ? "ready" : "missing",
      detail: feedback.length ? `${feedback.length} review signal(s), ${approvalCount} approval(s), ${unresolvedFeedback} open objection(s)${averageScore ? `, ${averageScore}/5 average score` : ""}.` : "Capture startup and enterprise approvals or objections here."
    },
    {
      label: "Confidential compute",
      status: "human",
      detail: "Requires real CPU/GPU TEE hardware and attestation-gated key release before any production claim."
    },
    {
      label: "Customer proof",
      status: "human",
      detail: "Design partners, logos, SOC 2 Type II, and deployment architecture must come from the human team."
    }
  ] as const;
}

function lines(value: string) {
  return value.split(/\r?\n|,/).map((line) => line.trim()).filter(Boolean);
}

function formatReviewerStatus(value: string) {
  return value.replaceAll("-", " ");
}

function reviewerRoleLabel(role?: ReviewerFeedback["role"]) {
  return reviewerCoverageRoles.find((item) => item.role === role)?.label ?? "Unassigned reviewer";
}

function formatRuntimeDate(value: string) {
  return `${new Date(value).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
