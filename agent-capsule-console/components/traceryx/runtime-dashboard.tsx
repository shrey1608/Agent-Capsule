"use client";

import { ArrowDownToLine, ExternalLink, FileCheck2, GitBranch, KeyRound, LayoutDashboard, Link2, ListChecks, LogOut, Menu, MessageSquare, Play, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useEffect, useMemo, useState, useSyncExternalStore } from "react";

import { Button } from "@/components/ui/button";
import { LineageFlow } from "@/components/traceryx/lineage-flow";
import { buildReviewLaunchChecklist } from "@/lib/traceryx/review-readiness";
import { buildNextReviewerTargets, getReviewerRoleRubric, reviewerCoverageRoles, summarizeReviewerCoverage } from "@/lib/traceryx/reviewer-coverage";
import { buildReviewerImprovementLedger, isOpenReviewerObjection, reviewerGapCategories, reviewerGapCategoryLabel, summarizeResolvedReviewerImprovements, summarizeReviewerGapThemes } from "@/lib/traceryx/reviewer-gaps";
import { summarizePendingReviewerShares } from "@/lib/traceryx/reviewer-share";
import type { BoundaryPolicy, EvidencePacket, PolicyAuditEntry, PolicyDecision, ReviewerFeedback, ReviewerShare, RuntimeRun, RuntimeScenario, RuntimeSession } from "@/lib/traceryx/types";

type ReviewerShareSummary = Omit<ReviewerShare, "tokenHash">;
type DashboardView = "overview" | "lineage" | "evidence" | "controls" | "reviewers" | "policy";
type SimulationResult = {
  simulated: boolean;
  policyVersion: number;
  enforcementMode: "enforce" | "shadow";
  destination: string;
  payloadBytes: number;
  decision: Omit<PolicyDecision, "id" | "at">;
  transformedPreview: unknown;
};

const dashboardViews = [
  { value: "overview", label: "Overview", helper: "Run status and quick metrics", icon: LayoutDashboard },
  { value: "lineage", label: "Lineage", helper: "Flow graph and egress", icon: GitBranch },
  { value: "evidence", label: "Evidence", helper: "Signed packet and export", icon: FileCheck2 },
  { value: "controls", label: "Controls", helper: "Compliance posture", icon: ShieldCheck },
  { value: "reviewers", label: "Reviewers", helper: "Readiness and feedback", icon: MessageSquare },
  { value: "policy", label: "Policy", helper: "Boundary rules and history", icon: KeyRound }
] as const satisfies ReadonlyArray<{ value: DashboardView; label: string; helper: string; icon: typeof LayoutDashboard }>;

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
  initialPolicyAudit,
  keyId
}: {
  session: RuntimeSession;
  initialRuns: RuntimeRun[];
  initialPackets: EvidencePacket[];
  initialFeedback: ReviewerFeedback[];
  initialShares: ReviewerShareSummary[];
  scenarios: RuntimeScenario[];
  policy: BoundaryPolicy;
  initialPolicyAudit: PolicyAuditEntry[];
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
  const [policyAudit, setPolicyAudit] = useState(initialPolicyAudit);
  const [feedback, setFeedback] = useState(initialFeedback);
  const [shares, setShares] = useState<ReviewerShareSummary[]>(initialShares);
  const [shareLinks, setShareLinks] = useState<Record<string, string>>({});
  const [shareTargetRole, setShareTargetRole] = useState<ReviewerFeedback["role"]>("startup-founder");
  const [feedbackResolutions, setFeedbackResolutions] = useState<Record<string, string>>({});
  const [copiedOtelRunId, setCopiedOtelRunId] = useState("");
  const [playgroundTool, setPlaygroundTool] = useState("sendResolution");
  const [playgroundInput, setPlaygroundInput] = useState('{\n  "customerId": "cust-2048",\n  "summary": "Refund issued. Contact alice@example.com for follow-up."\n}');
  const [playgroundResult, setPlaygroundResult] = useState<SimulationResult | null>(null);
  const [simulating, setSimulating] = useState(false);
  const [selectedView, setSelectedView] = useState<DashboardView>("overview");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  useEffect(() => {
    const desktopNavigation = window.matchMedia("(min-width: 1181px)");
    const syncSidebar = () => setSidebarOpen(desktopNavigation.matches);
    syncSidebar();
    desktopNavigation.addEventListener("change", syncSidebar);
    return () => desktopNavigation.removeEventListener("change", syncSidebar);
  }, []);
  useEffect(() => {
    if (!sidebarOpen || window.innerWidth > 1180) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [sidebarOpen]);
  const collapseSidebarOnTouch = () => {
    if (typeof window === "undefined") return;
    if (window.innerWidth <= 1180) {
      setSidebarOpen(false);
    }
  };
  const selectDashboardView = (view: DashboardView) => {
    setSelectedView(view);
    collapseSidebarOnTouch();
  };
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
        enforcementMode: policyState.enforcementMode ?? "enforce",
        destinationAllowlist: policyState.destinationAllowlist,
        piiEgress: policyState.piiEgress,
        paymentEgress: policyState.paymentEgress,
        actionCeilings: policyState.actionCeilings,
        promptInjectionScreens: policyState.promptInjectionScreens
      })
    });
    const payload = (await response.json()) as { policy?: BoundaryPolicy; policyAudit?: PolicyAuditEntry[]; error?: string };
    setSavingPolicy(false);
    if (!response.ok || !payload.policy) {
      setError(payload.error ?? "Policy update failed.");
      return;
    }
    setPolicyState(payload.policy);
    setPolicyAudit((current) => payload.policyAudit ?? current);
  }

  async function simulateToolCall() {
    setSimulating(true);
    setError("");
    setPlaygroundResult(null);
    let parsedInput: unknown;
    try {
      parsedInput = JSON.parse(playgroundInput);
    } catch {
      setSimulating(false);
      setError("Playground input must be valid JSON.");
      return;
    }
    const response = await fetch("/api/traceryx/simulate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ toolName: playgroundTool, input: parsedInput })
    });
    const payload = (await response.json()) as SimulationResult & { error?: string };
    setSimulating(false);
    if (!response.ok) {
      setError(payload.error ?? "Simulation failed.");
      return;
    }
    setPlaygroundResult(payload);
  }

  async function copyIngestCurl() {
    if (!selectedRun) return;
    const command = `curl -X POST "$TRACERYX_URL/api/traceryx/otel/v1/traces" -H "content-type: application/json" -H "cookie: traceryx_runtime_session=$TRACERYX_SESSION_COOKIE" --data @${selectedRun.id}.otlp.json`;
    await navigator.clipboard?.writeText(command);
    setCopiedOtelRunId(selectedRun.id);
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
    <main className={`min-h-screen bg-background text-foreground ${sidebarOpen ? "workspace-shell-sidebar-open" : "workspace-shell-sidebar-closed"}`}>
      <div className="workspace-shell">
        <aside className="workspace-sidebar" id="runtime-dashboard-sidebar" aria-label="Runtime dashboard navigation">
          <div className="mb-2 flex items-start justify-between gap-2">
            <a className="sidebar-brand" href="/runtime">
              <span className="brand-mark">T</span>
              <span>
                <p className="text-sm font-semibold text-foreground">TracerYX</p>
                <p className="eyebrow">Runtime trust plane</p>
              </span>
            </a>
            <Button
              className="h-10 w-10 shrink-0"
              variant="outline"
              size="icon"
              onClick={() => setSidebarOpen(false)}
              aria-label="Close navigation"
            >
              <X className="shrink-0" size={16} />
            </Button>
          </div>
          <div className="sidebar-section">
            <div className="sidebar-status-card">
              <p className="text-xs font-semibold uppercase text-muted-foreground">Authenticated runtime plane</p>
              <p className="mt-2 text-sm font-semibold">{session.name}</p>
              <p className="text-sm text-muted-foreground">{session.email}</p>
            </div>
            <nav className="step-nav" aria-label="Dashboard sections">
              {dashboardViews.map((view) => {
                const active = selectedView === view.value;
                return (
                  <button
                    key={view.value}
                    className={`step-button ${active ? "step-button-active" : ""}`}
                    onClick={() => selectDashboardView(view.value)}
                    type="button"
                  >
                    <view.icon className="mt-0.5 shrink-0" size={16} />
                    <span className="grid gap-0.5">
                      <span className="text-sm font-semibold">{view.label}</span>
                      <span className="text-xs font-normal">{view.helper}</span>
                    </span>
                  </button>
                );
              })}
            </nav>
          </div>
          <div className="mt-auto grid gap-3">
            <Button asChild variant="outline">
              <a href="/runtime/trust">
                <KeyRound size={18} />
                Trust
              </a>
            </Button>
            <Button variant="outline" onClick={logout} disabled={!hydrated}>
              <LogOut size={18} />
              Sign out
            </Button>
          </div>
        </aside>
        {sidebarOpen ? (
          <button
            aria-label="Close navigation"
            className="workspace-sidebar-scrim"
            onClick={() => setSidebarOpen(false)}
            type="button"
          />
        ) : null}
        <section className="workspace-main">
          <header className="workspace-header">
            <Button
              className="workspace-sidebar-toggle h-10 w-10 shrink-0"
              variant="outline"
              size="icon"
              onClick={() => setSidebarOpen((current) => !current)}
              aria-label={sidebarOpen ? "Close navigation" : "Open navigation"}
              aria-expanded={sidebarOpen}
              aria-controls="runtime-dashboard-sidebar"
              title={sidebarOpen ? "Close navigation" : "Open navigation"}
            >
              {sidebarOpen ? <X className="shrink-0" size={16} /> : <Menu className="shrink-0" size={16} />}
            </Button>
            <div className="workspace-title-block">
              <p className="ds-eyebrow">Authenticated runtime plane</p>
              <h1 className="workspace-page-title">Watch, contain, and prove every agent boundary.</h1>
            </div>
            <div className="workspace-account-card" aria-label="Signed in account"><strong>{session.name}</strong><span>{session.email}</span></div>
          </header>

          <section className={`guide-card dashboard-command-bar ${runs.length ? "" : "dashboard-command-bar-compact"}`} aria-label="Run controls">
            <label className="dashboard-command-field">Scenario<select className="ds-field h-10" value={scenarioId} onChange={(event) => setScenarioId(event.target.value)}>{scenarios.map((scenario) => <option key={scenario.id} value={scenario.id}>{scenario.title}</option>)}</select></label>
            <Button className="dashboard-command-button h-10" onClick={startRun} disabled={!hydrated || running}><Play size={18} fill="currentColor" />{running ? "Running agent" : "Run protected agent"}</Button>
            {runs.length ? <label className="dashboard-command-field dashboard-run-field">Run<select className="ds-field h-10" value={selectedRun?.id ?? ""} onChange={(event) => setSelectedRunId(event.target.value)}>{runs.map((run) => <option key={run.id} value={run.id}>{formatRuntimeDate(run.createdAt)} - {run.status}</option>)}</select></label> : null}
          </section>
          {error ? <p className="rounded-lg border ring-destructive/20 bg-destructive/10 p-3 text-destructive">{error}</p> : null}

          {selectedView === "overview" ? (
            <>
              <section className="grid grid-cols-4 gap-3 max-lg:grid-cols-2 max-sm:grid-cols-1">
                <Metric label="Run status" value={selectedRun?.status ?? "No run"} />
                <Metric label="Tool calls" value={String(selectedRun?.toolExecutions.length ?? 0)} />
                <Metric label="Destinations" value={String(selectedRun?.egressLedger.length ?? 0)} />
                <Metric label="Packet hash" value={selectedPacket?.canonicalHash.slice(0, 12) ?? "pending"} mono />
              </section>
              <section className="guide-card">
                <div className="mb-3 flex items-center justify-between gap-3 max-sm:grid">
                  <h2 className="text-2xl font-semibold">Run summary</h2>
                  <span className="rounded-lg border px-3 py-2 text-sm font-semibold">{runs.length} persisted runs</span>
                </div>
                <div className="grid gap-3 text-sm text-muted-foreground">
                  <p>{selectedRun ? `Selected run ${selectedRun.id} is ${selectedRun.status}.` : "Run the agent to create a trace and populate the other views."}</p>
                  <p>Scenario: {scenarios.find((scenario) => scenario.id === scenarioId)?.title ?? "No scenario selected"}</p>
                  <p>{selectedPacket ? `Packet ${selectedPacket.id} is ready for download and verification.` : "No evidence packet has been generated yet."}</p>
                </div>
              </section>
            </>
          ) : null}

          {selectedView === "overview" || selectedView === "lineage" ? (
            <>
              <section id="lineage" className="guide-card">
                <div className="mb-4 flex items-center justify-between gap-3 max-sm:grid">
                  <div>
                    <p className="font-mono text-xs font-semibold uppercase text-brand">Priority 1</p>
                    <h2 className="text-2xl font-semibold">Data-lineage flow graph</h2>
                  </div>
                  <span className="rounded-lg border px-3 py-2 text-sm font-semibold text-brand">Real run data</span>
                </div>
                <LineageFlow run={selectedRun} />
              </section>
              <section className="guide-card">
                <h2 className="mb-3 text-2xl font-semibold">Egress ledger</h2>
                <div className="grid gap-3">
                  {selectedRun?.egressLedger.length ? selectedRun.egressLedger.map((entry) => (
                    <article className="grid grid-cols-[24px_1fr] gap-3 rounded-lg p-3" key={`${entry.destination}-${entry.disposition}`}>
                      {entry.allowed ? <ShieldCheck className="text-brand" size={18} /> : <ShieldAlert className="text-destructive" size={18} />}
                      <div>
                        <strong>{entry.destination}</strong>
                        <p className="mb-1 text-sm text-muted-foreground">{entry.dataClasses.join(" / ")} - {entry.disposition} - {entry.count} event</p>
                        <small className="text-muted-foreground">{entry.reason}</small>
                      </div>
                    </article>
                  )) : <p className="text-muted-foreground">No egress recorded yet.</p>}
                </div>
              </section>
            </>
          ) : null}

          {selectedView === "overview" || selectedView === "evidence" ? (
            <section id="evidence" className="guide-card">
              <h2 className="mb-3 text-2xl font-semibold">Evidence packet deliverable</h2>
              {selectedPacket ? (
                <div className="grid gap-3">
                  <p className="break-all rounded-lg bg-muted ring-1 ring-foreground/10 p-3 font-mono text-xs">{selectedPacket.canonicalHash}</p>
                  <Button asChild variant="outline"><a href={`/api/traceryx/evidence/${selectedPacket.id}/download`}><ArrowDownToLine size={18} />Download packet</a></Button>
                  <Button asChild variant="outline"><a href={`/api/traceryx/evidence/${selectedPacket.id}/trace-claim`}><ArrowDownToLine size={18} />Download TRACE claim</a></Button>
                  <Button asChild variant="outline"><a href={`/api/traceryx/evidence/${selectedPacket.id}/report`} rel="noreferrer" target="_blank"><FileCheck2 size={18} />Attestation report</a></Button>
                  <Button asChild variant="outline"><a href={`/runtime/verify/${selectedPacket.id}`}><ShieldCheck size={18} />Public verify</a></Button>
                  <Button asChild variant="outline"><a href="/traceryx-offline-verifier.html" target="_blank" rel="noreferrer"><ExternalLink size={18} />Offline verifier</a></Button>
                  <Button asChild variant="outline"><a href={`/api/traceryx/runs/${selectedRun?.id}/otel`}><GitBranch size={18} />OTel export</a></Button>
                  <Button variant="outline" onClick={copyIngestCurl}><GitBranch size={18} />{copiedOtelRunId === selectedRun?.id ? "Ingest curl copied" : "Copy ingest curl"}</Button>
                  <small className="text-muted-foreground">Signed with {keyId}. The richer TracerYX packet includes a TRACE-compatible trust record projection and the honest software-attestation limitations.</small>
                </div>
              ) : (
                <p className="text-muted-foreground">Run the agent to generate a packet.</p>
              )}
            </section>
          ) : null}

          {selectedView === "overview" || selectedView === "controls" ? (
            <section id="controls" className="guide-card">
              <div className="mb-4 flex items-center justify-between gap-3">
                <h2 className="text-2xl font-semibold">Compliance control posture</h2>
                <span className="rounded-lg border px-3 py-2 text-sm">{runs.length} persisted runs</span>
              </div>
              <div className="grid grid-cols-4 gap-3 max-lg:grid-cols-2 max-sm:grid-cols-1">{controls.map((control) => <article className="rounded-lg p-4 ring-1 ring-foreground/10" key={control.framework}><strong>{control.framework}</strong><p className="text-brand">{control.pass}/{control.total} pass</p><small className="text-muted-foreground">{control.latestEvidence}</small></article>)}</div>
            </section>
          ) : null}

          {selectedView === "overview" || selectedView === "reviewers" ? (
            <section id="reviewers" className="guide-card">
              <div className="mb-4 flex items-start justify-between gap-3 max-sm:grid">
                <div>
                  <p className="font-mono text-xs font-semibold uppercase text-brand">Reviewer loop</p>
                  <h2 className="text-2xl font-semibold">Founder and enterprise readiness</h2>
                </div>
                <div className="flex flex-wrap justify-end gap-2">
                  <label className="grid gap-1 text-xs font-semibold text-muted-foreground">Review persona<select className="ds-field h-10 text-sm text-foreground" value={shareTargetRole} onChange={(event) => setShareTargetRole(event.target.value as ReviewerFeedback["role"])}>{reviewerCoverageRoles.map((role) => <option key={role.role} value={role.role}>{role.label}</option>)}</select></label>
                  <Button variant="outline" onClick={() => createExternalReviewLink()} disabled={!hydrated || creatingShare || !externalReviewReady}>
                    <Link2 size={16} />
                    {creatingShare ? "Creating link" : "Create external review link"}
                  </Button>
                  <Button asChild variant="outline">
                    <a href="/api/traceryx/reviewer-packet">
                      <ArrowDownToLine size={16} />
                      Download reviewer packet
                    </a>
                  </Button>
                  <Button asChild variant="outline" size="sm">
                    <span className="text-sm">
                      <ListChecks size={16} />
                      {readiness.filter((item) => item.status === "ready").length}/{readiness.length} ready
                    </span>
                  </Button>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">
                {readiness.map((item) => <article className="rounded-lg p-4 ring-1 ring-foreground/10" key={item.label}><strong>{item.label}</strong><p className={item.status === "ready" ? "text-success" : item.status === "human" ? "text-warning" : "text-destructive"}>{item.status}</p><small className="text-muted-foreground">{item.detail}</small></article>)}
              </div>
              <div className="mt-4 grid grid-cols-3 gap-3 max-lg:grid-cols-1">
                {launchChecklist.map((item) => <article className="rounded-lg p-4 ring-1 ring-foreground/10" key={item.id}><strong>{item.label}</strong><p className={item.status === "ready" ? "text-success" : "text-destructive"}>{item.status}</p><small className="text-muted-foreground">{item.detail}</small></article>)}
              </div>
              <div className="mt-4 grid gap-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-lg font-semibold">Reviewer targets</h3>
                  <div className="flex flex-wrap gap-2">
                    <span className="rounded-lg border px-3 py-2 text-sm font-semibold">{reviewerCoverage.coveredRoles}/{reviewerCoverage.requiredRoles} roles covered</span>
                    <span className="rounded-lg border px-3 py-2 text-sm font-semibold">{reviewerCoverage.externalCoveredRoles}/{reviewerCoverage.requiredRoles} external roles covered</span>
                  </div>
                </div>
                {reviewerTargets.length ? (
                  <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">
                    {reviewerTargets.map((target) => {
                      const pendingShare = pendingSharesByRole.get(target.role);
                      const rubric = getReviewerRoleRubric(target.role);
                      return (
                        <article className="rounded-lg p-4 ring-1 ring-foreground/10" data-dashboard-reviewer-target={target.role} key={target.role}>
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <strong>{target.label}</strong>
                            <span className="rounded-lg border px-2 py-1 text-xs font-semibold">{formatReviewerStatus(target.status)}</span>
                          </div>
                          <p className="mt-2 text-sm text-muted-foreground">{target.reason}</p>
                          <small className="text-muted-foreground">{target.requestedProof}</small>
                          {rubric ? <p className="mt-3 rounded-lg bg-muted ring-1 ring-foreground/10 px-3 py-2 text-xs text-muted-foreground" data-dashboard-reviewer-rubric={target.role}>Rubric: {rubric.challengeQuestions[0]}</p> : null}
                          {pendingShare ? <p className="mt-3 rounded-lg border bg-accent px-3 py-2 text-xs font-semibold text-success" data-dashboard-target-share-status={target.role}>{pendingShare.activeLinks} active external link{pendingShare.activeLinks === 1 ? "" : "s"} pending{pendingShare.lastViewedAt ? ` - last viewed ${formatRuntimeDate(pendingShare.lastViewedAt)}` : ""}</p> : null}
                          <Button className="mt-3" size="sm" variant="outline" onClick={() => createExternalReviewLink(target.role)} disabled={!hydrated || creatingShare || !externalReviewReady || target.openObjections > 0}>
                            <Link2 size={15} />
                            {pendingShare ? `Create another link for ${target.label}` : `Create link for ${target.label}`}
                          </Button>
                        </article>
                      );
                    })}
                  </div>
                ) : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">All required reviewer roles have external signals and no open objections.</p>}
              </div>
              <div className="mt-4 grid gap-3">
                <h3 className="text-lg font-semibold">Missing proof themes</h3>
                {missingProofThemes.length ? <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">{missingProofThemes.map((theme) => <article className="rounded-lg p-4 ring-1 ring-foreground/10" data-gap-category={theme.category} key={theme.category}><strong>{theme.label}</strong><p className={theme.open ? "text-warning" : "text-success"}>{theme.open} open / {theme.total} total</p><small className="text-muted-foreground">{theme.proofPrompt}</small>{theme.roles.length ? <p className="mt-2 text-xs text-muted-foreground">Roles: {theme.roles.join(", ")}</p> : null}</article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No structured missing proof themes yet.</p>}
              </div>
              <div className="mt-4 grid gap-3">
                <h3 className="text-lg font-semibold">Resolved improvements</h3>
                {resolvedImprovements.length ? <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">{resolvedImprovements.map((item) => <article className="rounded-lg p-4 ring-1 ring-foreground/10" data-dashboard-resolved-improvement={item.gapCategory} key={`${item.gapCategory}-${item.status}`}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{item.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{formatReviewerStatus(item.status)}</span></div><p className="mt-2 text-sm text-muted-foreground">{item.resolved} resolved / {item.open} open</p><small className="text-muted-foreground">{item.proofPrompt}</small></article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No resolved reviewer themes have been recorded yet.</p>}
              </div>
              <div className="mt-4 grid gap-3">
                <h3 className="text-lg font-semibold">Improvement ledger</h3>
                {improvementLedger.length ? <div className="grid grid-cols-2 gap-3 max-lg:grid-cols-1">{improvementLedger.map((item) => <article className="rounded-lg p-4 ring-1 ring-foreground/10" data-dashboard-improvement={item.id} key={item.id}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{item.company ?? item.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{formatReviewerStatus(item.status)}</span></div><p className="mt-2 text-sm text-muted-foreground">{item.resolution}</p><small className="text-muted-foreground">Requested proof: {item.requestedProof}</small>{item.objection ? <p className="mt-2 text-xs text-muted-foreground">Objection: {item.objection}</p> : null}<div className="mt-3 flex flex-wrap gap-2"><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Area: {item.label}</span><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Role: {formatReviewerStatus(item.reviewerRole)}</span><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Source: {formatReviewerStatus(item.source)}</span></div></article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No resolved objection has a resolution note yet.</p>}
              </div>
              <div className="mt-5 grid grid-cols-[.9fr_1.1fr] gap-4 max-lg:grid-cols-1">
                <div className="grid gap-3 rounded-lg p-4">
                  <h3 className="text-lg font-semibold">Capture reviewer signal</h3>
                  <label className="grid gap-1 text-sm font-semibold">Reviewer role<select className="ds-field h-10" value={feedbackForm.role} onChange={(event) => setFeedbackForm((current) => ({ ...current, role: event.target.value as ReviewerFeedback["role"] }))}>{reviewerCoverageRoles.map((role) => <option key={role.role} value={role.role}>{role.label}</option>)}</select></label>
                  <label className="grid gap-1 text-sm font-semibold">Company<input className="ds-field h-10" value={feedbackForm.company} onChange={(event) => setFeedbackForm((current) => ({ ...current, company: event.target.value }))} /></label>
                  {selectedFeedbackRubric && !isFeedbackApproval ? (
                    <div className="rounded-lg bg-muted ring-1 ring-foreground/10 p-3" data-dashboard-review-prompt-actions>
                      <p className="text-sm font-semibold">Use a rubric prompt as missing proof</p>
                      <div className="mt-2 flex flex-wrap gap-2">
                        {selectedFeedbackRubric.missingProofPrompts.map((prompt) => (
                          <Button
                            className="h-auto rounded-lg px-3 py-2 text-left text-xs font-semibold"
                            key={prompt}
                            onClick={() => applyFeedbackMissingProofPrompt(prompt)}
                            size="sm"
                            variant="outline"
                            type="button"
                          >
                            Use proof prompt: {prompt}
                          </Button>
                        ))}
                      </div>
                    </div>
                  ) : null}
                  <label className="grid gap-1 text-sm font-semibold">{isFeedbackApproval ? "Evidence area" : "Missing proof area"}<select className="ds-field h-10" value={feedbackForm.gapCategory} onChange={(event) => setFeedbackForm((current) => ({ ...current, gapCategory: event.target.value as NonNullable<ReviewerFeedback["gapCategory"]> }))}>{reviewerGapCategories.map((category) => <option key={category.id} value={category.id}>{category.label}</option>)}</select></label>
                  {isFeedbackApproval ? null : <label className="grid gap-1 text-sm font-semibold">Objection priority<select className="ds-field h-10" value={feedbackForm.priority} onChange={(event) => setFeedbackForm((current) => ({ ...current, priority: event.target.value as ReviewerFeedback["priority"] }))}><option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option></select></label>}
                  <div className="grid gap-1 text-sm font-semibold"><label htmlFor="dashboard-review-verdict">Verdict</label><select className="ds-field h-10" id="dashboard-review-verdict" value={feedbackForm.verdict} onChange={(event) => updateFeedbackVerdict(event.target.value as NonNullable<ReviewerFeedback["verdict"]>)}><option value="approve">approve</option><option value="needs-changes">needs changes</option><option value="blocked">blocked</option></select></div>
                  <div className="grid gap-1 text-sm font-semibold"><label htmlFor="dashboard-review-score">Readiness score</label><input className="ds-field h-10" id="dashboard-review-score" max={5} min={1} type="number" value={feedbackForm.readinessScore} onChange={(event) => setFeedbackForm((current) => ({ ...current, readinessScore: Number(event.target.value) }))} /></div>
                  <label className="grid gap-1 text-sm font-semibold">{isFeedbackApproval ? "Approval note" : "Objection"}<textarea className="ds-field min-h-24" placeholder={isFeedbackApproval ? "Optional" : ""} value={feedbackForm.blocker} onChange={(event) => setFeedbackForm((current) => ({ ...current, blocker: event.target.value }))} /></label>
                  <label className="grid gap-1 text-sm font-semibold">{isFeedbackApproval ? "Evidence inspected" : "Requested proof"}<textarea className="ds-field min-h-20" placeholder={isFeedbackApproval ? "Optional" : ""} value={feedbackForm.requestedProof} onChange={(event) => setFeedbackForm((current) => ({ ...current, requestedProof: event.target.value }))} /></label>
                  <Button onClick={submitFeedback} disabled={!hydrated || submittingFeedback}>{submittingFeedback ? "Saving" : isFeedbackApproval ? "Save reviewer approval" : "Save reviewer objection"}</Button>
                </div>
                <div className="grid content-start gap-3">
                {feedback.length ? feedback.map((item) => (
                  <article className="rounded-lg p-4 ring-1 ring-foreground/10" data-feedback-id={item.id} key={item.id}>
                    <div className="flex items-center justify-between gap-3">
                      <strong>{item.company}</strong>
                      <span className="rounded-lg border px-2 py-1 text-xs font-semibold">{item.priority}</span>
                    </div>
                    <p className="mt-2 text-sm text-muted-foreground">{item.blocker}</p>
                    <p className="mt-2 text-xs text-muted-foreground">{item.verdict === "approve" ? "Evidence" : "Needs"}: {item.requestedProof}</p>
                    <div className="mt-3 flex flex-wrap gap-2">
                      <span className="rounded-lg border px-2 py-1 text-xs font-semibold">Area: {reviewerGapCategoryLabel(item.gapCategory)}</span>
                      <span className="rounded-lg border px-2 py-1 text-xs font-semibold">Verdict: {item.verdict ?? "needs-changes"}</span>
                      <span className="rounded-lg border px-2 py-1 text-xs font-semibold">Score: {item.readinessScore ?? 3}/5</span>
                      <span className="rounded-lg border px-2 py-1 text-xs font-semibold">Source: {formatReviewerStatus(item.source ?? "dashboard")}</span>
                      {item.targetRole ? <span className="rounded-lg border px-2 py-1 text-xs font-semibold">Target: {reviewerRoleLabel(item.targetRole)}</span> : null}
                    </div>
                    <div className="mt-3 flex flex-wrap items-center gap-2">
                      <span className={`rounded-lg border px-2 py-1 text-xs font-semibold ${item.status === "resolved" ? "text-success" : item.status === "triaged" ? "text-info" : "text-warning"}`}>{item.status}</span>
                      <Button
                        className="h-8"
                        size="sm"
                        variant="outline"
                        onClick={() => updateFeedbackStatus(item.id, "triaged")}
                        disabled={!hydrated || updatingFeedbackId === item.id}
                      >
                        Mark triaged
                      </Button>
                      <Button
                        className="h-8"
                        size="sm"
                        variant="outline"
                        onClick={() => updateFeedbackStatus(item.id, "resolved")}
                        disabled={!hydrated || updatingFeedbackId === item.id}
                      >
                        Mark resolved
                      </Button>
                    </div>
                    <input className="ds-field mt-2 h-9 w-full text-sm" placeholder="Resolution note" value={feedbackResolutions[item.id] ?? item.resolution ?? ""} onChange={(event) => setFeedbackResolutions((current) => ({ ...current, [item.id]: event.target.value }))} />
                    {item.resolution ? <p className="mt-2 rounded-lg border bg-accent p-2 text-xs text-success">Resolution: {item.resolution}</p> : null}
                    <small className="mt-2 block text-muted-foreground">{item.role} - {formatRuntimeDate(item.createdAt)}</small>
                  </article>
                )) : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No reviewer signals captured yet.</p>}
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
                  return <article className="rounded-lg p-4 ring-1 ring-foreground/10" data-share-id={share.id} key={share.id}>
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <strong>{share.label}</strong>
                        <p className="text-xs text-muted-foreground">Target: {reviewerRoleLabel(share.targetRole)} - {share.disabledAt ? `Disabled ${formatRuntimeDate(share.disabledAt)}` : `Expires ${formatRuntimeDate(share.expiresAt)}`}{share.lastViewedAt ? ` - last viewed ${formatRuntimeDate(share.lastViewedAt)}` : ""}</p>
                        {response ? <p className="mt-2 rounded-lg border bg-accent px-3 py-2 text-xs font-semibold text-success" data-dashboard-share-response={share.id}>Response recorded by {response.company} - {formatReviewerStatus(response.verdict ?? "needs-changes")} - {response.readinessScore ?? 3}/5</p> : null}
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {share.disabledAt ? <span className="rounded-lg border px-3 py-2 text-xs font-semibold text-destructive">Disabled</span> : response ? <span className="rounded-lg border px-3 py-2 text-xs font-semibold text-brand">Responded</span> : shareLinks[share.id] ? <Button asChild variant="outline" size="sm"><a className="inline-flex h-9 items-center gap-2" href={shareLinks[share.id]}><ExternalLink size={15} />Open external review link</a></Button> : <span className="rounded-lg border px-3 py-2 text-xs text-muted-foreground">Generate a new link to reveal its token.</span>}
                        {share.disabledAt ? null : <Button className="h-9" size="sm" variant="outline" onClick={() => disableExternalReviewLink(share.id)} disabled={!hydrated || updatingShareId === share.id}>{updatingShareId === share.id ? "Disabling" : "Disable review link"}</Button>}
                      </div>
                    </div>
                  </article>;
                }) : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No external review links created yet.</p>}
              </div>
            </section>
          ) : null}

          {selectedView === "overview" || selectedView === "policy" ? (
            <section className="guide-card">
              <div className="mb-3 flex items-center justify-between gap-3 max-sm:grid">
                <h2 className="text-2xl font-semibold">Boundary enforcement policy v{policyState.version}</h2>
                <Button variant="outline" onClick={savePolicy} disabled={!hydrated || savingPolicy}>
                  {savingPolicy ? "Saving" : "Save policy"}
                </Button>
              </div>
              <div className="grid grid-cols-3 gap-3 text-sm max-lg:grid-cols-1">
                <label className="grid gap-2 rounded-lg p-3 font-semibold text-muted-foreground">
                  Enforcement mode
                  <select
                    className="ds-field h-10 text-foreground"
                    value={policyState.enforcementMode ?? "enforce"}
                    onChange={(event) => setPolicyState((current) => ({ ...current, enforcementMode: event.target.value as NonNullable<BoundaryPolicy["enforcementMode"]> }))}
                  >
                    <option value="enforce">enforce - apply redact, hash, and block</option>
                    <option value="shadow">shadow - record decisions, let calls through</option>
                  </select>
                  <span className="text-xs font-normal">Shadow mode shows what would have been blocked without touching live traffic. Decisions are still recorded and signed.</span>
                </label>
                <label className="grid gap-2 rounded-lg p-3 font-semibold text-muted-foreground">
                  Destination allowlist
                  <textarea
                    className="ds-field min-h-24 font-mono text-xs text-foreground"
                    value={policyState.destinationAllowlist.join("\n")}
                    onChange={(event) => setPolicyState((current) => ({ ...current, destinationAllowlist: lines(event.target.value) }))}
                  />
                </label>
                <label className="grid gap-2 rounded-lg p-3 font-semibold text-muted-foreground">
                  PII egress
                  <select
                    className="ds-field h-10 text-foreground"
                    value={policyState.piiEgress}
                    onChange={(event) => setPolicyState((current) => ({ ...current, piiEgress: event.target.value as BoundaryPolicy["piiEgress"] }))}
                  >
                    <option value="redact">redact</option>
                    <option value="block">block</option>
                  </select>
                </label>
                <label className="grid gap-2 rounded-lg p-3 font-semibold text-muted-foreground">
                  Payment egress
                  <select
                    className="ds-field h-10 text-foreground"
                    value={policyState.paymentEgress}
                    onChange={(event) => setPolicyState((current) => ({ ...current, paymentEgress: event.target.value as BoundaryPolicy["paymentEgress"] }))}
                  >
                    <option value="hash">hash</option>
                    <option value="block">block</option>
                  </select>
                </label>
                <label className="grid gap-2 rounded-lg p-3 font-semibold text-muted-foreground">
                  Payment ceiling cents
                  <input
                    className="ds-field h-10 text-foreground"
                    type="number"
                    min={1}
                    value={policyState.actionCeilings.maxPaymentCents}
                    onChange={(event) => setPolicyState((current) => ({ ...current, actionCeilings: { ...current.actionCeilings, maxPaymentCents: Number(event.target.value) } }))}
                  />
                </label>
                <label className="grid gap-2 rounded-lg p-3 font-semibold text-muted-foreground">
                  Webhook byte ceiling
                  <input
                    className="ds-field h-10 text-foreground"
                    type="number"
                    min={1}
                    value={policyState.actionCeilings.maxWebhookPayloadBytes}
                    onChange={(event) => setPolicyState((current) => ({ ...current, actionCeilings: { ...current.actionCeilings, maxWebhookPayloadBytes: Number(event.target.value) } }))}
                  />
                </label>
                <label className="grid gap-2 rounded-lg p-3 font-semibold text-muted-foreground">
                  Keyword injection screens
                  <textarea
                    className="ds-field min-h-24 font-mono text-xs text-foreground"
                    value={policyState.promptInjectionScreens.join("\n")}
                    onChange={(event) => setPolicyState((current) => ({ ...current, promptInjectionScreens: lines(event.target.value) }))}
                  />
                </label>
              </div>
              <p className="mt-3 text-sm text-muted-foreground">Secret egress is always blocked in this build.</p>
              <div className="mt-4 grid gap-3">
                <h3 className="text-lg font-semibold">Policy version history</h3>
                {policyAudit.length ? <div className="grid gap-2">{policyAudit.slice(0, 5).map((entry) => <article className="rounded-lg p-3 ring-1 ring-foreground/10" key={entry.id}><div className="flex flex-wrap items-center justify-between gap-2"><strong>v{entry.previousVersion} to v{entry.nextVersion}</strong><span className="text-xs text-muted-foreground">{formatRuntimeDate(entry.changedAt)}</span></div><p className="mt-1 text-sm text-muted-foreground">{entry.actorEmail} changed {entry.changes.map((change) => change.field).join(", ") || "policy metadata"}.</p></article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No policy changes have been recorded yet.</p>}
              </div>
              <div className="mt-4 grid gap-3" data-policy-playground>
                <h3 className="text-lg font-semibold">Policy playground</h3>
                <p className="text-sm text-muted-foreground">Test a tool call against the saved policy without running an agent or recording anything. The rule trace explains exactly why a call is allowed, redacted, hashed, or blocked.</p>
                <div className="grid grid-cols-[220px_1fr] items-start gap-3 max-lg:grid-cols-1">
                  <label className="grid gap-2 text-sm font-semibold text-muted-foreground">
                    Tool
                    <select className="ds-field h-10 text-foreground" value={playgroundTool} onChange={(event) => setPlaygroundTool(event.target.value)}>
                      <option value="lookupCustomer">lookupCustomer</option>
                      <option value="fetchOrder">fetchOrder</option>
                      <option value="chargeRefund">chargeRefund</option>
                      <option value="sendResolution">sendResolution</option>
                    </select>
                    <Button variant="outline" onClick={simulateToolCall} disabled={!hydrated || simulating}>
                      <Play size={16} />{simulating ? "Simulating" : "Simulate call"}
                    </Button>
                  </label>
                  <label className="grid gap-2 text-sm font-semibold text-muted-foreground">
                    Tool input JSON
                    <textarea className="ds-field min-h-28 font-mono text-xs text-foreground" value={playgroundInput} onChange={(event) => setPlaygroundInput(event.target.value)} />
                  </label>
                </div>
                {playgroundResult ? (
                  <article className="grid gap-2 rounded-lg p-4 ring-1 ring-foreground/10" data-playground-result>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded-lg px-2 py-1 text-xs font-semibold ring-1 ring-foreground/10 ${playgroundResult.decision.allowed ? "text-success" : "text-destructive"}`}>{playgroundResult.decision.action}</span>
                      <span className="rounded-lg px-2 py-1 text-xs font-semibold ring-1 ring-foreground/10">policy v{playgroundResult.policyVersion} ({playgroundResult.enforcementMode})</span>
                      <span className="rounded-lg px-2 py-1 text-xs font-semibold ring-1 ring-foreground/10">destination: {playgroundResult.destination}</span>
                      <span className="rounded-lg px-2 py-1 text-xs font-semibold ring-1 ring-foreground/10">classes: {playgroundResult.decision.dataClasses.join(", ")}</span>
                    </div>
                    <p className="text-sm">{playgroundResult.decision.reason}</p>
                    <p className="text-xs text-muted-foreground">Rule trace: <code className="font-mono">{(playgroundResult.decision.matchedRules ?? []).join(" → ") || "n/a"}</code></p>
                    {playgroundResult.transformedPreview !== null && playgroundResult.decision.action !== "allowed" ? (
                      <pre className="overflow-x-auto rounded-lg bg-muted p-3 font-mono text-xs">{JSON.stringify(playgroundResult.transformedPreview, null, 2)}</pre>
                    ) : null}
                  </article>
                ) : null}
              </div>
            </section>
          ) : null}
        </section>
      </div>
    </main>
  );
}

function Metric({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return <div className="grid min-h-24 content-between rounded-lg bg-card ring-1 ring-foreground/10 p-4"><span className="text-xs font-semibold uppercase text-muted-foreground">{label}</span><strong className={`text-2xl ${mono ? "font-mono" : ""}`}>{value}</strong></div>;
}

function aggregateControls(runs: RuntimeRun[]) {
  const frameworks = ["SOC 2", "GDPR Article 32", "PCI-DSS", "EU AI Act", "HIPAA 164.312"] as const;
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
