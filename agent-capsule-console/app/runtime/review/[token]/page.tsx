import { ArrowDownToLine, ArrowRight, FileCheck2, KeyRound, ShieldCheck } from "lucide-react";
import { notFound } from "next/navigation";

import { PublicReviewForm } from "@/components/traceryx/public-review-form";
import { buildReviewerPacket } from "@/lib/traceryx/reviewer-packet";
import { getReviewerRoleRubric } from "@/lib/traceryx/reviewer-coverage";
import { publicReviewerReceipt } from "@/lib/traceryx/reviewer-share";
import { getReviewerShareByToken, listReviewerFeedback, recordReviewerShareView } from "@/lib/traceryx/store";
import { Button } from "@/components/ui/button";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type ReviewerRun = Awaited<ReturnType<typeof buildReviewerPacket>>["runs"][number];

export default async function ExternalReviewPage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const share = await getReviewerShareByToken(token);
  if (!share) notFound();
  await recordReviewerShareView(share.id);
  const packet = await buildReviewerPacket(share.orgId, {
    includeFeedbackDetail: false,
    includeEvidenceDownloadPath: false
  });
  const existingReceipt = (await listReviewerFeedback(share.orgId))
    .filter((item) => item.shareId === share.id)
    .map(publicReviewerReceipt)
    .at(0);
  const reviewerRubric = getReviewerRoleRubric(share.targetRole);
  const runs = packet.runs.slice(0, 4);
  return (
    <main className="min-h-screen bg-aurora p-5 text-foreground">
      <header className="mx-auto flex min-h-16 w-[min(1180px,100%)] items-center justify-between rounded-lg bg-card ring-1 ring-foreground/10 px-4 shadow-sm">
        <a className="flex items-center gap-3 text-lg font-semibold" href="/runtime"><span className="grid h-9 w-9 place-items-center rounded-lg bg-brand text-sm font-semibold text-brand-foreground">T</span>TracerYX</a>
        <Button asChild variant="outline" size="sm"><a href="/runtime/trust"><KeyRound size={16} />Trust</a></Button>
      </header>
      <section className="mx-auto grid w-[min(1180px,100%)] grid-cols-[.9fr_1.1fr] items-end gap-8 py-14 max-lg:grid-cols-1">
        <div>
          <p className="font-mono text-xs font-semibold uppercase text-brand">External review link</p>
          <h1 className="mt-3 text-5xl font-semibold tracking-normal max-md:text-3xl">External TracerYX review</h1>
          <p className="mt-4 max-w-2xl text-lg text-muted-foreground">This page shows safe runtime evidence generated from persisted agent runs. It excludes passwords, private signing keys, raw prompts, and raw tool payloads.</p>
        </div>
        <div className="grid grid-cols-6 gap-3 max-xl:grid-cols-3 max-lg:grid-cols-2 max-sm:grid-cols-1">
          <Metric label="Runs" value={String(packet.generatedFrom.runs)} />
          <Metric label="Evidence" value={String(packet.generatedFrom.evidencePackets)} />
          <Metric label="Review signals" value={String(packet.generatedFrom.reviewerFeedback)} />
          <Metric label="Approvals" value={String(packet.generatedFrom.reviewerSignal.approvalCount)} />
          <Metric label="Open objections" value={String(packet.generatedFrom.openReviewerObjections)} />
          <Metric label="Avg score" value={packet.generatedFrom.reviewerSignal.averageReadinessScore ? `${packet.generatedFrom.reviewerSignal.averageReadinessScore}/5` : "n/a"} />
        </div>
      </section>
      <section className="mx-auto grid w-[min(1180px,100%)] gap-4">
        <div className="rounded-lg bg-card ring-1 ring-foreground/10 p-5">
          <div className="flex items-start justify-between gap-3 max-md:grid">
            <div><h2 className="text-2xl font-semibold">Review packet summary</h2><p className="mt-1 text-muted-foreground">{share.label} expires {formatDate(share.expiresAt)}.</p>{share.targetRole ? <p className="mt-1 text-sm font-semibold text-brand">Target reviewer: {formatLoopStatus(share.targetRole)}</p> : null}</div>
            <div className="flex flex-wrap gap-2">
              <Button asChild variant="outline" size="sm" className="h-10" >
                <a href={`/api/traceryx/reviewer-share/${encodeURIComponent(token)}/packet`}>
                  <ArrowDownToLine size={16} />
                  Download safe packet
                </a>
              </Button>
              <Button asChild variant="outline" size="sm" className="h-10">
                <a href="/runtime/trust">
                  <ShieldCheck size={16} />
                  Verify public key
                </a>
              </Button>
            </div>
          </div>
          <div className="mt-4 grid grid-cols-2 gap-3 max-lg:grid-cols-1">
            {runs.length ? runs.map((run) => (
              <article className="rounded-lg p-4" key={run.id}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <strong>{run.agentName}</strong>
                  <span className="rounded-lg border px-2 py-1 text-xs font-semibold">{run.status}</span>
                </div>
                <p className="mt-2 text-sm text-muted-foreground">{run.summary}</p>
                <p className="mt-2 text-xs text-muted-foreground">{run.toolCallCount} tool calls - {run.egressLedger.length} destinations - {run.spanCount} spans</p>
                {run.evidence ? <Button asChild variant="outline" size="sm" className="mt-3"><a className="inline-flex items-center gap-2 text-sm" href={run.evidence.publicVerifyPath}><ArrowRight size={14} />Public verify</a></Button> : null}
              </article>
            )) : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No persisted runtime runs are available yet.</p>}
          </div>
          <div className="mt-4 grid grid-cols-3 gap-3 max-lg:grid-cols-1">
            {packet.generatedFrom.launchChecklist.map((item) => <article className="rounded-lg p-3" key={item.id}><strong>{item.label}</strong><p className={item.status === "ready" ? "text-success" : "text-destructive"}>{item.status}</p><small className="text-muted-foreground">{item.detail}</small></article>)}
          </div>
          {reviewerRubric ? <section className="mt-4 rounded-lg bg-accent ring-1 ring-foreground/10 p-4" data-public-reviewer-rubric={reviewerRubric.role}><p className="font-mono text-xs font-semibold uppercase text-brand">Reviewer rubric</p><h3 className="mt-1 text-lg font-semibold">{reviewerRubric.label}</h3><p className="mt-2 text-sm text-muted-foreground">{reviewerRubric.reviewFocus}</p><p className="mt-2 text-sm font-semibold text-foreground">Approval bar: {reviewerRubric.approvalBar}</p><div className="mt-3 grid grid-cols-2 gap-3 max-lg:grid-cols-1"><div><h4 className="text-xs font-semibold uppercase text-muted-foreground">Challenge questions</h4><ul className="mt-2 grid gap-2 text-sm text-muted-foreground">{reviewerRubric.challengeQuestions.map((question) => <li className="rounded-lg bg-card p-2 ring-1 ring-foreground/10" key={question}>{question}</li>)}</ul></div><div><h4 className="text-xs font-semibold uppercase text-muted-foreground">Missing proof to ask for</h4><ul className="mt-2 grid gap-2 text-sm text-muted-foreground">{reviewerRubric.missingProofPrompts.map((prompt) => <li className="rounded-lg bg-card p-2 ring-1 ring-foreground/10" key={prompt}>{prompt}</li>)}</ul></div></div></section> : null}
          <div className="mt-4 grid gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-lg font-semibold">Reviewer coverage</h3>
              <div className="flex flex-wrap gap-2">
                <span className="rounded-lg border px-3 py-2 text-sm font-semibold">{packet.generatedFrom.reviewerCoverage.coveredRoles}/{packet.generatedFrom.reviewerCoverage.requiredRoles} roles covered</span>
                <span className="rounded-lg border px-3 py-2 text-sm font-semibold">{packet.generatedFrom.reviewerCoverage.externalCoveredRoles}/{packet.generatedFrom.reviewerCoverage.requiredRoles} external roles covered</span>
              </div>
            </div>
            <div className="grid grid-cols-5 gap-3 max-lg:grid-cols-2 max-sm:grid-cols-1">
              {packet.generatedFrom.reviewerCoverage.roles.map((role) => <article className="rounded-lg p-3" data-reviewer-role={role.role} key={role.role}><strong>{role.label}</strong><p className={role.status === "covered" ? "text-success" : role.status === "needs-follow-up" ? "text-warning" : "text-destructive"}>{role.status}</p><small className="text-muted-foreground">{role.total} signals - {role.external} external - {role.openObjections} open objections</small></article>)}
            </div>
          </div>
          <div className="mt-4 grid gap-3">
            <h3 className="text-lg font-semibold">Missing proof themes</h3>
            {packet.generatedFrom.missingProofThemes.length ? <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">{packet.generatedFrom.missingProofThemes.map((theme) => <article className="rounded-lg p-3" data-gap-category={theme.category} key={theme.category}><strong>{theme.label}</strong><p className={theme.open ? "text-warning" : "text-success"}>{theme.open} open / {theme.total} total</p><small className="text-muted-foreground">{theme.proofPrompt}</small></article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No missing proof themes have been captured yet.</p>}
          </div>
        </div>
        <section className="rounded-lg bg-card ring-1 ring-foreground/10 p-5">
          <p className="font-mono text-xs font-semibold uppercase text-brand">Improvement loop</p>
          <h2 className="mt-1 text-2xl font-semibold">Review loop snapshot</h2>
          <div className="mt-4 grid grid-cols-4 gap-3 max-lg:grid-cols-2 max-sm:grid-cols-1">
            <Metric label="Loop status" value={formatLoopStatus(packet.reviewLoop.status)} />
            <Metric label="Ready to send" value={packet.reviewLoop.readyForNextExternalReview ? "yes" : "no"} />
            <Metric label="Open objections" value={String(packet.reviewLoop.openObjections)} />
            <Metric label="Critical open" value={String(packet.reviewLoop.criticalOpenObjections)} />
          </div>
          <div className="mt-4 grid grid-cols-4 gap-3 max-xl:grid-cols-2 max-lg:grid-cols-1">
            <div className="grid gap-2">
              <h3 className="text-sm font-semibold uppercase text-muted-foreground">Reviewer targets</h3>
            {packet.reviewLoop.nextReviewerTargets.length ? packet.reviewLoop.nextReviewerTargets.map((target) => {
                const pendingInvite = packet.reviewLoop.pendingReviewerInvitations.roles.find((invite) => invite.role === target.role);
                return <div className="rounded-lg p-3" data-reviewer-target={target.role} key={target.role}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{target.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{formatLoopStatus(target.status)}</span></div><p className="mt-1 text-sm text-muted-foreground">{target.reason}</p><small className="text-muted-foreground">{target.requestedProof}</small>{pendingInvite ? <p className="mt-2 rounded-lg bg-accent ring-1 ring-foreground/10 px-3 py-2 text-xs font-semibold text-success" data-reviewer-target-invitation={target.role}>{pendingInvite.activeLinks} active external link{pendingInvite.activeLinks === 1 ? "" : "s"} pending{pendingInvite.lastViewedAt ? ` - last viewed ${formatDate(pendingInvite.lastViewedAt)}` : ""}</p> : null}</div>;
              }) : <p className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">All required reviewer roles have external signals and no open objections.</p>}
            </div>
            <div className="grid gap-2">
              <h3 className="text-sm font-semibold uppercase text-muted-foreground">Next actions</h3>
              {packet.reviewLoop.nextActions.length ? packet.reviewLoop.nextActions.map((action, index) => <div className="rounded-lg p-3" key={`${action.type}-${action.label}-${index}`}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{action.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{action.priority}</span></div><p className="mt-1 text-sm text-muted-foreground">{action.requestedProof}</p></div>) : <p className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">No reviewer-driven next actions are open.</p>}
            </div>
            <div className="grid gap-2">
              <h3 className="text-sm font-semibold uppercase text-muted-foreground">Resolved improvements</h3>
              {packet.reviewLoop.resolvedImprovements.length ? packet.reviewLoop.resolvedImprovements.map((item) => <div className="rounded-lg p-3" key={`${item.gapCategory}-${item.status}`}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{item.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{item.status}</span></div><p className="mt-1 text-sm text-muted-foreground">{item.resolved} resolved / {item.open} open</p><small className="text-muted-foreground">{item.proofPrompt}</small></div>) : <p className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">No resolved reviewer themes have been recorded yet.</p>}
            </div>
            <div className="grid gap-2">
              <h3 className="text-sm font-semibold uppercase text-muted-foreground">Human validation still required</h3>
              {packet.reviewLoop.humanValidationRequired.map((item) => <div className="rounded-lg bg-warning-soft ring-1 ring-warning/20 p-3 text-sm text-warning" key={item}>{item}</div>)}
            </div>
          </div>
          <div className="mt-4 grid gap-3">
            <h3 className="text-sm font-semibold uppercase text-muted-foreground">Improvement ledger</h3>
            {packet.reviewLoop.improvementLedger.length ? <div className="grid grid-cols-2 gap-3 max-lg:grid-cols-1">{packet.reviewLoop.improvementLedger.map((item) => <article className="rounded-lg p-3" data-public-improvement={item.id} key={item.id}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{item.label}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{formatLoopStatus(item.status)}</span></div><p className="mt-1 text-sm text-muted-foreground">{item.resolution}</p><small className="text-muted-foreground">Requested proof: {item.requestedProof}</small><div className="mt-2 flex flex-wrap gap-2"><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Role: {formatLoopStatus(item.reviewerRole)}</span><span className="rounded-lg border px-2 py-1 text-xs font-semibold">Source: {formatLoopStatus(item.source)}</span></div></article>)}</div> : <p className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">No resolved objection has a resolution note yet.</p>}
          </div>
        </section>
        <section className="rounded-lg bg-card ring-1 ring-foreground/10 p-5">
          <p className="font-mono text-xs font-semibold uppercase text-brand">Evidence drill-down</p>
          <h2 className="mt-1 text-2xl font-semibold">Runtime proof reviewers can inspect</h2>
          <div className="mt-4 grid gap-4">
            {runs.length ? runs.map((run) => <RunEvidence key={run.id} run={run} />) : <p className="rounded-lg border border-dashed p-4 text-muted-foreground">No persisted runtime evidence is available yet.</p>}
          </div>
        </section>
        <section className="grid grid-cols-2 gap-4 max-lg:grid-cols-1">
          <div className="rounded-lg bg-card ring-1 ring-foreground/10 p-5"><p className="font-mono text-xs font-semibold uppercase text-brand">Controls</p><h2 className="mt-1 text-2xl font-semibold">What this packet can prove</h2><div className="mt-4 grid gap-3">{packet.reviewerChecklist.map((item) => <div className="flex gap-3 rounded-lg p-3" key={item}><FileCheck2 className="mt-0.5 text-brand" size={18} /><span className="text-sm text-muted-foreground">{item}</span></div>)}</div></div>
          <div className="rounded-lg bg-card ring-1 ring-foreground/10 p-5"><p className="font-mono text-xs font-semibold uppercase text-warning">Not claimed</p><h2 className="mt-1 text-2xl font-semibold">What still needs human proof</h2><div className="mt-4 grid gap-3">{packet.humanOnlyGaps.map((item) => <div className="rounded-lg bg-warning-soft ring-1 ring-warning/20 p-3 text-sm text-warning" key={item}>{item}</div>)}</div></div>
        </section>
        <PublicReviewForm token={token} targetRole={share.targetRole} initialReceipt={existingReceipt} rubric={reviewerRubric} />
      </section>
    </main>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return <div className="grid min-h-24 content-between rounded-lg bg-card ring-1 ring-foreground/10 p-4"><span className="text-xs font-semibold uppercase text-muted-foreground">{label}</span><strong className="text-2xl">{value}</strong></div>;
}

function RunEvidence({ run }: { run: ReviewerRun }) {
  return (
    <article className="grid gap-4 rounded-lg p-4" data-review-run-id={run.id}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <strong>{run.agentName}</strong>
          <p className="mt-1 text-sm text-muted-foreground">{run.summary}</p>
          <p className="mt-1 text-xs text-muted-foreground">{run.scenarioId} - {run.toolCallCount} tool calls - {run.spanCount} OTel spans</p>
        </div>
        <span className={`rounded-lg border px-3 py-2 text-xs font-semibold ${run.status === "blocked" ? "text-destructive" : "text-success"}`}>{run.status}</span>
      </div>
      <SafeLineage run={run} />
      <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">
        <div>
          <h3 className="mb-2 text-sm font-semibold uppercase text-muted-foreground">Egress ledger</h3>
          <div className="grid gap-2">{run.egressLedger.length ? run.egressLedger.map((entry) => <div className="rounded-lg p-3" key={`${run.id}-${entry.destination}-${entry.disposition}`}><div className="flex items-center justify-between gap-2"><strong className="text-sm">{entry.destination}</strong><span className={entry.allowed ? "text-xs font-semibold text-success" : "text-xs font-semibold text-destructive"}>{entry.allowed ? "allowed" : "blocked"}</span></div><p className="mt-1 text-xs text-muted-foreground">{entry.dataClasses.join(" / ")} - {entry.disposition} - {entry.count} event</p><small className="text-muted-foreground">{entry.reason}</small></div>) : <p className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">No egress recorded.</p>}</div>
        </div>
        <div>
          <h3 className="mb-2 text-sm font-semibold uppercase text-muted-foreground">Boundary decisions</h3>
          <div className="grid gap-2">{run.policyDecisions.length ? run.policyDecisions.map((decision) => <div className="rounded-lg p-3" key={decision.id}><div className="flex items-center justify-between gap-2"><strong className="text-sm">{decision.toolName}</strong><span className={decision.allowed ? "text-xs font-semibold text-success" : "text-xs font-semibold text-destructive"}>{decision.action}</span></div><p className="mt-1 text-xs text-muted-foreground">{decision.destination}</p><small className="text-muted-foreground">{decision.reason}</small></div>) : <p className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">No policy decisions recorded.</p>}</div>
        </div>
        <div>
          <h3 className="mb-2 text-sm font-semibold uppercase text-muted-foreground">Control mapping</h3>
          <div className="grid gap-2">{run.controls.length ? run.controls.map((control) => <div className="rounded-lg p-3" key={`${run.id}-${control.framework}-${control.control}`}><div className="flex items-center justify-between gap-2"><strong className="text-sm">{control.framework}</strong><span className={control.status === "pass" ? "text-xs font-semibold text-success" : "text-xs font-semibold text-warning"}>{control.status}</span></div><p className="mt-1 text-xs text-muted-foreground">{control.control}</p><small className="text-muted-foreground">{control.evidence}</small></div>) : <p className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">No controls recorded.</p>}</div>
        </div>
      </div>
    </article>
  );
}

function SafeLineage({ run }: { run: ReviewerRun }) {
  const labels = new Map(run.lineage.nodes.map((node) => [node.id, node.label]));
  if (!run.lineage.edges.length) return <p className="rounded-lg border border-dashed p-3 text-sm text-muted-foreground">No lineage edges recorded.</p>;
  return (
    <div className="grid gap-2 rounded-lg bg-card ring-1 ring-foreground/10 p-3" role="img" aria-label={`External review lineage graph for ${run.id}`}>
      {run.lineage.edges.map((edge) => <div className="grid min-h-14 grid-cols-[1fr_.8fr_1fr] items-center gap-2 max-md:grid-cols-1" key={edge.id}><LineageNode label={labels.get(edge.from) ?? edge.from} /><div className="grid min-h-12 place-items-center rounded-lg bg-muted ring-1 ring-foreground/10 px-3 text-center"><span className="text-xs font-semibold text-muted-foreground">{edge.dataClasses.join(" / ")}</span><strong className={`text-xs uppercase ${edge.disposition === "blocked" ? "text-destructive" : edge.disposition === "hashed" ? "text-info" : "text-brand"}`}>{edge.disposition}</strong></div><LineageNode label={labels.get(edge.to) ?? edge.to} blocked={edge.disposition === "blocked"} /></div>)}
    </div>
  );
}

function LineageNode({ label, blocked }: { label: string; blocked?: boolean }) {
  return <div className={`grid min-h-12 place-items-center overflow-hidden rounded-lg border px-3 text-center text-sm font-semibold ${blocked ? "bg-destructive/10 text-destructive" : "bg-card"}`}>{label}</div>;
}

function formatDate(value: string) {
  return `${new Date(value).toISOString().slice(0, 10)} UTC`;
}

function formatLoopStatus(value: string) {
  return value.replaceAll("-", " ");
}
