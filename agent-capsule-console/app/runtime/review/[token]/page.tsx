import { ArrowRight, FileCheck2, KeyRound, ShieldCheck } from "lucide-react";
import { notFound } from "next/navigation";

import { PublicReviewForm } from "@/components/traceryx/public-review-form";
import { buildReviewerPacket } from "@/lib/traceryx/reviewer-packet";
import { getReviewerShareByToken, recordReviewerShareView } from "@/lib/traceryx/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export default async function ExternalReviewPage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const share = await getReviewerShareByToken(token);
  if (!share) notFound();
  await recordReviewerShareView(share.id);
  const packet = await buildReviewerPacket(share.orgId, {
    includeFeedbackDetail: false,
    includeEvidenceDownloadPath: false
  });
  const runs = packet.runs.slice(0, 4);
  return (
    <main className="min-h-screen bg-gradient-to-br from-emerald-50 via-white to-amber-50 p-5 text-slate-950">
      <header className="mx-auto flex min-h-16 w-[min(1180px,100%)] items-center justify-between rounded-lg border bg-white/85 px-4 shadow-sm"><a className="flex items-center gap-3 text-lg font-semibold" href="/runtime"><span className="h-9 w-9 rounded-lg bg-gradient-to-br from-emerald-700 via-blue-700 to-red-500" />TracerYX</a><a className="inline-flex h-10 items-center gap-2 rounded-lg border px-4 font-semibold" href="/runtime/trust"><KeyRound size={16} />Trust</a></header>
      <section className="mx-auto grid w-[min(1180px,100%)] grid-cols-[.9fr_1.1fr] items-end gap-8 py-14 max-lg:grid-cols-1">
        <div>
          <p className="font-mono text-xs font-semibold uppercase text-emerald-700">External review link</p>
          <h1 className="mt-3 text-5xl font-semibold tracking-normal max-md:text-3xl">External TracerYX review</h1>
          <p className="mt-4 max-w-2xl text-lg text-slate-600">This page shows safe runtime evidence generated from persisted agent runs. It excludes passwords, private signing keys, raw prompts, and raw tool payloads.</p>
        </div>
        <div className="grid grid-cols-4 gap-3 max-lg:grid-cols-2 max-sm:grid-cols-1">
          <Metric label="Runs" value={String(packet.generatedFrom.runs)} />
          <Metric label="Evidence" value={String(packet.generatedFrom.evidencePackets)} />
          <Metric label="Feedback" value={String(packet.generatedFrom.reviewerFeedback)} />
          <Metric label="Avg score" value={packet.generatedFrom.reviewerSignal.averageReadinessScore ? `${packet.generatedFrom.reviewerSignal.averageReadinessScore}/5` : "n/a"} />
        </div>
      </section>
      <section className="mx-auto grid w-[min(1180px,100%)] gap-4">
        <div className="rounded-lg border bg-white/85 p-5">
          <div className="flex items-start justify-between gap-3 max-md:grid">
            <div><h2 className="text-2xl font-semibold">Review packet summary</h2><p className="mt-1 text-slate-600">{share.label} expires {formatDate(share.expiresAt)}.</p></div>
            <a className="inline-flex h-10 items-center gap-2 rounded-lg border px-4 font-semibold" href="/runtime/trust"><ShieldCheck size={16} />Verify public key</a>
          </div>
          <div className="mt-4 grid grid-cols-2 gap-3 max-lg:grid-cols-1">
            {runs.length ? runs.map((run) => <article className="rounded-lg border p-4" key={run.id}><div className="flex flex-wrap items-center justify-between gap-2"><strong>{run.agentName}</strong><span className="rounded-lg border px-2 py-1 text-xs font-semibold">{run.status}</span></div><p className="mt-2 text-sm text-slate-600">{run.summary}</p><p className="mt-2 text-xs text-slate-500">{run.toolCallCount} tool calls - {run.egressLedger.length} destinations - {run.spanCount} spans</p>{run.evidence ? <a className="mt-3 inline-flex items-center gap-2 text-sm font-semibold text-emerald-700" href={run.evidence.publicVerifyPath}>Public verify <ArrowRight size={14} /></a> : null}</article>) : <p className="rounded-lg border border-dashed p-4 text-slate-500">No persisted runtime runs are available yet.</p>}
          </div>
          <div className="mt-4 grid grid-cols-3 gap-3 max-lg:grid-cols-1">
            {packet.generatedFrom.launchChecklist.map((item) => <article className="rounded-lg border p-3" key={item.id}><strong>{item.label}</strong><p className={item.status === "ready" ? "text-emerald-700" : "text-red-700"}>{item.status}</p><small className="text-slate-500">{item.detail}</small></article>)}
          </div>
          <div className="mt-4 grid gap-3">
            <h3 className="text-lg font-semibold">Missing proof themes</h3>
            {packet.generatedFrom.missingProofThemes.length ? <div className="grid grid-cols-3 gap-3 max-lg:grid-cols-1">{packet.generatedFrom.missingProofThemes.map((theme) => <article className="rounded-lg border p-3" data-gap-category={theme.category} key={theme.category}><strong>{theme.label}</strong><p className={theme.open ? "text-amber-700" : "text-emerald-700"}>{theme.open} open / {theme.total} total</p><small className="text-slate-500">{theme.proofPrompt}</small></article>)}</div> : <p className="rounded-lg border border-dashed p-4 text-slate-500">No missing proof themes have been captured yet.</p>}
          </div>
        </div>
        <section className="grid grid-cols-2 gap-4 max-lg:grid-cols-1">
          <div className="rounded-lg border bg-white/85 p-5"><p className="font-mono text-xs font-semibold uppercase text-emerald-700">Controls</p><h2 className="mt-1 text-2xl font-semibold">What this packet can prove</h2><div className="mt-4 grid gap-3">{packet.reviewerChecklist.map((item) => <div className="flex gap-3 rounded-lg border p-3" key={item}><FileCheck2 className="mt-0.5 text-emerald-700" size={18} /><span className="text-sm text-slate-700">{item}</span></div>)}</div></div>
          <div className="rounded-lg border bg-white/85 p-5"><p className="font-mono text-xs font-semibold uppercase text-amber-700">Not claimed</p><h2 className="mt-1 text-2xl font-semibold">What still needs human proof</h2><div className="mt-4 grid gap-3">{packet.humanOnlyGaps.map((item) => <div className="rounded-lg border bg-amber-50 p-3 text-sm text-amber-900" key={item}>{item}</div>)}</div></div>
        </section>
        <PublicReviewForm token={token} />
      </section>
    </main>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return <div className="grid min-h-24 content-between rounded-lg border bg-white/85 p-4"><span className="text-xs font-semibold uppercase text-slate-500">{label}</span><strong className="text-3xl">{value}</strong></div>;
}

function formatDate(value: string) {
  return `${new Date(value).toISOString().slice(0, 10)} UTC`;
}
