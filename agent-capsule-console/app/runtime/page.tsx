import { ArrowRight, FileCheck2, GitBranch, LockKeyhole, ShieldCheck } from "lucide-react";

import { LineageFlow } from "@/components/traceryx/lineage-flow";
import { getRuntimeSession } from "@/lib/traceryx/auth";
import { getLatestRuntimeRun } from "@/lib/traceryx/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export default async function RuntimeHome() {
  const [session, latestRun] = await Promise.all([getRuntimeSession(), getLatestRuntimeRun()]);
  return (
    <main className="min-h-screen bg-gradient-to-br from-emerald-50 via-white to-amber-50 text-slate-950">
      <header className="mx-auto flex min-h-16 w-[min(1180px,calc(100%-40px))] items-center justify-between rounded-lg border bg-white/85 px-4 shadow-sm">
        <a className="flex items-center gap-3 text-lg font-semibold" href="/runtime"><span className="h-9 w-9 rounded-lg bg-gradient-to-br from-emerald-700 via-blue-700 to-red-500" />TracerYX</a>
        <nav className="flex gap-5 text-sm font-medium text-slate-600 max-sm:hidden"><a href="#lineage">Lineage</a><a href="#why-now">Why now</a><a href="/runtime/trust">Trust</a></nav>
        <a className="inline-flex h-10 items-center gap-2 rounded-lg border px-4 font-semibold" href={session ? "/runtime/dashboard" : "/runtime/signup"}>{session ? "Open dashboard" : "Start"}<ArrowRight size={16} /></a>
      </header>
      <section className="mx-auto grid min-h-[650px] w-[min(1180px,calc(100%-40px))] grid-cols-[.9fr_1.1fr] items-center gap-12 py-16 max-lg:grid-cols-1">
        <div>
          <p className="font-mono text-xs font-semibold uppercase text-emerald-700">Security plane for agentic systems</p>
          <h1 className="mt-4 text-7xl font-semibold tracking-normal max-md:text-5xl">TracerYX</h1>
          <p className="mt-5 max-w-xl text-3xl leading-tight">Show where every byte went. Stop unsafe egress. Sign the evidence.</p>
          <p className="mt-5 max-w-xl text-lg text-slate-600">Keep your observability stack. Add the security plane.</p>
          <div className="mt-7 flex flex-wrap gap-3"><a className="inline-flex h-11 items-center gap-2 rounded-lg bg-slate-950 px-4 font-semibold text-white" href={session ? "/runtime/dashboard" : "/runtime/signup"}><ShieldCheck size={18} />{session ? "Open live product" : "Create workspace"}</a><a className="inline-flex h-11 items-center gap-2 rounded-lg border bg-white px-4 font-semibold" href="/runtime/trust"><LockKeyhole size={18} />Trust page</a></div>
        </div>
        <div className="rounded-lg border bg-white/85 p-5 shadow-xl">
          <LineageFlow run={latestRun} />
          <p className="mt-4 text-sm text-slate-600">
            Marketing visuals read only from persisted runtime runs. {latestRun ? `Latest evidence: ${latestRun.status} at ${new Date(latestRun.createdAt).toLocaleString()}.` : "Create a workspace and run an agent to publish the first lineage snapshot."}
          </p>
        </div>
      </section>
      <section id="lineage" className="mx-auto grid w-[min(1180px,calc(100%-40px))] grid-cols-[.8fr_1fr] gap-10 py-16 max-lg:grid-cols-1">
        <div><p className="font-mono text-xs font-semibold uppercase text-emerald-700">Priority 1</p><h2 className="mt-2 text-4xl font-semibold">Data lineage is the product.</h2><p className="mt-4 text-lg text-slate-600">Each run records agent, model, tool, policy, and egress spans in an OTel-shaped trace.</p></div>
        <div className="grid gap-3">{[
          [<GitBranch key="i" size={20} />, "Flow graph", "Agent to tools to egress destinations, with data-class labels."],
          [<ShieldCheck key="i" size={20} />, "Containment", "Policy evaluates the boundary before execution."],
          [<FileCheck2 key="i" size={20} />, "Evidence", "Canonical JSON packet with SHA-256 hash and Ed25519 signature."]
        ].map(([icon, title, body]) => <article className="rounded-lg border bg-white/80 p-5" key={String(title)}><span className="text-emerald-700">{icon}</span><strong className="mt-2 block">{title}</strong><p className="text-slate-600">{body}</p></article>)}</div>
      </section>
      <section id="why-now" className="mx-auto w-[min(1180px,calc(100%-40px))] py-16">
        <p className="font-mono text-xs font-semibold uppercase text-emerald-700">Why now</p>
        <h2 className="mt-2 max-w-3xl text-4xl font-semibold">Agent rollouts are ahead of runtime governance.</h2>
        <p className="mt-4 max-w-3xl text-lg text-slate-600">Security teams can often watch agents after the fact, but approvals stall when they cannot stop a tool call or prove what happened. EU AI Act general application is scheduled for 2 August 2026, with some high-risk transition dates later.</p>
      </section>
    </main>
  );
}
