import { ArrowLeft, CheckCircle2, ShieldAlert } from "lucide-react";
import { notFound } from "next/navigation";

import { verifyEvidencePacket } from "@/lib/traceryx/evidence";
import { getEvidencePacket, getRuntimeSigningKey } from "@/lib/traceryx/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export default async function VerifyPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const packet = await getEvidencePacket(id);
  if (!packet) notFound();
  const key = await getRuntimeSigningKey();
  const result = verifyEvidencePacket(packet, key.publicKeyPem);
  return (
    <main className="min-h-screen bg-gradient-to-br from-emerald-50 via-white to-amber-50 p-5 text-slate-950">
      <header className="mx-auto flex min-h-16 w-[min(1180px,100%)] items-center justify-between rounded-lg border bg-white/85 px-4 shadow-sm"><a className="flex items-center gap-3 text-lg font-semibold" href="/runtime"><span className="h-9 w-9 rounded-lg bg-gradient-to-br from-emerald-700 via-blue-700 to-red-500" />TracerYX</a><a className="inline-flex h-10 items-center gap-2 rounded-lg border px-4 font-semibold" href="/runtime/trust"><ArrowLeft size={16} />Trust</a></header>
      <section className="mx-auto grid w-[min(930px,100%)] justify-items-center py-16 text-center"><div className={`grid h-20 w-20 place-items-center rounded-lg ${result.verified ? "bg-emerald-100 text-emerald-700" : "bg-red-100 text-red-700"}`}>{result.verified ? <CheckCircle2 size={42} /> : <ShieldAlert size={42} />}</div><p className="mt-5 font-mono text-xs font-semibold uppercase text-emerald-700">Public verification</p><h1 className="mt-3 text-5xl font-semibold tracking-normal max-md:text-3xl">{result.verified ? "Evidence packet verified" : "Evidence packet failed verification"}</h1><p className="mt-4 max-w-2xl text-lg text-slate-600">Packet {packet.id} for run {packet.runId} was checked against the current TracerYX public key.</p></section>
      <section className="mx-auto grid w-[min(1180px,100%)] grid-cols-2 gap-3 rounded-lg border bg-white/85 p-5 max-md:grid-cols-1">{[["Canonical hash", packet.canonicalHash], ["Signature", result.signatureValid ? "valid" : "invalid"], ["Algorithm", packet.signatureAlgorithm], ["Key id", packet.keyId]].map(([label, value]) => <div className="rounded-lg border bg-white p-4" key={label}><span className="text-xs font-semibold uppercase text-slate-500">{label}</span><br /><strong className="break-all font-mono text-sm">{value}</strong></div>)}</section>
    </main>
  );
}
