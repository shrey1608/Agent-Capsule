import { ArrowLeft, CheckCircle2, ShieldAlert } from "lucide-react";
import { notFound } from "next/navigation";

import { verifyEvidencePacket } from "@/lib/traceryx/evidence";
import { getEvidencePacket, getPreviousEvidencePacket, getRuntimeSigningKey } from "@/lib/traceryx/store";
import { Button } from "@/components/ui/button";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export default async function VerifyPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const packet = await getEvidencePacket(id);
  if (!packet) notFound();
  const [key, previous] = await Promise.all([getRuntimeSigningKey(), getPreviousEvidencePacket(packet)]);
  const result = verifyEvidencePacket(packet, key.publicKeyPem, { previous });
  return (
    <main className="min-h-screen bg-aurora p-5 text-foreground">
      <header className="mx-auto flex min-h-16 w-[min(1180px,100%)] items-center justify-between rounded-lg bg-card ring-1 ring-foreground/10 px-4 shadow-sm">
        <a className="flex items-center gap-3 text-lg font-semibold" href="/runtime"><span className="grid h-9 w-9 place-items-center rounded-lg bg-brand text-sm font-semibold text-brand-foreground">T</span>TracerYX</a>
        <Button asChild variant="outline" size="sm"><a href="/runtime/trust"><ArrowLeft size={16} />Trust</a></Button>
      </header>
      <section className="mx-auto grid w-[min(930px,100%)] justify-items-center py-16 text-center"><div className={`grid h-20 w-20 place-items-center rounded-lg ${result.verified ? "bg-success-soft text-success" : "bg-destructive/10 text-destructive"}`}>{result.verified ? <CheckCircle2 size={42} /> : <ShieldAlert size={42} />}</div><p className="mt-5 font-mono text-xs font-semibold uppercase text-brand">Public verification</p><h1 className="mt-3 text-5xl font-semibold tracking-normal max-md:text-3xl">{result.verified ? "Evidence packet verified" : "Evidence packet failed verification"}</h1><p className="mt-4 max-w-2xl text-lg text-muted-foreground">Packet {packet.id} for run {packet.runId} was checked against the current TracerYX public key.</p></section>
      <section className="mx-auto grid w-[min(1180px,100%)] grid-cols-2 gap-3 rounded-lg bg-card ring-1 ring-foreground/10 p-5 max-md:grid-cols-1">{[["Canonical hash", packet.canonicalHash], ["Previous hash", result.prevPacketHash ?? "genesis"], ["Signature", result.signatureValid ? "valid" : "invalid"], ["Chain link", result.chainLinkValid ? "valid" : "missing"], ["Algorithm", packet.signatureAlgorithm], ["Key id", packet.keyId]].map(([label, value]) => <div className="rounded-lg bg-card ring-1 ring-foreground/10 p-4" key={label}><span className="text-xs font-semibold uppercase text-muted-foreground">{label}</span><br /><strong className="break-all font-mono text-sm">{value}</strong></div>)}</section>
    </main>
  );
}
