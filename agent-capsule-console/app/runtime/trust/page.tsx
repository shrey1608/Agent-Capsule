import { ArrowLeft, Cpu, KeyRound, LockKeyhole, Server, ShieldCheck } from "lucide-react";

import { getRuntimeSigningKey } from "@/lib/traceryx/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export default async function TrustPage() {
  const key = await getRuntimeSigningKey();
  return (
    <main className="min-h-screen bg-gradient-to-br from-emerald-50 via-white to-amber-50 p-5 text-slate-950">
      <header className="mx-auto flex min-h-16 w-[min(1180px,100%)] items-center justify-between rounded-lg border bg-white/85 px-4 shadow-sm"><a className="flex items-center gap-3 text-lg font-semibold" href="/runtime"><span className="h-9 w-9 rounded-lg bg-gradient-to-br from-emerald-700 via-blue-700 to-red-500" />TracerYX</a><a className="inline-flex h-10 items-center gap-2 rounded-lg border px-4 font-semibold" href="/runtime"><ArrowLeft size={16} />Home</a></header>
      <section className="mx-auto w-[min(930px,100%)] py-16"><p className="font-mono text-xs font-semibold uppercase text-emerald-700">Public trust material</p><h1 className="mt-3 text-5xl font-semibold tracking-normal max-md:text-3xl">Verify signed runtime evidence without logging in.</h1><p className="mt-4 text-lg text-slate-600">TracerYX signs each evidence packet with Ed25519 over canonical JSON.</p></section>
      <section className="mx-auto w-[min(1180px,100%)] rounded-lg border bg-white/85 p-5"><div className="mb-4 flex items-center justify-between gap-3"><h2 className="text-2xl font-semibold">Signing public key</h2><span className="rounded-lg border px-3 py-2 text-sm">{key.keyId}</span></div><pre className="overflow-auto rounded-lg border bg-slate-50 p-4 text-xs">{key.publicKeyPem}</pre><div className="mt-4 grid grid-cols-3 gap-3 max-md:grid-cols-1">{[[<KeyRound key="i" />, "Canonicalize", "Serialize packet body with stable key ordering."], [<ShieldCheck key="i" />, "Hash", "Compute SHA-256 and compare canonical hash."], [<LockKeyhole key="i" />, "Verify", "Verify Ed25519 signature with the public key."]].map(([icon, title, body]) => <article className="rounded-lg border p-4" key={String(title)}><span className="text-emerald-700">{icon}</span><strong className="mt-2 block">{title}</strong><p className="text-slate-600">{body}</p></article>)}</div></section>
      <section className="mx-auto mt-5 w-[min(1180px,100%)] rounded-lg border bg-white/85 p-5"><h2 className="text-2xl font-semibold">Confidential-compute target architecture</h2><div className="mt-4 grid grid-cols-4 gap-3 max-lg:grid-cols-2 max-sm:grid-cols-1">{[[<Server key="i" />, "Agent sidecar", "OpenTelemetry-compatible policy boundary."], [<Cpu key="i" />, "CPU TEE", "Intel TDX or AMD SEV-SNP report binds runtime image."], [<Cpu key="i" />, "GPU TEE", "NVIDIA H100/H200 confidential compute roadmap."], [<KeyRound key="i" />, "Key release", "Signing keys released only after composite attestation verifies."]].map(([icon, title, body]) => <article className="rounded-lg border p-4" key={String(title)}><span className="text-emerald-700">{icon}</span><strong className="mt-2 block">{title}</strong><p className="text-slate-600">{body}</p></article>)}</div><p className="mt-4 rounded-lg border bg-amber-50 p-3 text-amber-900">Current builds do not fabricate attestation reports. Confidential compute remains roadmap until real hardware and attestation-gated key release are provisioned.</p></section>
    </main>
  );
}
