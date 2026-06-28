"use client";

import { ArrowRight, ShieldCheck } from "lucide-react";
import { useRouter } from "next/navigation";
import type { FormEvent } from "react";
import { useState } from "react";

export function RuntimeAuthForm({ mode }: { mode: "login" | "signup" }) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formData = new FormData(event.currentTarget);
    setLoading(true);
    setError("");
    const response = await fetch(`/api/traceryx/auth/${mode}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: formData.get("email"), password: formData.get("password"), name: formData.get("name") })
    });
    const payload = (await response.json()) as { error?: string };
    setLoading(false);
    if (!response.ok) {
      setError(payload.error ?? "Authentication failed.");
      return;
    }
    router.push("/runtime/dashboard");
    router.refresh();
  }

  return (
    <form onSubmit={submit} className="mx-auto grid w-full max-w-md gap-4 rounded-lg border bg-white/90 p-6 shadow-xl">
      <div className="grid h-12 w-12 place-items-center rounded-lg bg-emerald-50 text-emerald-700">
        <ShieldCheck aria-hidden="true" />
      </div>
      <div>
        <p className="font-mono text-xs font-semibold uppercase text-emerald-700">Runtime trust plane</p>
        <h1 className="mt-2 text-3xl font-semibold tracking-normal text-slate-950">
          {mode === "signup" ? "Create your TracerYX workspace" : "Sign in to TracerYX"}
        </h1>
      </div>
      {mode === "signup" ? (
        <label className="grid gap-2 text-sm font-medium text-slate-700">
          Name
          <input className="h-11 rounded-lg border px-3" name="name" autoComplete="name" placeholder="Security reviewer" />
        </label>
      ) : null}
      <label className="grid gap-2 text-sm font-medium text-slate-700">
        Email
        <input className="h-11 rounded-lg border px-3" name="email" type="email" autoComplete="email" required />
      </label>
      <label className="grid gap-2 text-sm font-medium text-slate-700">
        Password
        <input className="h-11 rounded-lg border px-3" name="password" type="password" minLength={8} required />
      </label>
      {error ? <p className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">{error}</p> : null}
      <button className="inline-flex h-11 items-center justify-center gap-2 rounded-lg bg-slate-950 px-4 font-semibold text-white" disabled={loading}>
        {loading ? "Working" : mode === "signup" ? "Create workspace" : "Sign in"}
        <ArrowRight size={18} />
      </button>
      <a className="text-center text-sm font-medium text-emerald-700" href={mode === "signup" ? "/runtime/login" : "/runtime/signup"}>
        {mode === "signup" ? "Already have an account? Sign in" : "Need a workspace? Create one"}
      </a>
    </form>
  );
}
