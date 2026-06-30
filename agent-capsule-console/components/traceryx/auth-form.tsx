"use client";

import { ArrowRight, ShieldCheck } from "lucide-react";
import type { FormEvent } from "react";
import { useState } from "react";

import { Button } from "@/components/ui/button";

export function RuntimeAuthForm({ mode }: { mode: "login" | "signup" }) {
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
    window.location.href = "/runtime/dashboard";
  }

  return (
    <form onSubmit={submit} className="guide-card mx-auto grid w-full max-w-sm gap-4">
      <div className="brand-mark mx-auto">
        <ShieldCheck aria-hidden="true" size={20} />
      </div>
      <div>
        <p className="ds-eyebrow">Runtime trust plane</p>
        <h1 className="mt-2 text-3xl font-medium tracking-normal text-foreground">
          {mode === "signup" ? "Create your TracerYX workspace" : "Sign in to TracerYX"}
        </h1>
      </div>
      {mode === "signup" ? (
        <label className="grid gap-2 text-sm font-medium text-foreground">
          Name
          <input className="ds-field h-10" name="name" autoComplete="name" placeholder="Security reviewer" />
        </label>
      ) : null}
      <label className="grid gap-2 text-sm font-medium text-foreground">
        Email
        <input className="ds-field h-10" name="email" type="email" autoComplete="email" required />
      </label>
      <label className="grid gap-2 text-sm font-medium text-foreground">
        Password
        <input className="ds-field h-10" name="password" type="password" minLength={8} required />
      </label>
      {error ? <p className="rounded-lg bg-destructive/10 p-3 text-sm text-destructive ring-1 ring-destructive/20">{error}</p> : null}
      <Button className="w-full" disabled={loading}>
        {loading ? "Working" : mode === "signup" ? "Create workspace" : "Sign in"}
        <ArrowRight size={18} />
      </Button>
      <a className="text-center text-sm font-medium text-brand" href={mode === "signup" ? "/runtime/login" : "/runtime/signup"}>
        {mode === "signup" ? "Already have an account? Sign in" : "Need a workspace? Create one"}
      </a>
    </form>
  );
}
