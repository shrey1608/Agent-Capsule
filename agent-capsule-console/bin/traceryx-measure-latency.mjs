#!/usr/bin/env node

import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { performance } from "node:perf_hooks";

function argValue(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index === -1) return fallback;
  return process.argv[index + 1] ?? fallback;
}

function intArg(name, fallback) {
  const value = Number(argValue(name, fallback));
  return Number.isFinite(value) && value > 0 ? Math.floor(value) : fallback;
}

function percentile(values, p) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.max(0, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[index];
}

function summarize(values) {
  return {
    count: values.length,
    minMs: Math.min(...values),
    p50Ms: percentile(values, 50),
    p95Ms: percentile(values, 95),
    p99Ms: percentile(values, 99),
    maxMs: Math.max(...values)
  };
}

function getSessionCookie(response) {
  const getSetCookie = response.headers.getSetCookie?.bind(response.headers);
  const cookies = getSetCookie ? getSetCookie() : [response.headers.get("set-cookie")].filter(Boolean);
  return cookies.map((cookie) => cookie.split(";")[0]).join("; ");
}

async function jsonFetch(url, options = {}) {
  const response = await fetch(url, options);
  const text = await response.text();
  const body = text ? JSON.parse(text) : {};
  if (!response.ok) {
    throw new Error(`${options.method ?? "GET"} ${url} failed with ${response.status}: ${body.error ?? text}`);
  }
  return { response, body };
}

function spanDurationMs(span) {
  const start = Date.parse(span.startTime);
  const end = Date.parse(span.endTime ?? span.startTime);
  if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
  return Math.max(0, end - start);
}

const baseUrl = argValue("--url", process.env.TRACERYX_LATENCY_URL ?? "http://127.0.0.1:3021").replace(/\/$/, "");
const runs = intArg("--runs", Number(process.env.TRACERYX_LATENCY_RUNS ?? 17));
const warmup = intArg("--warmup", Number(process.env.TRACERYX_LATENCY_WARMUP ?? 3));
const scenarioId = argValue("--scenario", process.env.TRACERYX_LATENCY_SCENARIO ?? "claims-refund");
const outputPath = argValue("--output", "docs/LATENCY_REPORT.json");

const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
const signup = await jsonFetch(`${baseUrl}/api/traceryx/auth/signup`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    name: "Latency Measurement",
    email: `latency-${suffix}@traceryx.local`,
    password: `latency-${suffix}`
  })
});
const cookie = getSessionCookie(signup.response);
if (!cookie) throw new Error("Could not create authenticated runtime session.");

const requestLatencies = [];
const policyLatencies = [];
const toolLatencies = [];
const egressLatencies = [];

for (let index = 0; index < runs + warmup; index += 1) {
  const started = performance.now();
  const { body } = await jsonFetch(`${baseUrl}/api/traceryx/runs`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie },
    body: JSON.stringify({ scenarioId })
  });
  const requestMs = performance.now() - started;
  if (index < warmup) continue;

  requestLatencies.push(Number(requestMs.toFixed(3)));
  for (const span of body.run?.spans ?? []) {
    const duration = spanDurationMs(span);
    if (duration === null) continue;
    if (span.kind === "policy" || span.name === "traceryx.policy.evaluate") policyLatencies.push(duration);
    if (span.kind === "tool") toolLatencies.push(duration);
    if (span.kind === "egress") egressLatencies.push(duration);
  }
}

const report = {
  schema: "traceryx.latency_report.v1",
  measuredAt: new Date().toISOString(),
  baseUrl,
  scenarioId,
  runs,
  warmup,
  rateLimitNote: "Default 17 measured runs plus 3 warmup requests fits the runtime's 20-run per-org pilot rate limit.",
  executionMode: "local-deterministic-loop",
  providerPacketExcluded: true,
  note: "This measures the local deterministic sidecar/runtime boundary path. It is not the live OpenAI proof packet.",
  request: summarize(requestLatencies),
  policyBoundary: summarize(policyLatencies),
  toolBoundary: summarize(toolLatencies),
  egressBoundary: summarize(egressLatencies)
};

await mkdir(path.dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
console.log(JSON.stringify(report, null, 2));
