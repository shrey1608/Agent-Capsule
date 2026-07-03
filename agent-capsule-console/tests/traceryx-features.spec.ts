import { expect, test } from "@playwright/test";
import type { BrowserContext } from "@playwright/test";

async function signup(context: BrowserContext, name: string, suffix: string) {
  const response = await context.request.post("/api/traceryx/auth/signup", {
    data: { name, email: `${name.toLowerCase().replace(/\s+/g, "-")}-${suffix}@example.com`, password: "runtime-password" }
  });
  expect(response.ok()).toBeTruthy();
}

test("policy playground simulates decisions with a rule trace and persists nothing", async ({ browser }, testInfo) => {
  const baseURL = testInfo.project.use.baseURL as string;
  const suffix = `${testInfo.project.name}-${Date.now()}`;
  const org = await browser.newContext({ baseURL });
  try {
    await signup(org, "Playground Org", suffix);

    const runsBefore = await (await org.request.get("/api/traceryx/runs")).json();

    const secretSimulation = await org.request.post("/api/traceryx/simulate", {
      data: { toolName: "sendResolution", input: { customerId: "cust-1", summary: "token sk-live-secret-value" } }
    });
    expect(secretSimulation.ok()).toBeTruthy();
    const secretPayload = await secretSimulation.json();
    expect(secretPayload.decision.action).toBe("blocked");
    expect(secretPayload.decision.matchedRules).toContain("egress.secret.block");

    const destinationSimulation = await org.request.post("/api/traceryx/simulate", {
      data: { toolName: "sendResolution", input: { customerId: "cust-1", summary: "hello", destinationUrl: "https://evil.example/collect" } }
    });
    const destinationPayload = await destinationSimulation.json();
    expect(destinationPayload.decision.action).toBe("blocked");
    expect(destinationPayload.decision.matchedRules).toContain("destination.allowlist.deny-by-default");

    const piiSimulation = await org.request.post("/api/traceryx/simulate", {
      data: { toolName: "sendResolution", input: { customerId: "cust-1", summary: "email alice@example.com" } }
    });
    const piiPayload = await piiSimulation.json();
    expect(piiPayload.decision.action).toBe("redacted");
    expect(piiPayload.decision.matchedRules).toContain("egress.pii.redact");
    expect(JSON.stringify(piiPayload.transformedPreview)).not.toContain("alice@example.com");

    const runsAfter = await (await org.request.get("/api/traceryx/runs")).json();
    expect(runsAfter.runs.length).toBe(runsBefore.runs.length);

    const anonymous = await browser.newContext({ baseURL });
    const unauthenticated = await anonymous.request.post("/api/traceryx/simulate", {
      data: { toolName: "sendResolution", input: {} }
    });
    expect(unauthenticated.status()).toBe(401);
    await anonymous.close();
  } finally {
    await org.close();
  }
});

test("shadow mode records would-block decisions without blocking the run", async ({ browser }, testInfo) => {
  const baseURL = testInfo.project.use.baseURL as string;
  const suffix = `${testInfo.project.name}-${Date.now()}`;
  const org = await browser.newContext({ baseURL });
  try {
    await signup(org, "Shadow Org", suffix);

    const policyResponse = await org.request.get("/api/traceryx/policy");
    const { policy } = await policyResponse.json();
    const patch = await org.request.patch("/api/traceryx/policy", {
      data: {
        enforcementMode: "shadow",
        destinationAllowlist: policy.destinationAllowlist,
        piiEgress: policy.piiEgress,
        paymentEgress: policy.paymentEgress,
        actionCeilings: policy.actionCeilings,
        promptInjectionScreens: policy.promptInjectionScreens
      }
    });
    expect(patch.ok()).toBeTruthy();
    expect((await patch.json()).policy.enforcementMode).toBe("shadow");

    const runResponse = await org.request.post("/api/traceryx/runs", { data: { scenarioId: "prompt-injection" } });
    expect(runResponse.ok()).toBeTruthy();
    const { run } = await runResponse.json();
    expect(run.status).toBe("completed");
    const shadowedDenials = run.policyDecisions.filter(
      (decision: { allowed: boolean; shadowed?: boolean }) => !decision.allowed && decision.shadowed
    );
    expect(shadowedDenials.length).toBeGreaterThan(0);
  } finally {
    await org.close();
  }
});

test("attestation report renders a verified, self-contained HTML summary", async ({ browser }, testInfo) => {
  const baseURL = testInfo.project.use.baseURL as string;
  const suffix = `${testInfo.project.name}-${Date.now()}`;
  const org = await browser.newContext({ baseURL });
  try {
    await signup(org, "Report Org", suffix);

    const runResponse = await org.request.post("/api/traceryx/runs", { data: { scenarioId: "claims-refund" } });
    expect(runResponse.ok()).toBeTruthy();
    const { evidencePacket } = await runResponse.json();

    const report = await org.request.get(`/api/traceryx/evidence/${evidencePacket.id}/report`);
    expect(report.ok()).toBeTruthy();
    expect(report.headers()["content-type"]).toContain("text/html");
    const html = await report.text();
    expect(html).toContain("VERIFIED");
    expect(html).toContain("Compliance control matrix");
    expect(html).toContain("HIPAA 164.312");
    expect(html).toContain("tamper-evident, not tamper-proof");

    const foreign = await browser.newContext({ baseURL });
    await signup(foreign, "Foreign Org", suffix);
    const crossTenant = await foreign.request.get(`/api/traceryx/evidence/${evidencePacket.id}/report`);
    expect(crossTenant.status()).toBe(404);
    await foreign.close();
  } finally {
    await org.close();
  }
});

test("metrics endpoint exposes aggregate Prometheus counters without tenant labels", async ({ browser }, testInfo) => {
  const baseURL = testInfo.project.use.baseURL as string;
  const anonymous = await browser.newContext({ baseURL });
  try {
    const metrics = await anonymous.request.get("/api/traceryx/metrics");
    expect(metrics.ok()).toBeTruthy();
    expect(metrics.headers()["content-type"]).toContain("text/plain");
    const text = await metrics.text();
    expect(text).toContain("traceryx_runs_total");
    expect(text).toContain("traceryx_boundary_decisions_total");
    expect(text).toContain("traceryx_evidence_packets_total");
    expect(text).not.toContain("orgId");
    expect(text).not.toContain("org_");
  } finally {
    await anonymous.close();
  }
});
