import { expect, test } from "@playwright/test";

function sampleOtlpPayload(traceSeed: string) {
  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: "pilot-agent" } },
            { key: "gen_ai.request.model", value: { stringValue: "pilot-owned-model" } }
          ]
        },
        scopeSpans: [
          {
            scope: { name: "pilot.agent", version: "0.1.0" },
            spans: [
              {
                traceId: traceSeed.padEnd(32, "0").slice(0, 32),
                spanId: "1111111111111111",
                name: "agent.workflow",
                attributes: [
                  { key: "gen_ai.request.model", value: { stringValue: "pilot-owned-model" } }
                ],
                status: { code: 1 }
              },
              {
                traceId: traceSeed.padEnd(32, "0").slice(0, 32),
                spanId: "2222222222222222",
                parentSpanId: "1111111111111111",
                name: "tool.updateCustomer",
                attributes: [
                  { key: "gen_ai.tool.name", value: { stringValue: "updateCustomer" } },
                  { key: "gen_ai.tool.call.id", value: { stringValue: `call-${traceSeed}` } },
                  { key: "traceryx.destination", value: { stringValue: "crm.traceryx.local" } },
                  { key: "traceryx.data_classes", value: { arrayValue: { values: [{ stringValue: "customer_email" }] } } },
                  { key: "traceryx.payload.bytes", value: { intValue: 128 } }
                ],
                status: { code: 1 }
              }
            ]
          }
        ]
      }
    ]
  };
}

test("OTLP API keys ingest runs, revoke cleanly, and private tenant data stays scoped", async ({ browser }, testInfo) => {
  const baseURL = testInfo.project.use.baseURL as string;
  const suffix = `${testInfo.project.name}-${Date.now()}`;
  const orgA = await browser.newContext({ baseURL });
  const orgB = await browser.newContext({ baseURL });
  const anonymous = await browser.newContext({ baseURL });

  try {
    const signupA = await orgA.request.post("/api/traceryx/auth/signup", {
      data: { name: "Pilot Org A", email: `pilot-a-${suffix}@example.com`, password: "runtime-password" }
    });
    expect(signupA.ok()).toBeTruthy();

    const createKey = await orgA.request.post("/api/traceryx/api-keys", {
      data: { label: "API isolation test ingest" }
    });
    expect(createKey.ok()).toBeTruthy();
    const createKeyPayload = await createKey.json();
    expect(createKeyPayload.token).toMatch(/^trx_/);
    expect(JSON.stringify(createKeyPayload.apiKey)).not.toContain("tokenHash");

    const listKeys = await orgA.request.get("/api/traceryx/api-keys");
    expect(listKeys.ok()).toBeTruthy();
    expect(JSON.stringify(await listKeys.json())).not.toContain("tokenHash");

    const ingest = await anonymous.request.post("/api/traceryx/otel/v1/traces", {
      headers: { authorization: `Bearer ${createKeyPayload.token}` },
      data: sampleOtlpPayload(createKeyPayload.apiKey.id.replace(/[^a-f0-9]/g, "a"))
    });
    expect(ingest.ok()).toBeTruthy();
    const ingestPayload = await ingest.json();
    expect(ingestPayload.source).toBe("otel-ingest");
    expect(ingestPayload.run.source).toBe("otel-ingest");
    expect(ingestPayload.evidencePacket.signatureAlgorithm).toBe("Ed25519");

    const signupB = await orgB.request.post("/api/traceryx/auth/signup", {
      data: { name: "Pilot Org B", email: `pilot-b-${suffix}@example.com`, password: "runtime-password" }
    });
    expect(signupB.ok()).toBeTruthy();

    const orgBPacketDownload = await orgB.request.get(`/api/traceryx/evidence/${ingestPayload.evidencePacket.id}/download`);
    expect(orgBPacketDownload.status()).toBe(404);
    const orgBRunOtel = await orgB.request.get(`/api/traceryx/runs/${ingestPayload.run.id}/otel`);
    expect(orgBRunOtel.status()).toBe(404);
    const orgBRuns = await orgB.request.get("/api/traceryx/runs");
    expect(orgBRuns.ok()).toBeTruthy();
    expect(JSON.stringify(await orgBRuns.json())).not.toContain(ingestPayload.run.id);

    const publicVerify = await anonymous.request.get(`/api/traceryx/verify/${ingestPayload.evidencePacket.id}`);
    expect(publicVerify.ok()).toBeTruthy();
    const publicVerifyPayload = await publicVerify.json();
    expect(publicVerifyPayload.verified).toBe(true);

    const revoke = await orgA.request.patch("/api/traceryx/api-keys", {
      data: { id: createKeyPayload.apiKey.id, revoked: true }
    });
    expect(revoke.ok()).toBeTruthy();
    const revokedIngest = await anonymous.request.post("/api/traceryx/otel/v1/traces", {
      headers: { authorization: `Bearer ${createKeyPayload.token}` },
      data: sampleOtlpPayload("abcdef")
    });
    expect(revokedIngest.status()).toBe(401);
  } finally {
    await anonymous.close();
    await orgB.close();
    await orgA.close();
  }
});
