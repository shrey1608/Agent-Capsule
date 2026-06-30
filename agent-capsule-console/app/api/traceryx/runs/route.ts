import { NextResponse } from "next/server";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { runRuntimeScenario } from "@/lib/traceryx/agent";
import { signEvidencePacket } from "@/lib/traceryx/evidence";
import { maybeShipOtelExport } from "@/lib/traceryx/otel";
import { runtimeScenarios } from "@/lib/traceryx/policy";
import { checkRateLimit, rateLimitExceededResponse, rateLimitKey } from "@/lib/traceryx/rate-limit";
import {
  getRuntimeOrganization,
  getRuntimeSigningKey,
  getLatestEvidencePacket,
  listEvidencePackets,
  listRuntimeRuns,
  saveEvidencePacket,
  saveRuntimeRun
} from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const session = await requireRuntimeSession();
    const [runs, evidencePackets, organization] = await Promise.all([
      listRuntimeRuns(session.orgId),
      listEvidencePackets(session.orgId),
      getRuntimeOrganization(session.orgId)
    ]);
    return NextResponse.json({ runs, evidencePackets, scenarios: runtimeScenarios, policy: organization.policy });
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}

export async function POST(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const limit = checkRateLimit(rateLimitKey(request, "runtime:runs", session.orgId), { limit: 20, windowMs: 10 * 60 * 1000 });
    if (!limit.allowed) return rateLimitExceededResponse(limit);
    const body = (await request.json()) as { scenarioId?: string; prompt?: string };
    const organization = await getRuntimeOrganization(session.orgId);
    const run = await runRuntimeScenario({ session, policy: organization.policy, scenarioId: body.scenarioId, prompt: body.prompt });
    await saveRuntimeRun(run);
    const previousPacket = await getLatestEvidencePacket(session.orgId);
    const evidencePacket = signEvidencePacket(run, await getRuntimeSigningKey(), previousPacket?.canonicalHash ?? null);
    run.evidencePacketId = evidencePacket.id;
    await saveRuntimeRun(run);
    await saveEvidencePacket(evidencePacket);
    await maybeShipOtelExport(run);
    return NextResponse.json({ run, evidencePacket });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Run failed.";
    const status = message.includes("Authentication required")
      ? 401
      : message.includes("LLM provider is not configured")
        ? 503
        : 500;
    return NextResponse.json({ error: message }, { status });
  }
}
