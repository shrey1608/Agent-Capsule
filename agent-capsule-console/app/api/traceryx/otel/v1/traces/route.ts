import { NextResponse } from "next/server";

import { requireRuntimeIngestSession } from "@/lib/traceryx/auth";
import { signEvidencePacket } from "@/lib/traceryx/evidence";
import { deriveRunFromOtlp } from "@/lib/traceryx/otel";
import { checkRateLimit, rateLimitExceededResponse, rateLimitKey } from "@/lib/traceryx/rate-limit";
import {
  getLatestEvidencePacket,
  getRuntimeOrganization,
  getRuntimeSigningKey,
  saveEvidencePacket,
  saveRuntimeRun
} from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  try {
    const session = await requireRuntimeIngestSession(request);
    const limit = checkRateLimit(rateLimitKey(request, "runtime:otel", session.orgId), { limit: 120, windowMs: 60 * 1000 });
    if (!limit.allowed) return rateLimitExceededResponse(limit);
    const [payload, organization] = await Promise.all([
      request.json(),
      getRuntimeOrganization(session.orgId)
    ]);
    const run = deriveRunFromOtlp({ session, policy: organization.policy, payload });
    await saveRuntimeRun(run);
    const previousPacket = await getLatestEvidencePacket(session.orgId);
    const evidencePacket = signEvidencePacket(run, await getRuntimeSigningKey(), previousPacket?.canonicalHash ?? null);
    run.evidencePacketId = evidencePacket.id;
    await saveRuntimeRun(run);
    await saveEvidencePacket(evidencePacket);
    return NextResponse.json({ run, evidencePacket, source: "otel-ingest" });
  } catch (error) {
    const message = error instanceof Error ? error.message : "OTLP ingest failed.";
    return NextResponse.json(
      { error: message },
      { status: message.includes("Authentication required") ? 401 : 400 }
    );
  }
}
