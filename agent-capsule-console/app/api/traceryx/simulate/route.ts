import { NextResponse } from "next/server";
import { z } from "zod";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { evaluatePolicy, redactPayload } from "@/lib/traceryx/policy";
import { getRuntimeOrganization } from "@/lib/traceryx/store";
import { defaultToolRegistry } from "@/lib/traceryx/tools";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const simulateSchema = z.object({
  toolName: z.string().min(1),
  input: z.unknown(),
  destination: z.string().min(1).optional()
});

export async function POST(request: Request) {
  let session;
  try {
    session = await requireRuntimeSession();
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
  try {
    const body = simulateSchema.parse(await request.json());
    const organization = await getRuntimeOrganization(session.orgId);
    const destination = body.destination ?? defaultToolRegistry.resolveDestination(body.toolName, body.input);
    const payloadBytes = Buffer.byteLength(JSON.stringify(body.input ?? null));
    const decision = evaluatePolicy({
      policy: organization.policy,
      toolName: body.toolName,
      destination,
      input: body.input,
      payloadBytes
    });
    const transformedPreview =
      decision.action === "redacted" || decision.action === "hashed"
        ? redactPayload(body.input)
        : decision.allowed
          ? body.input
          : null;
    return NextResponse.json({
      simulated: true,
      policyVersion: organization.policy.version,
      enforcementMode: organization.policy.enforcementMode ?? "enforce",
      destination,
      payloadBytes,
      decision,
      transformedPreview
    });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Simulation failed." },
      { status: 400 }
    );
  }
}
