import { NextResponse } from "next/server";
import { z } from "zod";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { getRuntimeOrganization, updateRuntimePolicy } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const policySchema = z.object({
  destinationAllowlist: z.array(z.string().min(1)).min(1),
  piiEgress: z.enum(["redact", "block"]),
  paymentEgress: z.enum(["hash", "block"]),
  actionCeilings: z.object({
    maxPaymentCents: z.number().int().positive(),
    maxWebhookPayloadBytes: z.number().int().positive()
  }),
  promptInjectionScreens: z.array(z.string().min(1)).min(1)
});

export async function PATCH(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const organization = await getRuntimeOrganization(session.orgId);
    const body = policySchema.parse(await request.json());
    const policy = {
      ...organization.policy,
      ...body,
      secretEgress: "block" as const,
      version: organization.policy.version + 1
    };
    await updateRuntimePolicy(session.orgId, policy);
    return NextResponse.json({ policy });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Policy update failed." },
      { status: 400 }
    );
  }
}
