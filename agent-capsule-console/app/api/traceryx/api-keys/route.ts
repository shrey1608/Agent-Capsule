import { NextResponse } from "next/server";
import { z } from "zod";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { createOrgApiKey, listOrgApiKeys, revokeOrgApiKey } from "@/lib/traceryx/store";
import type { OrgApiKey } from "@/lib/traceryx/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const createApiKeySchema = z.object({
  label: z.string().trim().min(2).max(120).optional()
});

const revokeApiKeySchema = z.object({
  id: z.string().min(1),
  revoked: z.literal(true)
});

function publicOrgApiKey(apiKey: OrgApiKey) {
  return {
    id: apiKey.id,
    label: apiKey.label,
    prefix: apiKey.prefix,
    createdByUserId: apiKey.createdByUserId,
    createdAt: apiKey.createdAt,
    lastUsedAt: apiKey.lastUsedAt,
    revokedAt: apiKey.revokedAt
  };
}

export async function GET() {
  try {
    const session = await requireRuntimeSession();
    const apiKeys = await listOrgApiKeys(session.orgId);
    return NextResponse.json({ apiKeys: apiKeys.map(publicOrgApiKey) });
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}

export async function POST(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const rawBody = await request.text();
    const parsedBody = rawBody.trim() ? JSON.parse(rawBody) : {};
    const body = createApiKeySchema.parse(parsedBody ?? {});
    const { apiKey, token } = await createOrgApiKey({
      orgId: session.orgId,
      createdByUserId: session.userId,
      label: body.label
    });
    return NextResponse.json({ apiKey: publicOrgApiKey(apiKey), token });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Could not create API key.";
    return NextResponse.json(
      { error: message },
      { status: message.includes("Authentication required") ? 401 : 400 }
    );
  }
}

export async function PATCH(request: Request) {
  try {
    const session = await requireRuntimeSession();
    const body = revokeApiKeySchema.parse(await request.json());
    const apiKey = await revokeOrgApiKey({ orgId: session.orgId, apiKeyId: body.id });
    if (!apiKey) return NextResponse.json({ error: "API key not found." }, { status: 404 });
    return NextResponse.json({ apiKey: publicOrgApiKey(apiKey) });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Could not update API key.";
    return NextResponse.json(
      { error: message },
      { status: message.includes("Authentication required") ? 401 : 400 }
    );
  }
}
