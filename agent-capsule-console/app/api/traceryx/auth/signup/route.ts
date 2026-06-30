import { NextResponse } from "next/server";

import { attachRuntimeSession } from "@/lib/traceryx/auth";
import { hashPassword } from "@/lib/traceryx/crypto";
import { checkRateLimit, rateLimitExceededResponse, rateLimitKey } from "@/lib/traceryx/rate-limit";
import { createRuntimeUser } from "@/lib/traceryx/store";

export const runtime = "nodejs";

export async function POST(request: Request) {
  try {
    const limit = checkRateLimit(rateLimitKey(request, "auth:signup"), { limit: 50, windowMs: 15 * 60 * 1000 });
    if (!limit.allowed) return rateLimitExceededResponse(limit);
    const body = (await request.json()) as { email?: string; name?: string; password?: string };
    const email = body.email?.trim().toLowerCase();
    const password = body.password ?? "";
    if (!email || !email.includes("@") || password.length < 8) {
      return NextResponse.json({ error: "Use a valid email and a password with at least 8 characters." }, { status: 400 });
    }
    const user = await createRuntimeUser({ email, name: body.name ?? "", passwordHash: hashPassword(password) });
    const session = { userId: user.id, orgId: user.orgId, email: user.email, name: user.name };
    return attachRuntimeSession(NextResponse.json({ session }), session);
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Signup failed." }, { status: 400 });
  }
}
