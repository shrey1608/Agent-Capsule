import { NextResponse } from "next/server";

import { attachRuntimeSession } from "@/lib/traceryx/auth";
import { verifyPassword } from "@/lib/traceryx/crypto";
import { checkRateLimit, rateLimitExceededResponse, rateLimitKey } from "@/lib/traceryx/rate-limit";
import { findRuntimeUserByEmail } from "@/lib/traceryx/store";

export const runtime = "nodejs";

export async function POST(request: Request) {
  const limit = checkRateLimit(rateLimitKey(request, "auth:login"), { limit: 50, windowMs: 15 * 60 * 1000 });
  if (!limit.allowed) return rateLimitExceededResponse(limit);
  const body = (await request.json()) as { email?: string; password?: string };
  const email = body.email?.trim().toLowerCase() ?? "";
  const password = body.password ?? "";
  const user = email ? await findRuntimeUserByEmail(email) : null;
  if (!user || !password || !verifyPassword(password, user.passwordHash)) {
    return NextResponse.json({ error: "Invalid email or password." }, { status: 401 });
  }
  const session = { userId: user.id, orgId: user.orgId, email: user.email, name: user.name };
  return attachRuntimeSession(NextResponse.json({ session }), session);
}
