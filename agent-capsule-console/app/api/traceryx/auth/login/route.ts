import { NextResponse } from "next/server";

import { attachRuntimeSession } from "@/lib/traceryx/auth";
import { verifyPassword } from "@/lib/traceryx/crypto";
import { findRuntimeUserByEmail } from "@/lib/traceryx/store";

export const runtime = "nodejs";

export async function POST(request: Request) {
  const body = (await request.json()) as { email?: string; password?: string };
  const user = body.email ? await findRuntimeUserByEmail(body.email) : null;
  if (!user || !body.password || !verifyPassword(body.password, user.passwordHash)) {
    return NextResponse.json({ error: "Invalid email or password." }, { status: 401 });
  }
  const session = { userId: user.id, orgId: user.orgId, email: user.email, name: user.name };
  return attachRuntimeSession(NextResponse.json({ session }), session);
}
