import { cookies } from "next/headers";
import { NextResponse } from "next/server";

import { signJwt, verifyJwt } from "@/lib/traceryx/crypto";
import { findRuntimeUserById } from "@/lib/traceryx/store";
import type { RuntimeSession } from "@/lib/traceryx/types";

export const runtimeSessionCookie = "traceryx_runtime_session";

type TokenPayload = {
  sub: string;
  orgId: string;
  email: string;
  name: string;
};

export function makeSessionToken(session: RuntimeSession) {
  return signJwt({ sub: session.userId, orgId: session.orgId, email: session.email, name: session.name });
}

export async function sessionFromToken(token: string | undefined | null): Promise<RuntimeSession | null> {
  if (!token) return null;
  const payload = verifyJwt<TokenPayload>(token);
  if (!payload?.sub) return null;
  const user = await findRuntimeUserById(payload.sub);
  if (!user) return null;
  return { userId: user.id, orgId: user.orgId, email: user.email, name: user.name };
}

export async function getRuntimeSession() {
  const cookieStore = await cookies();
  return sessionFromToken(cookieStore.get(runtimeSessionCookie)?.value);
}

export async function requireRuntimeSession() {
  const session = await getRuntimeSession();
  if (!session) throw new Error("Authentication required.");
  return session;
}

export function attachRuntimeSession(response: NextResponse, session: RuntimeSession) {
  response.cookies.set(runtimeSessionCookie, makeSessionToken(session), {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 60 * 60 * 8
  });
  return response;
}

export function clearRuntimeSession(response: NextResponse) {
  response.cookies.set(runtimeSessionCookie, "", {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 0
  });
  return response;
}
