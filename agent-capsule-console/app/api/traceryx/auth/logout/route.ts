import { NextResponse } from "next/server";

import { clearRuntimeSession } from "@/lib/traceryx/auth";

export const runtime = "nodejs";

export async function POST() {
  return clearRuntimeSession(NextResponse.json({ ok: true }));
}
