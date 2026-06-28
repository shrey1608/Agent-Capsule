import { NextResponse } from "next/server";

import { getRuntimeSession } from "@/lib/traceryx/auth";

export const runtime = "nodejs";

export async function GET() {
  return NextResponse.json({ session: await getRuntimeSession() });
}
