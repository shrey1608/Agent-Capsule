import { NextResponse } from "next/server";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { buildOtelExport } from "@/lib/traceryx/evidence";
import { getRuntimeRun } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const session = await requireRuntimeSession();
    const { id } = await context.params;
    const run = await getRuntimeRun(id);
    if (!run || run.orgId !== session.orgId) return NextResponse.json({ error: "Run not found." }, { status: 404 });
    return NextResponse.json(buildOtelExport(run));
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}
