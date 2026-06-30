import { NextResponse } from "next/server";

import { getEvidenceChainHead, readRuntimeData } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const startedAt = Date.now();
  try {
    const [data, chainHead] = await Promise.all([readRuntimeData(), getEvidenceChainHead()]);
    return NextResponse.json({
      ok: true,
      checkedAt: new Date().toISOString(),
      latencyMs: Date.now() - startedAt,
      storage: process.env.DATABASE_URL ? "database-url-configured-file-store-active" : "file-json",
      counts: {
        organizations: data.organizations.length,
        runs: data.runs.length,
        evidencePackets: data.evidencePackets.length
      },
      chainHead
    });
  } catch (error) {
    return NextResponse.json(
      {
        ok: false,
        checkedAt: new Date().toISOString(),
        error: error instanceof Error ? error.message : "Health check failed."
      },
      { status: 503 }
    );
  }
}
