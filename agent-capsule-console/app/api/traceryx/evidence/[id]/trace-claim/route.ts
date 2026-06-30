import { NextResponse } from "next/server";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { getEvidencePacketForOrg } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const session = await requireRuntimeSession();
    const { id } = await context.params;
    const packet = await getEvidencePacketForOrg(session.orgId, id);
    if (!packet) return NextResponse.json({ error: "Evidence packet not found." }, { status: 404 });
    return new NextResponse(JSON.stringify(packet.packet.traceClaim, null, 2), {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "content-disposition": `attachment; filename="${packet.id}.trace-claim.json"`
      }
    });
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}
