import { NextResponse } from "next/server";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { getEvidencePacket } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const session = await requireRuntimeSession();
    const { id } = await context.params;
    const packet = await getEvidencePacket(id);
    if (!packet || packet.orgId !== session.orgId) return NextResponse.json({ error: "Evidence packet not found." }, { status: 404 });
    return new NextResponse(JSON.stringify(packet, null, 2), {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "content-disposition": `attachment; filename="${packet.id}.evidence.json"`
      }
    });
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}
