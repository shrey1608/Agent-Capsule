import { NextResponse } from "next/server";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { buildReviewerPacket } from "@/lib/traceryx/reviewer-packet";
import { getRuntimeOrganization } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const session = await requireRuntimeSession();
    const [organization, packet] = await Promise.all([
      getRuntimeOrganization(session.orgId),
      buildReviewerPacket(session.orgId)
    ]);
    return new NextResponse(JSON.stringify(packet, null, 2), {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "content-disposition": `attachment; filename="traceryx-reviewer-packet-${organization.id}.json"`
      }
    });
  } catch {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }
}
