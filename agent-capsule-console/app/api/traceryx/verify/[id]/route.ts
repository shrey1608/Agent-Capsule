import { NextResponse } from "next/server";

import { verifyEvidencePacket } from "@/lib/traceryx/evidence";
import { getEvidencePacket, getPreviousEvidencePacket, getRuntimeSigningKey } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  const packet = await getEvidencePacket(id);
  if (!packet) return NextResponse.json({ error: "Evidence packet not found." }, { status: 404 });
  const [key, previous] = await Promise.all([getRuntimeSigningKey(), getPreviousEvidencePacket(packet)]);
  return NextResponse.json({ ...verifyEvidencePacket(packet, key.publicKeyPem, { previous }), publicKeyPem: key.publicKeyPem });
}
