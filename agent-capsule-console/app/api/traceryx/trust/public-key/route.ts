import { NextResponse } from "next/server";

import { getRuntimeSigningKey } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const key = await getRuntimeSigningKey();
  return NextResponse.json({ keyId: key.keyId, algorithm: "Ed25519", publicKeyPem: key.publicKeyPem, createdAt: key.createdAt });
}
