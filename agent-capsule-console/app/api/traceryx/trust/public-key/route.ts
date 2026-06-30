import { NextResponse } from "next/server";

import { getEvidenceChainHead, getRuntimeSigningKey } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const [key, chainHead] = await Promise.all([getRuntimeSigningKey(), getEvidenceChainHead()]);
  return NextResponse.json({
    keyId: key.keyId,
    algorithm: "Ed25519",
    publicKeyPem: key.publicKeyPem,
    createdAt: key.createdAt,
    signingKeyModel: "Pilot builds use one instance-level Ed25519 signing key for all tenant evidence packets. Per-tenant signing keys are not claimed yet.",
    chainHead
  });
}
