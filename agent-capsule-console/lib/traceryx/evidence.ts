import { id, signEd25519, verifyEd25519 } from "@/lib/traceryx/crypto";
import type { EvidencePacket, EvidencePacketBody, RuntimeRun, SigningKeyRecord } from "@/lib/traceryx/types";

export function buildOtelExport(run: RuntimeRun) {
  return {
    resource: {
      "service.name": "traceryx",
      "service.namespace": "runtime-trust-plane",
      "deployment.environment": process.env.VERCEL_ENV ?? "local",
      "traceryx.run_id": run.id
    },
    spans: run.spans
  };
}

export function buildEvidencePacketBody(run: RuntimeRun): EvidencePacketBody {
  return {
    schema: "traceryx.evidence.v1",
    run: {
      id: run.id,
      traceId: run.traceId,
      agentName: run.agentName,
      status: run.status,
      model: run.model,
      executionMode: run.executionMode,
      createdAt: run.createdAt,
      completedAt: run.completedAt
    },
    timeline: run.spans.map((span) => ({ at: span.startTime, spanId: span.spanId, name: span.name, kind: span.kind, status: span.status.code })),
    lineage: run.lineage,
    egressLedger: run.egressLedger,
    policyControls: run.policyDecisions,
    complianceControls: run.controls,
    otel: buildOtelExport(run),
    limitations: [
      "Software attestation only: deterministic redaction, policy enforcement, canonical hashing, and Ed25519 signing are active.",
      "Confidential-compute attestation is roadmap until CPU/GPU TEE evidence and attestation-gated key release are provisioned.",
      "Synthetic CRM/order/payment/support backends are used for local verification; the tool-call boundary and evidence pipeline are live."
    ]
  };
}

export function signEvidencePacket(run: RuntimeRun, signingKey: SigningKeyRecord): EvidencePacket {
  const packet = buildEvidencePacketBody(run);
  const signed = signEd25519(signingKey.privateKeyPem, packet);
  return {
    id: id("evp"),
    runId: run.id,
    orgId: run.orgId,
    createdAt: new Date().toISOString(),
    canonicalHash: signed.canonicalHash,
    signature: signed.signature,
    signatureAlgorithm: "Ed25519",
    keyId: signingKey.keyId,
    packet
  };
}

export function verifyEvidencePacket(packet: EvidencePacket, publicKeyPem: string) {
  const signatureValid = verifyEd25519(publicKeyPem, packet.packet, packet.signature);
  return {
    packetId: packet.id,
    runId: packet.runId,
    canonicalHash: packet.canonicalHash,
    keyId: packet.keyId,
    signatureAlgorithm: packet.signatureAlgorithm,
    canonicalValid: packet.canonicalHash.length === 64,
    signatureValid,
    verified: packet.canonicalHash.length === 64 && signatureValid
  };
}
