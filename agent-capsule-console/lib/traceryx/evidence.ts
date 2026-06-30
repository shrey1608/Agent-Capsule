import { canonicalJson, id, sha256, signEd25519, verifyEd25519 } from "@/lib/traceryx/crypto";
import { buildOtelExport } from "@/lib/traceryx/otel";
import { buildTraceTrustRecord, withTraceEnvelopePaths } from "@/lib/traceryx/trace-claim";
import type { EvidencePacket, EvidencePacketBody, RuntimeRun, SigningKeyRecord } from "@/lib/traceryx/types";

function buildPacketLimitations(run: RuntimeRun) {
  return [
    "Software attestation only: deterministic redaction, policy enforcement, canonical hashing, and Ed25519 signing are active.",
    "Confidential-compute attestation is roadmap until CPU/GPU TEE evidence and attestation-gated key release are provisioned.",
    run.source === "local-ci"
      ? "Local deterministic fallback was explicitly enabled for offline/CI verification; OpenAI did not execute this run."
      : "Native OpenAI or OTLP-ingested execution produced the runtime evidence; synthetic backends only stand in for customer-owned tools until BYO tools are connected."
  ];
}

export function buildEvidencePacketBody(run: RuntimeRun, prevPacketHash: string | null, keyId: string): EvidencePacketBody {
  const limitations = buildPacketLimitations(run);
  return {
    schema: "traceryx.evidence.v2",
    run: {
      id: run.id,
      traceId: run.traceId,
      agentName: run.agentName,
      status: run.status,
      model: run.model,
      executionMode: run.executionMode,
      source: run.source,
      policyVersion: run.policyVersion,
      createdAt: run.createdAt,
      completedAt: run.completedAt
    },
    chain: { prevPacketHash },
    timeline: run.spans.map((span) => ({ at: span.startTime, spanId: span.spanId, name: span.name, kind: span.kind, status: span.status.code })),
    lineage: run.lineage,
    egressLedger: run.egressLedger,
    policyControls: run.policyDecisions,
    complianceControls: run.controls,
    otel: buildOtelExport(run),
    traceClaim: buildTraceTrustRecord({ run, prevPacketHash, keyId, limitations }),
    limitations
  };
}

export function signEvidencePacket(run: RuntimeRun, signingKey: SigningKeyRecord, prevPacketHash: string | null): EvidencePacket {
  const packet = buildEvidencePacketBody(run, prevPacketHash, signingKey.keyId);
  const idValue = id("evp");
  const packetWithPaths: EvidencePacketBody = {
    ...packet,
    traceClaim: withTraceEnvelopePaths(idValue, packet.traceClaim)
  };
  const signed = signEd25519(signingKey.privateKeyPem, packetWithPaths);
  return {
    id: idValue,
    runId: run.id,
    orgId: run.orgId,
    createdAt: new Date().toISOString(),
    canonicalHash: signed.canonicalHash,
    prevPacketHash,
    signature: signed.signature,
    signatureAlgorithm: "Ed25519",
    keyId: signingKey.keyId,
    packet: packetWithPaths
  };
}

export function verifyEvidencePacket(packet: EvidencePacket, publicKeyPem: string, neighbors?: { previous?: EvidencePacket | null }) {
  const computedCanonicalHash = sha256(canonicalJson(packet.packet));
  const canonicalValid = computedCanonicalHash === packet.canonicalHash;
  const signatureValid = verifyEd25519(publicKeyPem, packet.packet, packet.signature);
  const expectedPreviousHash = packet.prevPacketHash ?? packet.packet.chain?.prevPacketHash ?? null;
  const chainEnvelopeValid = (packet.packet.chain?.prevPacketHash ?? null) === (packet.prevPacketHash ?? null);
  const previousHash = neighbors?.previous?.canonicalHash ?? null;
  const chainLinkValid = expectedPreviousHash === null || previousHash === expectedPreviousHash;
  return {
    packetId: packet.id,
    runId: packet.runId,
    canonicalHash: packet.canonicalHash,
    computedCanonicalHash,
    prevPacketHash: expectedPreviousHash,
    keyId: packet.keyId,
    signatureAlgorithm: packet.signatureAlgorithm,
    canonicalValid,
    signatureValid,
    chainEnvelopeValid,
    chainLinkValid,
    traceCompatible: packet.packet.traceClaim?.schema === "trace.trust_record.v0" && Boolean(packet.packet.traceClaim?.eat_profile),
    verified: canonicalValid && signatureValid && chainEnvelopeValid && chainLinkValid
  };
}
