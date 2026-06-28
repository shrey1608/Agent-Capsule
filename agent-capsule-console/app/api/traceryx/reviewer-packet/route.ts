import { NextResponse } from "next/server";

import { requireRuntimeSession } from "@/lib/traceryx/auth";
import {
  getRuntimeOrganization,
  getRuntimeSigningKey,
  listEvidencePackets,
  listReviewerFeedback,
  listRuntimeRuns
} from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const session = await requireRuntimeSession();
    const [organization, signingKey, runs, evidencePackets, reviewerFeedback] = await Promise.all([
      getRuntimeOrganization(session.orgId),
      getRuntimeSigningKey(),
      listRuntimeRuns(session.orgId),
      listEvidencePackets(session.orgId),
      listReviewerFeedback(session.orgId)
    ]);
    const evidenceByRun = new Map(evidencePackets.map((packet) => [packet.runId, packet]));
    const packet = {
      schema: "traceryx.reviewer_packet.v1",
      generatedAt: new Date().toISOString(),
      organization: {
        id: organization.id,
        name: organization.name
      },
      productSurface: {
        runtimePath: "/runtime",
        trustPath: "/runtime/trust",
        publicKeyEndpoint: "/api/traceryx/trust/public-key",
        note: "Generated from persisted runtime runs and reviewer feedback. No password hashes, private keys, raw prompts, or raw tool payloads are included."
      },
      signingPublicKey: {
        keyId: signingKey.keyId,
        algorithm: "Ed25519",
        publicKeyPem: signingKey.publicKeyPem
      },
      policy: organization.policy,
      generatedFrom: {
        runs: runs.length,
        evidencePackets: evidencePackets.length,
        reviewerFeedback: reviewerFeedback.length
      },
      runs: runs.map((run) => {
        const evidencePacket = evidenceByRun.get(run.id);
        return {
          id: run.id,
          traceId: run.traceId,
          agentName: run.agentName,
          scenarioId: run.scenarioId,
          model: run.model,
          executionMode: run.executionMode,
          status: run.status,
          summary: run.summary,
          createdAt: run.createdAt,
          completedAt: run.completedAt,
          lineage: run.lineage,
          egressLedger: run.egressLedger,
          policyDecisions: run.policyDecisions,
          controls: run.controls,
          spanCount: run.spans.length,
          toolCallCount: run.toolExecutions.length,
          evidence: evidencePacket
            ? {
                packetId: evidencePacket.id,
                canonicalHash: evidencePacket.canonicalHash,
                signatureAlgorithm: evidencePacket.signatureAlgorithm,
                keyId: evidencePacket.keyId,
                publicVerifyPath: `/runtime/verify/${evidencePacket.id}`,
                downloadPath: `/api/traceryx/evidence/${evidencePacket.id}/download`
              }
            : null
        };
      }),
      reviewerFeedback: reviewerFeedback.map((item) => ({
        id: item.id,
        role: item.role,
        company: item.company,
        blocker: item.blocker,
        requestedProof: item.requestedProof,
        priority: item.priority,
        status: item.status,
        createdAt: item.createdAt
      })),
      humanOnlyGaps: [
        "Real named design partners, buyer logos, and customer metrics must be supplied by the human team.",
        "A published SOC 2 Type II report is not claimed by this runtime packet.",
        "Production database, VPC sidecar architecture, and deployment controls must be verified in the target environment.",
        "Confidential-compute attestation requires real CPU/GPU TEE hardware and attestation-gated key release before it can be claimed."
      ],
      reviewerChecklist: [
        "Create or log into a runtime workspace.",
        "Run the protected agent on at least one allowed scenario and one containment scenario.",
        "Inspect the lineage graph, egress ledger, policy decisions, and compliance control mapping.",
        "Download a signed evidence packet and verify it through the public verification path.",
        "Record any startup, platform, CISO, security, or procurement blocker in the reviewer loop."
      ]
    };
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
