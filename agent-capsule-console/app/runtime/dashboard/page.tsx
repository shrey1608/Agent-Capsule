import { redirect } from "next/navigation";

import { RuntimeDashboard } from "@/components/traceryx/runtime-dashboard";
import { getRuntimeSession } from "@/lib/traceryx/auth";
import { runtimeScenarios } from "@/lib/traceryx/policy";
import { publicReviewerShare } from "@/lib/traceryx/reviewer-share";
import { getRuntimeOrganization, getRuntimeSigningKey, listEvidencePackets, listPolicyAudit, listReviewerFeedback, listReviewerShares, listRuntimeRuns } from "@/lib/traceryx/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export default async function DashboardPage() {
  const session = await getRuntimeSession();
  if (!session) redirect("/runtime/login");
  const [runs, evidencePackets, organization, key, reviewerFeedback, reviewerShares, policyAudit] = await Promise.all([
    listRuntimeRuns(session.orgId),
    listEvidencePackets(session.orgId),
    getRuntimeOrganization(session.orgId),
    getRuntimeSigningKey(),
    listReviewerFeedback(session.orgId),
    listReviewerShares(session.orgId),
    listPolicyAudit(session.orgId)
  ]);
  const safeReviewerShares = reviewerShares.map(publicReviewerShare);
  return <RuntimeDashboard session={session} initialRuns={runs} initialPackets={evidencePackets} initialFeedback={reviewerFeedback} initialShares={safeReviewerShares} scenarios={runtimeScenarios} policy={organization.policy} initialPolicyAudit={policyAudit} keyId={key.keyId} />;
}
