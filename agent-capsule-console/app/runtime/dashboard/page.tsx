import { redirect } from "next/navigation";

import { RuntimeDashboard } from "@/components/traceryx/runtime-dashboard";
import { getRuntimeSession } from "@/lib/traceryx/auth";
import { runtimeScenarios } from "@/lib/traceryx/policy";
import { getRuntimeOrganization, getRuntimeSigningKey, listEvidencePackets, listReviewerFeedback, listRuntimeRuns } from "@/lib/traceryx/store";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export default async function DashboardPage() {
  const session = await getRuntimeSession();
  if (!session) redirect("/runtime/login");
  const [runs, evidencePackets, organization, key, reviewerFeedback] = await Promise.all([
    listRuntimeRuns(session.orgId),
    listEvidencePackets(session.orgId),
    getRuntimeOrganization(session.orgId),
    getRuntimeSigningKey(),
    listReviewerFeedback(session.orgId)
  ]);
  return <RuntimeDashboard session={session} initialRuns={runs} initialPackets={evidencePackets} initialFeedback={reviewerFeedback} scenarios={runtimeScenarios} policy={organization.policy} keyId={key.keyId} />;
}
