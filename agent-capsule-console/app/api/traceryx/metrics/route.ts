import { readRuntimeData } from "@/lib/traceryx/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// Aggregate, instance-level counters only — no per-tenant labels, so nothing
// org-scoped can leak through a scrape. Derived from the runtime store on read.
export async function GET(request: Request) {
  const expectedToken = process.env.TRACERYX_METRICS_TOKEN;
  if (expectedToken) {
    const header = request.headers.get("authorization") ?? "";
    if (header !== `Bearer ${expectedToken}`) {
      return new Response("Unauthorized.", { status: 401 });
    }
  }

  const data = await readRuntimeData();
  const decisionCounts = new Map<string, number>();
  let shadowedDecisions = 0;
  for (const run of data.runs) {
    for (const decision of run.policyDecisions) {
      decisionCounts.set(decision.action, (decisionCounts.get(decision.action) ?? 0) + 1);
      if (decision.shadowed) shadowedDecisions += 1;
    }
  }
  const runStatusCounts = new Map<string, number>();
  for (const run of data.runs) {
    runStatusCounts.set(run.status, (runStatusCounts.get(run.status) ?? 0) + 1);
  }

  const lines: string[] = [
    "# HELP traceryx_runs_total Total recorded agent runs.",
    "# TYPE traceryx_runs_total counter",
    `traceryx_runs_total ${data.runs.length}`,
    "# HELP traceryx_runs_by_status_total Runs by final status.",
    "# TYPE traceryx_runs_by_status_total counter",
    ...Array.from(runStatusCounts.entries()).map(([status, count]) => `traceryx_runs_by_status_total{status="${status}"} ${count}`),
    "# HELP traceryx_boundary_decisions_total Boundary decisions by disposition.",
    "# TYPE traceryx_boundary_decisions_total counter",
    ...Array.from(decisionCounts.entries()).map(([action, count]) => `traceryx_boundary_decisions_total{action="${action}"} ${count}`),
    "# HELP traceryx_boundary_decisions_shadowed_total Decisions recorded in shadow mode (not enforced).",
    "# TYPE traceryx_boundary_decisions_shadowed_total counter",
    `traceryx_boundary_decisions_shadowed_total ${shadowedDecisions}`,
    "# HELP traceryx_evidence_packets_total Signed evidence packets.",
    "# TYPE traceryx_evidence_packets_total counter",
    `traceryx_evidence_packets_total ${data.evidencePackets.length}`,
    "# HELP traceryx_organizations_total Organizations in this instance.",
    "# TYPE traceryx_organizations_total gauge",
    `traceryx_organizations_total ${data.organizations.length}`,
    "# HELP traceryx_reviewer_feedback_total Reviewer feedback entries.",
    "# TYPE traceryx_reviewer_feedback_total counter",
    `traceryx_reviewer_feedback_total ${data.reviewerFeedback.length}`
  ];

  return new Response(`${lines.join("\n")}\n`, {
    headers: { "content-type": "text/plain; version=0.0.4; charset=utf-8" }
  });
}
