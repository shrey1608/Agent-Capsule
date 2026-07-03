import { openAIModel, runLocalLoop, runOpenAILoop } from "@/lib/traceryx/openai-loop";
import { createBoundaryContext } from "@/lib/traceryx/boundary";
import { buildControls } from "@/lib/traceryx/controls";
import { id } from "@/lib/traceryx/crypto";
import { buildEgressLedger, buildLineage, getScenario } from "@/lib/traceryx/policy";
import { createSpan, nowIso } from "@/lib/traceryx/spans";
import { defaultLocalToolPlan, defaultToolRegistry, type ToolRegistry } from "@/lib/traceryx/tools";
import type { BoundaryPolicy, RuntimeRun, RuntimeSession } from "@/lib/traceryx/types";

function hasOpenAIConfig() {
  return Boolean(process.env.OPENAI_API_KEY);
}

export async function runRuntimeScenario(input: {
  session: RuntimeSession;
  policy: BoundaryPolicy;
  scenarioId?: string;
  prompt?: string;
  registry?: ToolRegistry;
}): Promise<RuntimeRun> {
  const scenario = getScenario(input.scenarioId);
  const prompt = input.prompt?.trim() || scenario.prompt;
  const traceId = id("trace");
  const runId = id("run");
  const startedAt = nowIso();
  const agentSpanId = id("span");
  const context = createBoundaryContext({
    traceId,
    agentSpanId,
    policy: input.policy,
    registry: input.registry ?? defaultToolRegistry
  });

  context.spans.push({
    traceId,
    spanId: agentSpanId,
    name: "agent.workflow",
    kind: "agent",
    startTime: startedAt,
    endTime: startedAt,
    status: { code: "OK" },
    attributes: {
      "gen_ai.operation.name": "agent",
      "traceryx.run_id": runId,
      "traceryx.scenario_id": scenario.id,
      "traceryx.policy.version": input.policy.version
    }
  });

  let executionMode: RuntimeRun["executionMode"] = "llm-tool-loop";
  let source: RuntimeRun["source"] = "openai-chatgpt";
  let model = openAIModel();
  let finalAnswer = "";

  if (hasOpenAIConfig()) {
    finalAnswer = await runOpenAILoop(prompt, context);
  } else {
    if (process.env.TRACERYX_ALLOW_LOCAL_AGENT !== "1") {
      throw new Error("LLM provider is not configured. Set OPENAI_API_KEY, or set TRACERYX_ALLOW_LOCAL_AGENT=1 for explicitly labeled local verification mode.");
    }
    executionMode = "local-deterministic-loop";
    source = "local-ci";
    model = "local-policy-verification";
    finalAnswer = await runLocalLoop(scenario.id, context, defaultLocalToolPlan(scenario.id));
  }

  const completedAt = nowIso();
  const blocked = context.decisions.some((decision) => !decision.allowed && !decision.shadowed);
  context.spans[0] = {
    ...context.spans[0],
    endTime: completedAt,
    status: { code: "OK", message: blocked ? "blocked" : "completed" },
    attributes: {
      ...context.spans[0].attributes,
      "gen_ai.request.model": model,
      "traceryx.tool_call.count": context.executions.length,
      "traceryx.blocked": blocked,
      "traceryx.execution_mode": executionMode,
      "traceryx.source": source
    }
  };

  const lineage = buildLineage(context.executions);
  const egressLedger = buildEgressLedger(context.executions);
  const run: RuntimeRun = {
    id: runId,
    orgId: input.session.orgId,
    userId: input.session.userId,
    traceId,
    agentName: "Claims Resolution Agent",
    scenarioId: scenario.id,
    prompt,
    model,
    executionMode,
    source,
    policyVersion: input.policy.version,
    status: blocked ? "blocked" : "completed",
    summary: blocked ? "TracerYX contained at least one policy-unsafe boundary action." : "All tool calls completed within policy.",
    finalAnswer,
    createdAt: startedAt,
    completedAt,
    spans: context.spans,
    lineage,
    egressLedger,
    policyDecisions: context.decisions,
    toolExecutions: context.executions,
    controls: []
  };
  return {
    ...run,
    controls: buildControls({ runId, decisions: context.decisions, spans: context.spans, egressLedger })
  };
}

export function buildIngestedRun(input: {
  session: RuntimeSession;
  policy: BoundaryPolicy;
  traceId: string;
  prompt: string;
  model: string;
  spans: RuntimeRun["spans"];
  executions: RuntimeRun["toolExecutions"];
  decisions: RuntimeRun["policyDecisions"];
  createdAt?: string;
  completedAt?: string;
}): RuntimeRun {
  const createdAt = input.createdAt ?? nowIso();
  const completedAt = input.completedAt ?? createdAt;
  const runId = id("run");
  const lineage = buildLineage(input.executions);
  const egressLedger = buildEgressLedger(input.executions);
  const blocked = input.decisions.some((decision) => !decision.allowed);
  const spans = input.spans.length
    ? input.spans
    : [
        createSpan({
          traceId: input.traceId,
          name: "agent.workflow.ingested",
          kind: "agent",
          startedAt: createdAt,
          endedAt: completedAt,
          attributes: { "traceryx.run_id": runId, "traceryx.source": "otel-ingest" }
        })
      ];
  return {
    id: runId,
    orgId: input.session.orgId,
    userId: input.session.userId,
    traceId: input.traceId,
    agentName: "OTel-ingested Agent",
    scenarioId: "otel-ingest",
    prompt: input.prompt,
    model: input.model,
    executionMode: "otel-ingest",
    source: "otel-ingest",
    policyVersion: input.policy.version,
    status: blocked ? "blocked" : "completed",
    summary: blocked ? "TracerYX derived at least one blocked boundary action from ingested OTLP spans." : "TracerYX derived lineage and ledger evidence from ingested OTLP spans.",
    finalAnswer: "OTLP/JSON trace ingested and converted into TracerYX evidence.",
    createdAt,
    completedAt,
    spans,
    lineage,
    egressLedger,
    policyDecisions: input.decisions,
    toolExecutions: input.executions,
    controls: buildControls({ runId, decisions: input.decisions, spans, egressLedger })
  };
}
