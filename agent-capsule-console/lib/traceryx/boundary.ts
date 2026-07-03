import { id, sha256 } from "@/lib/traceryx/crypto";
import { evaluatePolicy, redactPayload } from "@/lib/traceryx/policy";
import { createSpan, nowIso } from "@/lib/traceryx/spans";
import { defaultToolRegistry, type ToolRegistry } from "@/lib/traceryx/tools";
import type { BoundaryPolicy, OTelSpan, PolicyDecision, ToolExecution } from "@/lib/traceryx/types";

export type ToolCall = { toolCallId: string; toolName: string; input: unknown };

export type BoundaryContext = {
  traceId: string;
  agentSpanId: string;
  policy: BoundaryPolicy;
  spans: OTelSpan[];
  executions: ToolExecution[];
  decisions: PolicyDecision[];
  registry: ToolRegistry;
};

export function createBoundaryContext(input: {
  traceId: string;
  agentSpanId: string;
  policy: BoundaryPolicy;
  registry?: ToolRegistry;
}): BoundaryContext {
  return {
    traceId: input.traceId,
    agentSpanId: input.agentSpanId,
    policy: input.policy,
    spans: [],
    executions: [],
    decisions: [],
    registry: input.registry ?? defaultToolRegistry
  };
}

export async function executeToolCall(call: ToolCall, context: BoundaryContext) {
  const startedAt = nowIso();
  const destination = context.registry.resolveDestination(call.toolName, call.input);
  const payloadBytes = Buffer.byteLength(JSON.stringify(call.input));
  const shadow = context.policy.enforcementMode === "shadow";
  const decision: PolicyDecision = {
    ...evaluatePolicy({ policy: context.policy, toolName: call.toolName, destination, input: call.input, payloadBytes }),
    ...(shadow ? { shadowed: true } : {}),
    id: id("dec"),
    at: nowIso()
  };
  const transformedInput = !shadow && (decision.action === "redacted" || decision.action === "hashed") ? redactPayload(call.input) : call.input;
  const output = decision.allowed || shadow
    ? await context.registry.execute(call.toolName, transformedInput, destination)
    : { status: "blocked", reason: decision.reason, destination };
  const endedAt = nowIso();
  const enforcedFailure = !decision.allowed && !shadow;

  context.spans.push(createSpan({
    traceId: context.traceId,
    parentSpanId: context.agentSpanId,
    name: "traceryx.policy.evaluate",
    kind: "policy",
    startedAt,
    endedAt,
    attributes: {
      "traceryx.tool.name": call.toolName,
      "traceryx.destination": destination,
      "traceryx.policy.action": decision.action,
      "traceryx.policy.allowed": decision.allowed,
      "traceryx.policy.version": context.policy.version,
      "traceryx.policy.matched_rules": decision.matchedRules ?? [],
      "traceryx.policy.shadowed": shadow,
      "traceryx.data_classes": decision.dataClasses
    }
  }));
  context.spans.push(createSpan({
    traceId: context.traceId,
    parentSpanId: context.agentSpanId,
    name: `tool.${call.toolName}`,
    kind: "tool",
    startedAt,
    endedAt,
    status: enforcedFailure ? { code: "ERROR", message: decision.reason } : { code: "OK" },
    attributes: {
      "gen_ai.tool.name": call.toolName,
      "traceryx.destination": destination,
      "traceryx.payload.sha256": sha256(JSON.stringify(call.input)),
      "traceryx.payload.bytes": payloadBytes,
      "traceryx.disposition": decision.action
    }
  }));
  context.spans.push(createSpan({
    traceId: context.traceId,
    parentSpanId: context.agentSpanId,
    name: `egress.${destination}`,
    kind: "egress",
    startedAt,
    endedAt,
    status: enforcedFailure ? { code: "ERROR", message: decision.reason } : { code: "OK" },
    attributes: {
      "net.peer.name": destination,
      "traceryx.data_classes": decision.dataClasses,
      "traceryx.disposition": decision.action,
      "traceryx.allowed": decision.allowed,
      "traceryx.policy.shadowed": shadow
    }
  }));

  const execution: ToolExecution = {
    id: id("tex"),
    toolCallId: call.toolCallId,
    toolName: call.toolName,
    destination,
    inputHash: sha256(JSON.stringify(call.input)),
    payloadBytes,
    decision,
    output,
    startedAt,
    endedAt
  };
  context.decisions.push(decision);
  context.executions.push(execution);
  return execution;
}
