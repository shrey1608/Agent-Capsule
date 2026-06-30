import { id, sha256 } from "@/lib/traceryx/crypto";
import { buildIngestedRun } from "@/lib/traceryx/agent";
import { evaluatePolicy } from "@/lib/traceryx/policy";
import { createSpan, nowIso } from "@/lib/traceryx/spans";
import type { BoundaryPolicy, OTelSpan, PolicyDecision, RuntimeRun, RuntimeSession, SpanKind, ToolExecution } from "@/lib/traceryx/types";

type AttributeValue = string | number | boolean | string[];

type OtlpAttribute = {
  key: string;
  value: {
    stringValue?: string;
    intValue?: number | string;
    doubleValue?: number;
    boolValue?: boolean;
    arrayValue?: { values: Array<OtlpAttribute["value"]> };
  };
};

type OtlpSpan = {
  traceId?: string;
  spanId?: string;
  parentSpanId?: string;
  name?: string;
  kind?: number;
  startTimeUnixNano?: string;
  endTimeUnixNano?: string;
  attributes?: OtlpAttribute[];
  status?: { code?: number; message?: string };
};

type OtlpPayload = {
  resourceSpans?: Array<{
    resource?: { attributes?: OtlpAttribute[] };
    scopeSpans?: Array<{
      scope?: { name?: string; version?: string };
      spans?: OtlpSpan[];
    }>;
  }>;
};

function hexId(value: string, length: number) {
  return /^[0-9a-f]+$/i.test(value) && value.length === length ? value.toLowerCase() : sha256(value).slice(0, length);
}

function toUnixNano(value: string) {
  return `${BigInt(Date.parse(value)) * 1_000_000n}`;
}

function fromUnixNano(value: string | undefined) {
  if (!value) return nowIso();
  const nanos = BigInt(value);
  return new Date(Number(nanos / 1_000_000n)).toISOString();
}

function attrValue(value: AttributeValue): OtlpAttribute["value"] {
  if (typeof value === "string") return { stringValue: value };
  if (typeof value === "boolean") return { boolValue: value };
  if (typeof value === "number") return Number.isInteger(value) ? { intValue: value } : { doubleValue: value };
  return { arrayValue: { values: value.map((entry) => ({ stringValue: entry })) } };
}

function fromAttrValue(value: OtlpAttribute["value"] | undefined): AttributeValue | undefined {
  if (!value) return undefined;
  if (value.stringValue !== undefined) return value.stringValue;
  if (value.boolValue !== undefined) return value.boolValue;
  if (value.doubleValue !== undefined) return value.doubleValue;
  if (value.intValue !== undefined) return typeof value.intValue === "string" ? Number(value.intValue) : value.intValue;
  if (value.arrayValue) {
    return value.arrayValue.values
      .map((entry) => fromAttrValue(entry))
      .filter((entry): entry is string | number | boolean | string[] => entry !== undefined)
      .map((entry) => Array.isArray(entry) ? entry.join(",") : String(entry));
  }
  return undefined;
}

function attributesFromRecord(attributes: OTelSpan["attributes"]) {
  return Object.entries(attributes).map(([key, value]) => ({ key, value: attrValue(value) }));
}

function recordFromAttributes(attributes: OtlpAttribute[] | undefined) {
  return Object.fromEntries(
    (attributes ?? [])
      .map((attribute) => [attribute.key, fromAttrValue(attribute.value)] as const)
      .filter(([, value]) => value !== undefined)
  ) as Record<string, AttributeValue>;
}

function statusCode(span: OTelSpan) {
  return span.status.code === "ERROR" ? 2 : 1;
}

function statusFromOtlp(status?: OtlpSpan["status"]): OTelSpan["status"] {
  return status?.code === 2 ? { code: "ERROR", message: status.message } : { code: "OK", message: status?.message };
}

function kindFromSpan(span: OTelSpan) {
  if (span.kind === "agent" || span.kind === "workflow") return 2;
  if (span.kind === "tool" || span.kind === "egress" || span.kind === "policy") return 3;
  return 1;
}

function internalKind(name: string, attributes: Record<string, AttributeValue>): SpanKind {
  if (name.includes("policy")) return "policy";
  if (attributes["gen_ai.tool.name"] || name.startsWith("tool.")) return "tool";
  if (attributes["net.peer.name"] || name.startsWith("egress.")) return "egress";
  if (name.includes("model") || attributes["gen_ai.request.model"]) return "model";
  if (name.includes("agent")) return "agent";
  return "workflow";
}

export function buildOtelExport(run: RuntimeRun): OtlpPayload {
  return {
    resourceSpans: [
      {
        resource: {
          attributes: attributesFromRecord({
            "service.name": "traceryx",
            "service.namespace": "runtime-trust-plane",
            "deployment.environment": process.env.VERCEL_ENV ?? "local",
            "traceryx.run_id": run.id,
            "traceryx.source": run.source,
            "traceryx.policy.version": run.policyVersion
          })
        },
        scopeSpans: [
          {
            scope: { name: "traceryx.runtime", version: "1.0.0" },
            spans: run.spans.map((span) => ({
              traceId: hexId(span.traceId, 32),
              spanId: hexId(span.spanId, 16),
              parentSpanId: span.parentSpanId ? hexId(span.parentSpanId, 16) : undefined,
              name: span.name,
              kind: kindFromSpan(span),
              startTimeUnixNano: toUnixNano(span.startTime),
              endTimeUnixNano: toUnixNano(span.endTime),
              attributes: attributesFromRecord(span.attributes),
              status: { code: statusCode(span), message: span.status.message }
            }))
          }
        ]
      }
    ]
  };
}

export async function maybeShipOtelExport(run: RuntimeRun) {
  const endpoint = process.env.TRACERYX_OTLP_ENDPOINT;
  if (!endpoint) return null;
  const response = await fetch(endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(process.env.TRACERYX_OTLP_HEADERS ? JSON.parse(process.env.TRACERYX_OTLP_HEADERS) as Record<string, string> : {})
    },
    body: JSON.stringify(buildOtelExport(run))
  });
  if (!response.ok) throw new Error(`OTLP export failed with ${response.status}.`);
  return { endpoint, status: response.status };
}

function flattenOtlp(payload: OtlpPayload) {
  return (payload.resourceSpans ?? []).flatMap((resourceSpan) => {
    const resourceAttributes = recordFromAttributes(resourceSpan.resource?.attributes);
    return (resourceSpan.scopeSpans ?? []).flatMap((scopeSpan) => {
      return (scopeSpan.spans ?? []).map((span) => {
        const attributes = { ...resourceAttributes, ...recordFromAttributes(span.attributes) };
        return {
          span,
          attributes,
          name: span.name ?? "unnamed.span",
          traceId: span.traceId ?? id("trace"),
          spanId: span.spanId ?? id("span")
        };
      });
    });
  });
}

export function deriveRunFromOtlp(input: {
  session: RuntimeSession;
  policy: BoundaryPolicy;
  payload: OtlpPayload;
}): RuntimeRun {
  const flattened = flattenOtlp(input.payload);
  if (!flattened.length) throw new Error("OTLP payload did not contain any spans.");
  const first = flattened[0];
  const traceId = first.traceId;
  const importedSpans: OTelSpan[] = flattened.map((entry) => ({
    traceId: entry.traceId,
    spanId: entry.spanId,
    parentSpanId: entry.span.parentSpanId,
    name: entry.name,
    kind: internalKind(entry.name, entry.attributes),
    startTime: fromUnixNano(entry.span.startTimeUnixNano),
    endTime: fromUnixNano(entry.span.endTimeUnixNano),
    status: statusFromOtlp(entry.span.status),
    attributes: entry.attributes
  }));
  const toolEntries = flattened.filter((entry) => entry.attributes["gen_ai.tool.name"] || entry.attributes["traceryx.tool.name"] || entry.name.startsWith("tool."));
  const decisions: PolicyDecision[] = [];
  const executions: ToolExecution[] = [];
  const policySpans: OTelSpan[] = [];

  for (const entry of toolEntries) {
    const toolName = String(entry.attributes["gen_ai.tool.name"] ?? entry.attributes["traceryx.tool.name"] ?? entry.name.replace(/^tool\./, ""));
    const destination = String(entry.attributes["traceryx.destination"] ?? entry.attributes["net.peer.name"] ?? "unknown");
    const declaredClasses = entry.attributes["traceryx.data_classes"];
    const inputPayload = {
      importedOtelSpan: entry.name,
      toolName,
      destination,
      dataClasses: Array.isArray(declaredClasses) ? declaredClasses : String(declaredClasses ?? "public")
    };
    const payloadBytes = Number(entry.attributes["traceryx.payload.bytes"] ?? Buffer.byteLength(JSON.stringify(inputPayload)));
    const decision: PolicyDecision = {
      ...evaluatePolicy({ policy: input.policy, toolName, destination, input: inputPayload, payloadBytes }),
      id: id("dec"),
      at: nowIso()
    };
    const startedAt = fromUnixNano(entry.span.startTimeUnixNano);
    const endedAt = fromUnixNano(entry.span.endTimeUnixNano);
    decisions.push(decision);
    executions.push({
      id: id("tex"),
      toolCallId: String(entry.attributes["gen_ai.tool.call.id"] ?? entry.spanId),
      toolName,
      destination,
      inputHash: sha256(JSON.stringify(inputPayload)),
      payloadBytes,
      decision,
      output: decision.allowed ? { status: "imported", sourceSpanId: entry.spanId } : { status: "blocked", reason: decision.reason, destination },
      startedAt,
      endedAt
    });
    policySpans.push(createSpan({
      traceId,
      parentSpanId: entry.spanId,
      name: "traceryx.policy.evaluate.imported",
      kind: "policy",
      startedAt,
      endedAt,
      status: decision.allowed ? { code: "OK" } : { code: "ERROR", message: decision.reason },
      attributes: {
        "traceryx.tool.name": toolName,
        "traceryx.destination": destination,
        "traceryx.policy.action": decision.action,
        "traceryx.policy.allowed": decision.allowed,
        "traceryx.policy.version": input.policy.version,
        "traceryx.data_classes": decision.dataClasses
      }
    }));
  }

  const model = String(first.attributes["gen_ai.request.model"] ?? first.attributes["gen_ai.response.model"] ?? "otel-imported-model");
  return buildIngestedRun({
    session: input.session,
    policy: input.policy,
    traceId,
    prompt: "Imported from OTLP/JSON GenAI spans.",
    model,
    spans: [...importedSpans, ...policySpans],
    executions,
    decisions,
    createdAt: importedSpans.map((span) => span.startTime).sort()[0],
    completedAt: importedSpans.map((span) => span.endTime).sort().at(-1)
  });
}
