import { id } from "@/lib/traceryx/crypto";
import type { OTelSpan } from "@/lib/traceryx/types";

export function nowIso() {
  return new Date().toISOString();
}

export function createSpan(options: {
  traceId: string;
  parentSpanId?: string;
  name: string;
  kind: OTelSpan["kind"];
  startedAt: string;
  endedAt?: string;
  status?: OTelSpan["status"];
  attributes?: OTelSpan["attributes"];
}): OTelSpan {
  return {
    traceId: options.traceId,
    spanId: id("span"),
    parentSpanId: options.parentSpanId,
    name: options.name,
    kind: options.kind,
    startTime: options.startedAt,
    endTime: options.endedAt ?? nowIso(),
    status: options.status ?? { code: "OK" },
    attributes: options.attributes ?? {}
  };
}
