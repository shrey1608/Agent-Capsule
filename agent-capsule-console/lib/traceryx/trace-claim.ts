import type { EvidencePacketBody, RuntimeRun, TraceTrustRecord } from "@/lib/traceryx/types";

function uniqueValues<T>(values: T[]) {
  return [...new Set(values)];
}

function runtimeEnvironment(run: RuntimeRun): TraceTrustRecord["runtime"]["environment"] {
  if (run.source === "local-ci") return "local-ci";
  if (run.executionMode === "otel-ingest") return "in-vpc-sidecar";
  return "hosted-viewer";
}

export function buildTraceTrustRecord(input: {
  run: RuntimeRun;
  prevPacketHash: string | null;
  keyId: string;
  limitations: string[];
}): TraceTrustRecord {
  const { run, prevPacketHash, keyId, limitations } = input;
  const dataClasses = uniqueValues(run.policyDecisions.flatMap((decision) => decision.dataClasses));
  const controlPassCount = run.controls.filter((control) => control.status === "pass").length;
  const controlFailCount = run.controls.filter((control) => control.status === "fail").length;

  return {
    schema: "trace.trust_record.v0",
    eat_profile: "https://agentrust.io/profiles/trace/trust-record/v0",
    subject: {
      id: run.id,
      trace_id: run.traceId,
      run_id: run.id,
      agent_name: run.agentName,
      created_at: run.createdAt,
      completed_at: run.completedAt,
      status: run.status
    },
    model: {
      provider: run.source === "openai-chatgpt" ? "openai" : run.source,
      name: run.model
    },
    runtime: {
      execution_mode: run.executionMode,
      source: run.source,
      environment: runtimeEnvironment(run),
      span_count: run.spans.length,
      tool_call_count: run.toolExecutions.length,
      otel_exported: run.spans.length > 0
    },
    policy: {
      version: run.policyVersion,
      decisions: run.policyDecisions.map((decision) => ({
        id: decision.id,
        tool: decision.toolName,
        destination: decision.destination,
        action: decision.action,
        allowed: decision.allowed,
        data_class: decision.dataClasses,
        reason: decision.reason,
        at: decision.at
      }))
    },
    data_class: dataClasses.map((dataClass) => ({
      name: dataClass,
      decisions: run.policyDecisions
        .filter((decision) => decision.dataClasses.includes(dataClass))
        .map((decision) => ({
          decision_id: decision.id,
          destination: decision.destination,
          disposition: decision.action,
          allowed: decision.allowed
        }))
    })),
    tool_transcript: run.toolExecutions.map((execution) => ({
      id: execution.id,
      tool_call_id: execution.toolCallId,
      tool_name: execution.toolName,
      destination: execution.destination,
      input_hash: execution.inputHash,
      payload_bytes: execution.payloadBytes,
      decision_id: execution.decision.id,
      started_at: execution.startedAt,
      ended_at: execution.endedAt
    })),
    build_provenance: {
      generator: "traceryx",
      packet_schema: "traceryx.evidence.v2",
      previous_packet_hash: prevPacketHash,
      generated_at: new Date().toISOString()
    },
    appraisal: {
      verdict: controlFailCount === 0 && run.status !== "failed" ? "pass" : "fail",
      control_pass_count: controlPassCount,
      control_fail_count: controlFailCount,
      controls: run.controls.map((control) => ({
        framework: control.framework,
        control: control.control,
        status: control.status,
        evidence_pointer: control.evidencePointer
      })),
      limitations
    },
    transparency: {
      public_verify_path: "__PUBLIC_VERIFY_PATH_FILLED_BY_PACKET_ENVELOPE__",
      offline_verifier_path: "/traceryx-offline-verifier.html",
      packet_spec_path: "/docs/TRACERYX_PACKET_SPEC.md",
      threat_model_path: "/docs/TRACERYX_THREAT_MODEL.md",
      tamper_evident_not_tamper_proof: true
    },
    cnf: {
      kid: keyId,
      alg: "Ed25519"
    }
  };
}

export function withTraceEnvelopePaths(packetId: string, traceClaim: TraceTrustRecord): EvidencePacketBody["traceClaim"] {
  return {
    ...traceClaim,
    transparency: {
      ...traceClaim.transparency,
      public_verify_path: `/runtime/verify/${packetId}`
    }
  };
}
