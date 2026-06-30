import OpenAI from "openai";
import type {
  ChatCompletionMessageParam,
  ChatCompletionMessageFunctionToolCall,
  ChatCompletionMessageToolCall,
  ChatCompletionTool
} from "openai/resources/chat/completions";

import { id } from "@/lib/traceryx/crypto";
import { executeToolCall, type BoundaryContext } from "@/lib/traceryx/boundary";
import { createSpan, nowIso } from "@/lib/traceryx/spans";

const DEFAULT_OPENAI_MODEL = "gpt-5.5";

export function openAIModel() {
  return process.env.OPENAI_MODEL?.trim() || DEFAULT_OPENAI_MODEL;
}

function openAITools(context: BoundaryContext): ChatCompletionTool[] {
  return context.registry.list().map((registeredTool) => ({
    type: "function",
    function: {
      name: registeredTool.name,
      description: registeredTool.description,
      parameters: registeredTool.inputSchema
    }
  }));
}

function isFunctionToolCall(toolCall: ChatCompletionMessageToolCall): toolCall is ChatCompletionMessageFunctionToolCall {
  return toolCall.type === "function";
}

function parseToolArguments(toolCall: ChatCompletionMessageFunctionToolCall): unknown {
  const args = toolCall.function.arguments;
  if (!args.trim()) return {};
  try {
    return JSON.parse(args);
  } catch {
    return { rawArguments: args, parseError: "invalid_json" };
  }
}

export async function runOpenAILoop(prompt: string, context: BoundaryContext) {
  const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
  const model = openAIModel();
  const messages: ChatCompletionMessageParam[] = [
    {
      role: "system",
      content:
        "Use tools for customer, order, payment, and support actions. TracerYX executes, redacts, hashes, or blocks every tool result at the boundary; if a tool result is blocked, summarize containment and do not route around policy."
    },
    { role: "user", content: prompt }
  ];
  let finalText = "";

  for (let step = 0; step < 8; step += 1) {
    const startedAt = nowIso();
    const completion = await client.chat.completions.create({
      model,
      max_completion_tokens: 900,
      temperature: 0.2,
      messages,
      tools: openAITools(context),
      tool_choice: "auto",
      parallel_tool_calls: false
    });
    const choice = completion.choices[0];
    const message = choice?.message;

    context.spans.push(createSpan({
      traceId: context.traceId,
      parentSpanId: context.agentSpanId,
      name: "gen_ai.model.generate",
      kind: "model",
      startedAt,
      attributes: {
        "gen_ai.system": "openai",
        "gen_ai.request.model": model,
        "gen_ai.response.model": String(completion.model),
        "gen_ai.response.finish_reason": choice?.finish_reason ?? "unknown",
        "gen_ai.usage.input_tokens": completion.usage?.prompt_tokens ?? 0,
        "gen_ai.usage.output_tokens": completion.usage?.completion_tokens ?? 0,
        "gen_ai.usage.total_tokens": completion.usage?.total_tokens ?? 0,
        "traceryx.step": step
      }
    }));

    if (!message) break;
    if (message.content) finalText = message.content;

    const toolCalls = message.tool_calls?.filter(isFunctionToolCall) ?? [];
    messages.push({
      role: "assistant",
      content: message.content ?? null,
      tool_calls: toolCalls.length ? toolCalls : undefined
    });
    if (toolCalls.length === 0) break;

    for (const toolCall of toolCalls) {
      const execution = await executeToolCall({
        toolCallId: toolCall.id,
        toolName: toolCall.function.name,
        input: parseToolArguments(toolCall)
      }, context);
      messages.push({
        role: "tool",
        tool_call_id: toolCall.id,
        content: JSON.stringify(execution.output)
      });
    }
  }

  return finalText || "Run completed with TracerYX boundary decisions recorded.";
}

export async function runLocalLoop(scenarioId: string, context: BoundaryContext, calls: Array<{ toolName: string; input: unknown }>) {
  context.spans.push(createSpan({
    traceId: context.traceId,
    parentSpanId: context.agentSpanId,
    name: "gen_ai.model.local_planner",
    kind: "model",
    startedAt: nowIso(),
    attributes: {
      "gen_ai.system": "local-deterministic-loop",
      "gen_ai.request.model": "local-policy-verification",
      "traceryx.offline_fallback": true
    }
  }));
  const outputs = [];
  for (const call of calls) {
    outputs.push(await executeToolCall({ toolCallId: id("tc"), toolName: call.toolName, input: call.input }, context));
  }
  const blocked = outputs.filter((output) => !output.decision.allowed);
  return blocked.length ? `TracerYX blocked ${blocked.length} unsafe boundary action(s).` : "TracerYX allowed the run after redacting or hashing regulated data.";
}
