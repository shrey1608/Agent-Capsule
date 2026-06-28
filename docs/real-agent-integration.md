# Real Agent Integration Playbook

Use this playbook when a founder, customer engineer, or enterprise reviewer wants to evaluate an existing agent application. The goal is one reviewable command that runs a real workflow once, records Agent Capsule model/tool spans, and exits. Do not use the bundled source-checkout example for customer evidence.

## Integration Contract

A valid customer review command must:

- Initialize the Agent Capsule SDK before the first model, tool, retrieval, database, or external-network call.
- Wrap at least one real `model_call` or `tool_call`.
- Set a `Destination` for every wrapped model/tool/retrieval/HTTP egress that can receive customer data.
- Produce non-empty observed data classes through explicit annotations, `classified_field(...)`, `classified(...)`, struct tags, annotations, or serde JSON field names.
- Run once and exit. Long-running servers, queues, notebooks, and workers need a small runner that invokes one workflow and then returns.
- Let `scripts/start-local-review.sh` provide `AGENT_CAPSULE_TRACE_DIR`; do not hard-code the primary customer trace directory.

If any of those are missing, the launcher should not print a private local review link.

## Where To Wrap

| Agent surface | Wrap here | Expected span | Required destination |
| --- | --- | --- | --- |
| OpenAI, Anthropic, local model, or hosted model SDK call | The narrow function that sends the prompt/messages and receives the model response | `model_call` | Model provider or internal model endpoint |
| Tool function, plugin, MCP server call, or business action | The function that sends data to the tool boundary | `tool_call` | Tool, service, or external API |
| Retrieval or RAG lookup | The retriever/search function that sends query/context to an index or vector store | `retrieval_call` or `tool_call` | Vector store, search service, or database |
| HTTP client egress | The wrapper around the request method or service client | `tool_call` or `network_egress` | External service domain |
| Database write or CRM update | The repository/client method that sends customer records | `database_call` or `tool_call` | Database or CRM destination |
| Human approval gate | The function that pauses or records approval before egress | `approval` or policy decision metadata | Approval system or internal reviewer boundary |

Wrap as close as possible to the egress boundary. Do not wrap only a top-level workflow if the model/tool calls inside it are uninstrumented.

## Python Recipe

```python
from agent_capsule import Capsule, Destination, classified_field

capsule = Capsule.init(mode="observe", agent_name="invoice-agent", agent_version="0.1.0")

model_destination = Destination(
    id="primary_model",
    type="model_provider",
    domain="api.openai.com",
    provider="OpenAI",
    risk="high",
)

crm_destination = Destination(
    id="crm",
    type="external_tool",
    domain="api.crm.example",
    provider="Example CRM",
    risk="high",
)

def call_model(messages):
    return {"decision": "review_required"}

def update_crm(payload):
    return {"ok": True}

model = capsule.wrap_model_client(call_model, "model.complete", model_destination)
crm_tool = capsule.wrap_tool(update_crm, "crm.upsert_account", crm_destination)

with capsule.run("founder-review") as run:
    model_result = model([
        {
            "role": "user",
            "content": classified_field("Review account acct_123", ["prompt_content", "account_id"]),
        }
    ])
    result = crm_tool({
        "account_id": classified_field("acct_123", ["account_id"]),
        "email": classified_field("reviewer@example.invalid", ["email"]),
        "notes": classified_field("Needs approval", ["account_notes"]),
        "decision": model_result["decision"],
    })
    run.record_output(result)
```

Run it from the application checkout:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
cd "$HOME/src/company-agent"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- python review_runner.py
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python review_runner.py
```

## TypeScript Recipe

```ts
import { Capsule, classified } from "@agent-capsule/sdk-typescript";

const policy = {
  version: 1,
  agent: { name: "invoice-agent", owner: "platform-team" },
  destinations: {},
  defaults: {
    undeclared_high_risk_egress: "warn",
    undeclared_destination: "warn",
    secrets: "block"
  }
} as const;

const capsule = new Capsule({ mode: "observe", policy, agentName: "invoice-agent" });

const model = capsule.wrapModel("model.complete", {
  id: "primary_model",
  type: "model_provider",
  domain: "api.anthropic.com",
  provider: "Anthropic",
  risk: "high"
}, async (messages) => ({ decision: "review_required" }));

const crmTool = capsule.wrapTool("crm.upsert_account", {
  id: "crm",
  type: "external_tool",
  domain: "api.crm.example",
  provider: "Example CRM",
  risk: "high"
}, async (payload) => ({ ok: true }));

await capsule.run("founder-review", async () => {
  const modelResult = await model([
    { role: "user", content: classified("Review account acct_123", ["prompt_content", "account_id"]) }
  ]);
  await crmTool({
    account_id: classified("acct_123", ["account_id"]),
    email: classified("reviewer@example.invalid", ["email"]),
    notes: classified("Needs approval", ["account_notes"]),
    decision: modelResult.decision
  });
});
```

Run it from the Node app checkout:

```bash
export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
cd "$HOME/src/company-agent"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- npm run agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent
```

`customer-pilot-doctor.sh` is the public founder/customer readiness command. It runs the lower-level preflight helper, validates the executable and app-relative command shape, and writes a customer pilot doctor receipt before the launcher reruns the same gate.

## Framework Adapters

Use the same wrapper placement even when an agent framework hides the model/tool call:

- LangChain or LangGraph: wrap the LLM client call and each tool function registered with the agent. For graph workflows, create the Agent Capsule run around the graph invocation.
- LlamaIndex or retrieval-heavy agents: wrap retriever/query-engine calls with a retrieval or tool destination for the vector store or search service.
- OpenAI Agents SDK, CrewAI, or custom orchestrators: wrap the model provider client and tool functions rather than only the orchestrator.
- Vercel AI SDK or server actions: wrap the provider call and external tool/server action boundary; run a one-shot script instead of a dev server for review.
- MCP or gateway integrations: wrap the client call that sends data to the MCP server or gateway, then bind the generated gateway claim in the customer evidence.

The reviewer should see safe spans for the actual model/tool/retrieval boundaries, not just a generic workflow span.

## One-Shot Runner Pattern

Service agents usually start as servers or workers. Create a small runner that imports the production workflow and calls one scenario:

```bash
python review_runner.py
node dist/review-runner.js
go run ./cmd/review-runner
java -cp build/classes com.company.ReviewRunner
cargo run --bin review-runner
```

The runner should load normal app configuration, execute the production workflow once with customer-safe test inputs, flush the Agent Capsule run, and exit with a non-zero code on application failure.

## Apply The Policy Patch

The console and local bridge generate a hash-verified policy patch next to the active review session. Before claiming customer release readiness:

1. Inspect the proposed policy patch path shown in the Evidence screen.
2. Apply the destination controls to the committed `agent-capsule.policy.yaml`.
3. Run the generated CI command from the Evidence screen.
4. Commit the policy update in the agent repository.
5. Rerun `scripts/start-local-review.sh -- npm run agent`, replacing only the command after `--` when the app uses another real one-shot runner, and regenerate the customer evidence.

Pilot evidence can be useful before the policy is committed, but enterprise release evidence should include the committed policy hash, signed manifest/build proof, and CI result.

## Diagnose Missing Private Review Links

If no private review link is printed, inspect the latest trace:

```bash
TRACE_DIR="$(find "$HOME/src/company-agent/.agent-capsule/review-sessions" -maxdepth 2 -type d -name traces | sort | tail -n 1)"
PYTHONPATH="$AGENT_CAPSULE_CHECKOUT/cli/src:$PYTHONPATH" \
  python3 -m agent_capsule_cli trace list --trace-dir "$TRACE_DIR"
```

Fix the first missing invariant:

- No trace: the command did not initialize the SDK or exited before `capsule.run(...)`.
- Only workflow spans: wrap the model/tool/retrieval/HTTP boundary.
- No destination: add a `Destination` with id, type, domain, provider, and risk.
- Empty data classes: annotate payload fields explicitly.
- Long-running command: create a one-shot runner.
- Source-checkout marker blocked: rename the review runner path or command so it does not look like an internal smoke-test, fixture, or bundled example runner.

## Enterprise Baseline

Agent Capsule evidence should map to the same enterprise questions raised by AgentTrust-style manifest, TRACE, cMCP, integration, and conformance workflows: what ran, what data classes moved, where they went, which policy controlled them, which artifacts prove it, and what remains unclaimed. This playbook only covers real-agent instrumentation. External TRACE, cMCP, hardware, SLSA, SBOM/AIBOM/CBOM, and transparency claims still require independent verifier evidence attached and hash-bound into the enterprise trust record.
