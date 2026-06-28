# TypeScript SDK

Purpose: TypeScript and JavaScript instrumentation for Node.js agent services.

Status: supported source SDK for local evaluation. APIs are available for founder/customer testing and conformance checks from this checkout.

Tooling:

- Node.js 20.9+
- npm
- TypeScript
- Node test runner
- Zod

Implemented features:

- Async context propagation
- Model and tool wrappers
- Zod-based field annotations
- Local encrypted trace-store metadata and payload sidecars
- Shared schema and Python bridge conformance tests

## First Wrapper

This example is shaped for `start-local-review.sh`: it creates a wrapped tool span, sets a `Destination`, and uses `classified(...)` so the local review validator sees non-empty observed data classes.

For production integration placement, one-shot service runners, framework adapter guidance, and policy patch workflow, see [../docs/real-agent-integration.md](../docs/real-agent-integration.md).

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

const billingDestination = {
  id: "billing_system",
  type: "external_tool",
  domain: "billing.example.com",
  provider: "Billing",
  risk: "high" as const
};

const capsule = new Capsule({
  mode: "observe",
  policy,
  agentName: "invoice-agent"
});

const tool = capsule.wrapTool("billing.update_invoice", billingDestination, async (payload) => {
  return { ok: true };
});

await capsule.run("invoice-review", async () => {
  await tool({
    account_id: classified("acct_123", ["account_id"]),
    email: classified("reviewer@example.invalid", ["email"])
  });
});

const trace = capsule.trace();
```

`Capsule` also reads `AGENT_CAPSULE_TRACE_DIR`, so commands launched by `capsule run` or `scripts/start-local-review.sh` write the local trace store automatically. You can set `traceDir` explicitly for manual runs:

```ts
const capsule = new Capsule({
  mode: "observe",
  policy,
  agentName: "invoice-agent",
  traceDir: ".agent-capsule/traces"
});
```

## Use From This Checkout

For this OSS evaluation release, point the evaluator app at this source checkout:

```json
{
  "dependencies": {
    "@agent-capsule/sdk-typescript": "file:../Agent-Capsule/sdk-typescript"
  }
}
```

Then install and run the real Node agent through the review wrapper:

```bash
npm install
bash ../Agent-Capsule/scripts/start-local-review.sh -- npm run agent
```

Run that command from the Node app directory. The launcher preserves the caller working directory for `npm run agent` while it uses the Agent Capsule checkout for the local console and bridge.

The trace store uses the same layout as the Python SDK:

- `metadata/<trace_id>.json` for safe trace metadata.
- `payload-index/<trace_id>.json` for payload hashes and sidecar paths.
- `payloads/<trace_id>/*.enc` for Fernet-encrypted local payload sidecars.
- `keys/local.key` for the local Fernet key when `AGENT_CAPSULE_TRACE_KEY` is not supplied.

That makes a Node agent usable with the local console/evidence path:

```bash
cd "$APP_ROOT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- node dist/agent.js
```

Boundary: TypeScript is a supported source SDK for local evaluation. It supports the local trace store, safe evidence export, and explicit local reveal through the Python bridge. Python remains the most complete SDK for replay and package-release workflows.

## Run Tests

```bash
npm ci
npm run typecheck
npm test
```

The SDK mirrors the shared policy-decision fixture in `fixtures/conformance/policy-decisions.json` and emits safe trace metadata without raw payload values.
