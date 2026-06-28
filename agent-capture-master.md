# Agent Capsule Operator Guide

Audience: founders, developers, security reviewers, and customer-facing engineers.

## What Agent Capsule Does

Agent Capsule records safe metadata from real AI agent runs, keeps sensitive payload material encrypted locally, evaluates data movement policy, and produces customer-review evidence.

Use it when a customer asks:

- Which model or tool destinations did the agent call?
- What data classes moved through the workflow?
- Which policy controls applied before release?
- Can the vendor prove behavior without sending us private logs?

## Fast Local Evaluation

From the repository root:

```bash
bash scripts/start-local-evaluation.sh
```

Open the signed URL printed by the script. The URL contains:

- `bridge`: localhost API bridge URL.
- `token`: signed JWT scoped to the local bridge.

The terminal process owns the console and bridge. Stop both with `Ctrl-C`.

## What To Review In The Console

1. Runtime connection state.
2. Claims Triage Evaluation Workspace.
3. Latest run ID and trace ID.
4. Scenario suite status.
5. Data-flow findings and destinations.
6. Policy action and release gate.
7. Evidence package and verification state.

## Artifacts

Agent Capsule writes local artifacts under `.agent-capsule/`:

- `traces/metadata/`: safe trace metadata.
- `traces/payloads/`: encrypted payload sidecars.
- `evidence/`: generated evidence packages and hash sidecars.
- `proofs/`: customer verification bundles.

## Safety Rules

- Do not paste signed console URLs into public channels.
- Do not start the bridge with payload reveal unless local inspection is required.
- Do not claim that Agent Capsule proves broad AI safety.
- Do not mark a package customer-ready without policy commit and CI evidence.

## Manual Commands

```bash
source ci/python-env.sh
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli run --mode observe -- \
  python3 examples/claims-triage-python/claims_triage.py
PYTHONPATH="cli/src:local-api/src:$PYTHONPATH" python3 -m agent_capsule_cli view \
  --console-url http://127.0.0.1:3022 \
  --evaluation-company "Customer Evaluation" \
  --keep-alive \
  --no-open
```

## Verification

Run:

```bash
bash ci/check-phase14.sh
```

That gate exercises the SDK, CLI, policy engine, local API bridge, console, conformance fixtures, and customer verification bundle path.
