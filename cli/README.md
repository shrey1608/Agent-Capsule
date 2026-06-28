# Agent Capsule CLI

The CLI is the operator entrypoint for Agent Capsule. It initializes local configuration, runs instrumented agents, lists and exports safe trace metadata, checks policy, builds signed manifests, opens the local console with a signed evaluation URL, and creates customer verification bundles.

## Local Evaluation Quickstart

From the repository root:

```bash
bash scripts/preflight-local-review.sh
bash scripts/start-local-review.sh -- <real-agent-command>
```

The preflight checks local prerequisites and repository paths. The start command launches the console, captures a real agent run in an isolated `.agent-capsule/review-sessions/<session-id>/traces` store, starts the localhost bridge against that same store, and prints a signed review URL for the local console. Founder/customer review should start here. For your own agents, the console reviews the trace you record; it does not generate synthetic browser-run scenarios for arbitrary agent IDs. The bundled Claims Triage source-checkout command is a developer smoke test only and is not customer evidence.

For manual CLI usage:

```bash
source ci/python-env.sh
TRACE_DIR=".agent-capsule/review-sessions/manual/traces"
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli init
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli run --mode observe --trace-dir "$TRACE_DIR" -- \
  <real-agent-command>
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli trace list --trace-dir "$TRACE_DIR"
```

Start the console separately, then print a signed console URL:

```bash
cd agent-capsule-console
npm ci
npm run build
npm run start -- --port 3022
```

```bash
source ci/python-env.sh
PYTHONPATH="cli/src:local-api/src:$PYTHONPATH" python3 -m agent_capsule_cli view \
  --console-url http://127.0.0.1:3022 \
  --trace-dir "$TRACE_DIR" \
  --evaluation-company "Acme AI" \
  --no-open
```

Open the printed URL. It includes `bridge=<localhost-api>` and `jwt=<jwt>` query parameters. The JWT is short-lived and scoped to the local bridge; after load, the console stores it in session storage and removes it from the address bar. Rerun `capsule view` to issue a fresh URL. Use `npm run dev` only while developing console UI, not for founder/customer review.

Developer smoke test only:

```bash
bash scripts/start-source-checkout-example.sh
```

Do not use that bundled source-checkout command for founder/customer scoring or enterprise evidence.

## Core Commands

Initialize local configuration:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli init
```

Run an instrumented command:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli run --mode observe -- python3 agent.py
```

Run with Guard Mode enforcement:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli run \
  --mode guard \
  --policy agent-capsule.policy.yaml \
  -- python3 agent.py
```

By default, `capsule run` suppresses child process stdout and stderr so raw payloads printed by an agent are not relayed by the CLI. Use `--show-command-output` only when command output is trusted.

List safe trace metadata:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli trace list
```

Export a shareable safe trace:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli trace export \
  --safe <run-id> \
  --output safe-trace.json
```

Replay trace structure without decrypting payloads:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli trace replay \
  <run-id> \
  --mode structural \
  --output replay.json
```

Evaluate a trace against policy:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli policy check \
  --policy agent-capsule.policy.yaml \
  --trace-dir .agent-capsule/traces \
  --json
```

Run the pull-request privacy and release gate:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli ci check \
  --policy agent-capsule.policy.yaml \
  --trace-dir .agent-capsule/traces \
  --manifest .agent-capsule/manifests/capsule-manifest.json \
  --release \
  --annotation-format github \
  --json
```

Build a signed capsule manifest:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli build \
  --policy agent-capsule.policy.yaml \
  --output .agent-capsule/manifests/capsule-manifest.json \
  --agent-name claims-triage \
  --agent-version 0.1.0 \
  --dependency-lockfile requirements.txt \
  --sbom runtime=sbom.spdx.json \
  --aibom model_inventory=aibom.json \
  --slsa-provenance slsa-provenance.json \
  --slsa-level 1 \
  --required-secret MODEL_PROVIDER_API_KEY \
  --usage-meter claim_count:claim
```

SBOM, AIBOM, and SLSA inputs are stored as hash bindings in the manifest. They do not claim external SLSA/SBOM/AIBOM certification unless independent verifier evidence is separately attached to the enterprise trust record.

Create a customer verification bundle:

```bash
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli proof create \
  --customer acme-insurance \
  --mode confidential \
  --manifest .agent-capsule/manifests/capsule-manifest.json \
  --policy agent-capsule.policy.yaml \
  --trace-dir .agent-capsule/traces \
  --secret MODEL_PROVIDER_API_KEY \
  --output-dir .agent-capsule/proofs
```

`capsule proof create` requires a valid signed manifest, a policy matching the manifest policy hash, no undeclared high-risk egress in supplied traces, a supported runtime, verified attestation evidence, and all manifest-required secret names to be configured. The local default provider validates the workflow without claiming hosted confidential hardware.

## Safety Notes

- `trace list` reads safe metadata only.
- `trace export --safe` reads trace metadata and payload indexes only; it does not decrypt raw payload sidecars.
- `trace replay` defaults to structural metadata-only replay.
- `trace replay --mode approved_plaintext` fails unless `--approve-plaintext` is provided, and still does not export plaintext payload values.
- `view` starts a localhost-only API bridge by default, generates a signed console URL, and shuts the bridge down when the console ends the session unless `--keep-alive` is set.
- `view --enable-payload-reveal` is required before the local reveal endpoint can decrypt a payload, and reveal attempts are written to the local audit log.
- `manifest inspect`, `policy check`, `ci check`, and `proof create` print safe metadata only; they do not print payload plaintext or manifest signature values.
- `run --mode guard` fails closed when policy cannot load, blocks disallowed supported calls, and records safe policy decisions without printing raw payloads.

## Tests

```bash
PYTHONPATH="cli/src:local-api/src:policy-engine/src:sdk-python/src:$PYTHONPATH" python3 -m pytest cli/tests
```
