# Claims Triage Python Example

This is the primary executable Agent Capsule example. It is the same agent family used by the console's live test path for `claims-triage`.

The workflow records:

- Model-call wrapper metadata.
- Tool-call wrapper metadata.
- Dataclass field classification.
- Scenario-driven CRM egress, metadata-only, and approval-required paths.
- Encrypted payload sidecars and safe trace metadata.

Run from the repository root:

```bash
source ci/python-env.sh
python3 examples/claims-triage-python/claims_triage.py \
  --trace-dir /tmp/agent-capsule-claims-trace \
  --scenario-id sensitive-crm-egress
```

Expected output is a path to a trace metadata JSON file under `/tmp/agent-capsule-claims-trace/metadata/`. The trace contains IDs, timings, payload sizes, data classes, destinations, policy decisions, hashes, and redaction markers. It does not contain raw payload bodies.

Print safe run metadata as JSON:

```bash
source ci/python-env.sh
python3 examples/claims-triage-python/claims_triage.py \
  --trace-dir /tmp/agent-capsule-claims-trace \
  --scenario-id sensitive-crm-egress \
  --run-id run_claims_triage_real_agent_001 \
  --json
```

Available scenarios:

```text
sensitive-crm-egress
metadata-only-check
approval-required
```

Run with Guard Mode and a restrictive policy:

```bash
source ci/python-env.sh
AGENT_CAPSULE_MODE=guard \
AGENT_CAPSULE_POLICY=fixtures/policies/restrictive-policy.json \
python3 examples/claims-triage-python/claims_triage.py --trace-dir /tmp/agent-capsule-guard-trace
```

The restrictive Guard Mode command is expected to fail closed before the blocked egress call, while still writing safe trace metadata.

Build a signed capsule manifest:

```bash
source ci/python-env.sh
PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli build \
  --policy fixtures/policies/crm-policy.json \
  --output .agent-capsule/manifests/claims-triage-manifest.json \
  --prompt-template claim_classification=examples/claims-triage-python/claim-classification.prompt \
  --tool-schema crm.upsert_account:1.0.0:examples/claims-triage-python/crm-tool.schema.json \
  --model-provider "Example Model" \
  --model example-large \
  --required-secret MODEL_PROVIDER_API_KEY \
  --required-secret CRM_API_KEY \
  --usage-meter claim_count:claim \
  --usage-meter model_tokens:token
```

The manifest stores hashes for prompts and schemas, not prompt plaintext.
