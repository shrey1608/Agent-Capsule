# Examples

Examples are runnable Agent Capsule workflows for developer validation only. They are useful for checking a source checkout and CI wiring, but they are not founder/customer evidence.

## Claims Triage Python

`claims-triage-python/` is the bundled source-checkout validation workflow used by the CLI, local API bridge, console, and CI checks. It records a Python agent run with model and tool wrappers, writes encrypted payload sidecars locally, and emits safe trace metadata for policy review. Do not send this path to founders or customer reviewers.

Run it directly:

```bash
source ci/python-env.sh
python3 examples/claims-triage-python/claims_triage.py \
  --trace-dir /tmp/agent-capsule-claims-trace \
  --scenario-id sensitive-crm-egress
```

Or run the source-checkout validation console:

```bash
bash scripts/start-source-checkout-example.sh
```

This is a developer validation path for the repository checkout. It is not founder/customer evidence. For a real evaluation, instrument your own agent and run `bash scripts/start-local-review.sh -- <your-agent-command>`.
