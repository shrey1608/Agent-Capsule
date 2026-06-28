# Agent Capsule Python SDK

Primary Python SDK for instrumenting AI agents with private-by-default trace metadata, encrypted local payload sidecars, policy checks, safe trace export, and replay comparison.

## Install From Source

From the repository root:

```bash
python3.11 --version  # or any Python 3.10+ interpreter
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ./policy-engine -e ./sdk-python -e ./local-api -e ./cli
python -c "import agent_capsule; print(agent_capsule.__all__)"
```

For this OSS evaluation release, the source install above is the supported install path. It keeps the SDK, CLI, policy engine, and local bridge on the same commit as the handoff packet.

## Customer-Review-Compatible Minimal Agent

The first useful review run must create at least one model or tool span, set a `Destination`, and produce non-empty observed data classes. In Python, classify payload fields with dataclass metadata or the SDK classifier helpers, then launch the script with `bash scripts/start-local-review.sh -- <real-agent-command>` from the agent application's working directory. The launcher preserves that directory for app-relative imports while using the Agent Capsule checkout for the console and bridge.

For production integration placement, one-shot service runners, framework adapter guidance, and policy patch workflow, see [../docs/real-agent-integration.md](../docs/real-agent-integration.md).

## Observe Mode

```python
from agent_capsule import Capsule, Destination

capsule = Capsule.init(mode="observe")

crm = Destination(
    id="crm_tool",
    type="external_api",
    domain="api.crm.example",
    provider="Example CRM",
)

def update_crm(payload):
    return {"updated": True}

update_crm = capsule.wrap_tool(
    update_crm,
    component_name="update-crm",
    destination=crm,
)

with capsule.run("invoice-review") as run:
    result = update_crm({"account_id": "acct_123", "email": "synthetic-contact-token"})
    run.record_output(result)
```

Observe mode records workflow structure, timings, payload sizes, content hashes, data classes, destinations, and wrapper decisions. Raw payload bodies are stored separately as encrypted local sidecars.

## Guard Mode

Guard Mode evaluates policy before supported model and tool wrapper calls:

```python
from agent_capsule import Capsule

def approve(request):
    # Request contains IDs, hashes, sizes, policy fields, and data classes, not plaintext payloads.
    return request["decision_action"] == "require_approval"

capsule = Capsule.init(
    mode="guard",
    policy="agent-capsule.policy.yaml",
    approval_handler=approve,
)
```

Guard Mode fails closed if the policy cannot load. Supported decisions include `allow`, `warn`, `redact`, `allow_fields`, `require_approval`, and `block`.

`Capsule` reads `AGENT_CAPSULE_TRACE_DIR`, so commands launched by `capsule run` or `scripts/start-local-review.sh` write the isolated review-session trace store automatically. Do not hard-code `trace_dir` in the primary founder/customer review path.

For a manual SDK-only run outside `capsule run`, set an explicit trace directory:

```python
capsule = Capsule.init(mode="observe", trace_dir=".agent-capsule/traces")
```

## Safe Trace Export

```python
from agent_capsule import export_safe_trace_from_store

safe_trace = export_safe_trace_from_store(capsule.trace_store, run.run_id)
```

Safe traces retain workflow structure, timing, component versions, errors, token counts, payload sizes, policy decisions, content hashes, and redaction markers without decrypting raw payload sidecars.

## Replay

```python
from agent_capsule import compare_trace_to_replay, replay_trace_from_store

replay = replay_trace_from_store(capsule.trace_store, run.run_id, mode="structural")
trace = capsule.trace_store.find_trace_by_run_id(run.run_id)
comparison = compare_trace_to_replay(trace, replay)
```

Approved local plaintext replay requires `approve_plaintext=True`. Replay artifacts do not include plaintext payload values by default.

## Tests

From the repository root:

```bash
PYTHONPATH=sdk-python/src python3 -m unittest discover -s sdk-python/tests
bash ci/check-phase2.sh
bash ci/check-phase3.sh
bash ci/check-phase6.sh
bash ci/check-phase7.sh
bash ci/check-phase10.sh
```
