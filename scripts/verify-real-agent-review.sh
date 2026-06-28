#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
evaluation_company="${AGENT_CAPSULE_EVALUATION_COMPANY:-Headless Readiness Check}"
caller_cwd="$(pwd -P)"
agent_workdir="${AGENT_CAPSULE_AGENT_WORKDIR:-$caller_cwd}"
run_dir="$repo_root/.agent-capsule/run"
mkdir -p "$run_dir"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/verify-real-agent-review.sh -- <real-agent-command>
  AGENT_CAPSULE_MANIFEST=.agent-capsule/manifests/capsule-manifest.json bash scripts/verify-real-agent-review.sh -- <real-agent-command>

Runs a real local agent command into an isolated trace store, starts the
localhost API bridge without opening the browser, generates a customer-safe
evidence package and customer report, then fails if the artifacts do not prove
real Agent Capsule instrumentation.

This command is for pre-handoff readiness checks. It rejects the bundled
Claims Triage example so founder/customer review does not accidentally score a
source-checkout validation run.
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
  --example|--claims-triage-example)
    echo "verify-real-agent-review.sh requires a real agent command; do not use --example." >&2
    usage >&2
    exit 2
    ;;
  --)
    shift
    ;;
esac

agent_command=("$@")
if [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing agent command." >&2
  usage >&2
  exit 2
fi
agent_command_entrypoint="$(printf '%q ' "${agent_command[@]}")"
agent_command_entrypoint="${agent_command_entrypoint% }"

for part in "${agent_command[@]}"; do
  if [[ "$part" == *"examples/claims-triage-python"* ]]; then
    echo "The bundled Claims Triage example is not allowed in a real-agent readiness check." >&2
    exit 2
  fi
done

terminate_tree() {
  local root_pid="$1"
  local child_pid

  if [[ -z "$root_pid" ]]; then
    return 0
  fi

  while read -r child_pid; do
    if [[ -n "$child_pid" ]]; then
      terminate_tree "$child_pid"
    fi
  done < <(pgrep -P "$root_pid" 2>/dev/null || true)

  kill "$root_pid" >/dev/null 2>&1 || true
}

cleanup() {
  if [[ -n "${bridge_pid:-}" ]]; then
    terminate_tree "$bridge_pid"
  fi
}

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

snapshot_traces() {
  "$python_bin" -m agent_capsule_cli trace list --json --trace-dir "$review_trace_dir"
}

select_new_run_id() {
  "$python_bin" - "$before_trace_snapshot" "$after_trace_snapshot" <<'PY'
import json
import sys
from pathlib import Path

before = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
after = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
before_ids = {item.get("trace_id") for item in before.get("traces", [])}
usable = [
    item
    for item in after.get("traces", [])
    if item.get("trace_id") not in before_ids and int(item.get("span_count") or 0) > 0
]
if not usable:
    raise SystemExit("no new trace with spans found")
latest = sorted(usable, key=lambda item: item.get("created_at", ""), reverse=True)[0]
print(latest["run_id"])
PY
}

wait_for_bridge() {
  for _ in {1..40}; do
    if [[ -s "$bridge_json" ]]; then
      "$python_bin" - "$bridge_json" <<'PY' >/dev/null 2>&1 && return 0
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert payload.get("ok") is True
assert payload.get("port")
PY
    fi
    sleep 0.25
  done
  echo "Local API bridge did not become ready. See $bridge_log" >&2
  exit 1
}

request_json() {
  local method="$1"
  local path="$2"
  local output_path="$3"
  local body_path="${4:-}"
  local args=(
    curl
    -fsS
    -X "$method"
    "$bridge_url$path"
    -H "Authorization: Bearer $evaluation_token"
    -H "Content-Type: application/json"
    -o "$output_path"
  )
  if [[ -n "$body_path" ]]; then
    args+=(--data @"$body_path")
  fi
  "${args[@]}"
}

trap cleanup EXIT INT TERM

require_command "$python_bin"
require_command curl

if [[ ! -d "$agent_workdir" ]]; then
  echo "Agent command working directory does not exist: $agent_workdir" >&2
  exit 2
fi

manifest_args=()
if [[ -n "${AGENT_CAPSULE_MANIFEST:-}" ]]; then
  manifest_args=(--manifest "$AGENT_CAPSULE_MANIFEST")
fi
policy_path="${AGENT_CAPSULE_POLICY:-$repo_root/agent-capsule.policy.yaml}"
policy_commit_verified="${AGENT_CAPSULE_POLICY_COMMIT_VERIFIED:-0}"
external_assurance_args=()
if [[ -n "${AGENT_CAPSULE_EXTERNAL_ASSURANCE:-}" ]]; then
  external_assurance_args=(--external-assurance-evidence "$AGENT_CAPSULE_EXTERNAL_ASSURANCE")
fi

review_session_id="$(
  "$python_bin" - <<'PY'
from datetime import datetime, timezone
import secrets

print("%s-%s" % (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), secrets.token_hex(3)))
PY
)"
review_root="${AGENT_CAPSULE_REVIEW_ROOT:-$repo_root/.agent-capsule/review-sessions}"
review_session_dir="${AGENT_CAPSULE_REVIEW_SESSION_DIR:-$review_root/$review_session_id}"
review_trace_dir="${AGENT_CAPSULE_REVIEW_TRACE_DIR:-$review_session_dir/traces}"
mkdir -p "$review_trace_dir"

before_trace_snapshot="$run_dir/verify-before-${review_session_id}.json"
after_trace_snapshot="$run_dir/verify-after-${review_session_id}.json"
bridge_json="$run_dir/verify-bridge-${review_session_id}.json"
bridge_log="$run_dir/verify-bridge-${review_session_id}.log"
runs_json="$run_dir/verify-runs-${review_session_id}.json"
evidence_request="$run_dir/verify-evidence-request-${review_session_id}.json"
evidence_json="$run_dir/verify-evidence-${review_session_id}.json"
verify_json="$run_dir/verify-package-${review_session_id}.json"
report_json="$run_dir/verify-report-${review_session_id}.json"
trust_record_json="$run_dir/verify-trust-record-${review_session_id}.json"
summary_json="${AGENT_CAPSULE_VERIFY_SUMMARY:-$run_dir/verify-summary-${review_session_id}.json}"

cd "$repo_root"
source ci/python-env.sh
export PYTHONPATH="$repo_root/cli/src:$repo_root/local-api/src:$repo_root/sdk-python/src:$repo_root/policy-engine/src:${PYTHONPATH:-}"

echo "Recording a real Agent Capsule run..."
echo "Agent command working directory: $agent_workdir"
snapshot_traces >"$before_trace_snapshot"
(
  cd "$agent_workdir"
  "$python_bin" -m agent_capsule_cli run --mode observe --trace-dir "$review_trace_dir" -- "${agent_command[@]}"
)
snapshot_traces >"$after_trace_snapshot"
"$python_bin" "$repo_root/scripts/validate-local-review-trace.py" \
  "$before_trace_snapshot" \
  "$after_trace_snapshot" \
  "$review_trace_dir" \
  --tag-real-agent "$agent_command_entrypoint"
run_id="$(select_new_run_id)"

session_token="$("$python_bin" - <<'PY'
import secrets

print(secrets.token_urlsafe(24))
PY
)"

echo "Starting local API bridge for headless evidence verification..."
rm -f "$bridge_json" "$bridge_log"
"$python_bin" -m agent_capsule_local_api \
  --trace-dir "$review_trace_dir" \
  --policy "$policy_path" \
  ${manifest_args[@]+"${manifest_args[@]}"} \
  ${external_assurance_args[@]+"${external_assurance_args[@]}"} \
  --host 127.0.0.1 \
  --port 0 \
  --session-token="$session_token" \
  --jwt-secret="$session_token" \
  >"$bridge_json" 2>"$bridge_log" &
bridge_pid=$!
wait_for_bridge
bridge_url="$(
  "$python_bin" - "$bridge_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print("http://%s:%s" % (payload["host"], payload["port"]))
PY
)"
evaluation_token="$(
  "$python_bin" - "$bridge_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(payload["evaluation_token"])
PY
)"

"$python_bin" - "$evidence_request" "$policy_commit_verified" <<'PY'
import json
import sys
from pathlib import Path

policy_commit_verified = str(sys.argv[2]).lower() in {"1", "true", "yes", "verified"}
body = {
    "policy_response": {
        "action": "redact",
        "title": "Redact fields",
        "outcome": "Sensitive fields are redacted before egress.",
        "ci_status": "CI gate validates safe policy evidence before customer release.",
    },
    "coverage": {
        "scope": "single_run",
        "reviewer": "verify-real-agent-review.sh",
        "notes": "Headless readiness check for a real instrumented local agent command.",
    },
    "policy_commit_verified": policy_commit_verified,
}
Path(sys.argv[1]).write_text(json.dumps(body, indent=2, sort_keys=True), encoding="utf-8")
PY

request_json GET "/runs" "$runs_json"
request_json POST "/runs/$run_id/evidence-package" "$evidence_json" "$evidence_request"
package_id="$(
  "$python_bin" - "$evidence_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(payload["package_id"])
PY
)"
request_json GET "/evidence-packages/$package_id/verify" "$verify_json"
request_json GET "/evidence-packages/$package_id/customer-report" "$report_json"

"$python_bin" scripts/create-enterprise-trust-record.py \
  --repo-root "$repo_root" \
  --evidence-package "$evidence_json" \
  --customer-report "$report_json" \
  ${external_assurance_args[@]+"${external_assurance_args[@]}"} \
  --signing-secret "$session_token" \
  --key-id "headless-readiness-${review_session_id}" \
  --json >"$trust_record_json"

trust_record_path="$(
  "$python_bin" - "$trust_record_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(payload["trust_record"]["path"])
PY
)"

"$python_bin" scripts/create-enterprise-trust-record.py \
  --verify "$trust_record_path" \
  --signing-secret "$session_token" \
  --json >/dev/null

"$python_bin" scripts/trust-record-conformance.py \
  "$trust_record_path" \
  --signing-secret "$session_token" \
  --json >/dev/null

"$python_bin" - "$run_id" "$runs_json" "$evidence_json" "$verify_json" "$report_json" "$trust_record_json" "$summary_json" "$review_session_id" "$review_session_dir" "$review_trace_dir" "$agent_command_entrypoint" <<'PY'
import json
import sys
from pathlib import Path

run_id = sys.argv[1]
runs = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
evidence = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
verification = json.loads(Path(sys.argv[4]).read_text(encoding="utf-8"))
report = json.loads(Path(sys.argv[5]).read_text(encoding="utf-8"))
trust = json.loads(Path(sys.argv[6]).read_text(encoding="utf-8"))
summary_path = Path(sys.argv[7])
review_session_id = sys.argv[8]
review_session_dir = sys.argv[9]
review_trace_dir = sys.argv[10]
agent_command = sys.argv[11]
problems = []

if not runs.get("ok"):
    problems.append("/runs did not return ok=true")
if run_id not in {item.get("run_id") for item in runs.get("runs", [])}:
    problems.append("captured run was not visible through the local API bridge")

ci_gate = evidence.get("ci_gate") or {}
agent = evidence.get("agent_under_test") or {}
policy_patch = evidence.get("policy_patch") or {}
policy_patch_artifact = policy_patch.get("artifact") or {}
if not ci_gate.get("real_agent_execution"):
    problems.append("evidence package does not prove real_agent_execution")
if ci_gate.get("requires_real_agent_run"):
    problems.append("evidence package still requires a real agent run")
if agent.get("execution_mode") != "real_agent":
    problems.append("agent_under_test.execution_mode is not real_agent")
if agent.get("evaluation_path") != "customer_real_agent":
    problems.append("agent_under_test.evaluation_path is not customer_real_agent")
instrumentation = agent.get("instrumentation") or []
if not any("model" in item or "tool" in item for item in instrumentation):
    problems.append("agent_under_test instrumentation does not include a model/tool span")
if not agent.get("entrypoint") or agent.get("entrypoint") == "unknown":
    problems.append("agent_under_test entrypoint command is missing")
if not (evidence.get("artifact") or {}).get("sha256"):
    problems.append("evidence artifact is missing a SHA-256 hash")
if verification.get("verification_status") != "verified":
    problems.append("evidence package hash verification did not pass")
if not policy_patch_artifact.get("sha256"):
    problems.append("policy patch artifact is missing a SHA-256 hash")
if policy_patch_artifact.get("verification_status") != "verified":
    problems.append("policy patch artifact hash verification did not pass")
if not (policy_patch_artifact.get("relative_path") or ci_gate.get("policy_patch_path")):
    problems.append("policy patch artifact path is missing")
if not ci_gate.get("ci_command"):
    problems.append("CI command is missing from the evidence package")

headline = ((report.get("customer_summary") or {}).get("headline") or "")
if "Non-production" in headline or "non-production" in headline:
    problems.append("customer report contains non-production wording")
if (report.get("privacy_summary") or {}).get("plaintext_payloads_included") is not False:
    problems.append("customer report does not explicitly exclude plaintext payloads")
if not ((report.get("artifact") or {}).get("sha256")):
    problems.append("customer report artifact is missing a SHA-256 hash")
report_policy_patch = report.get("policy_patch") or {}
report_policy_artifact = report_policy_patch.get("artifact") or {}
if not report_policy_artifact.get("sha256"):
    problems.append("customer report is missing the policy patch SHA-256")
if not (report.get("ci_gate") or {}).get("ci_command"):
    problems.append("customer report is missing the CI command")

trust_record = trust.get("trust_record") or {}
trace_claim = trust.get("trace_claim") or {}
gateway_claim = trust.get("gateway_claim") or {}
trust_verification = trust.get("verification") or {}
trust_subject = trust.get("subject") or {}
if not trust_record.get("sha256"):
    problems.append("enterprise trust record is missing a SHA-256 hash")
if trust_verification.get("verification_status") != "verified":
    problems.append("enterprise trust record signature verification did not pass")
if trust_subject.get("execution_mode") != "real_agent":
    problems.append("enterprise trust record does not bind real_agent execution")
if trust.get("package_id") != evidence.get("package_id"):
    problems.append("enterprise trust record package_id does not match the evidence package")
if not trace_claim.get("sha256"):
    problems.append("TRACE claim artifact is missing a SHA-256 hash")
if not trace_claim.get("relative_path", "").endswith(".trace-claim.jwt"):
    problems.append("TRACE claim artifact path is missing or has the wrong extension")
if not gateway_claim.get("sha256"):
    problems.append("Gateway claim artifact is missing a SHA-256 hash")
if not gateway_claim.get("relative_path", "").endswith(".gateway-claim.jwt"):
    problems.append("Gateway claim artifact path is missing or has the wrong extension")

if problems:
    print("Real-agent readiness check failed:", file=sys.stderr)
    for problem in problems:
        print("- %s" % problem, file=sys.stderr)
    raise SystemExit(1)

ci_command = ((report.get("ci_gate") or {}).get("ci_command") or ci_gate.get("ci_command"))

def artifact(relative_path, sha256):
    return {
        "relative_path": relative_path,
        "sha256": sha256,
    }

summary = {
    "summary_type": "agent_capsule.real_agent_readiness_verification",
    "summary_version": 1,
    "status": "passed",
    "review_session_id": review_session_id,
    "review_session_dir": review_session_dir,
    "trace_dir": review_trace_dir,
    "run_id": run_id,
    "package_id": evidence.get("package_id"),
    "agent_command": agent_command,
    "ci_command": ci_command,
    "customer_report_headline": headline,
    "artifacts": {
        "evidence_package": artifact((evidence.get("artifact") or {}).get("relative_path"), (evidence.get("artifact") or {}).get("sha256")),
        "policy_patch": artifact(policy_patch_artifact.get("relative_path") or ci_gate.get("policy_patch_path"), policy_patch_artifact.get("sha256") or ci_gate.get("policy_patch_sha256")),
        "customer_report": artifact((report.get("artifact") or {}).get("relative_path"), (report.get("artifact") or {}).get("sha256")),
        "enterprise_trust_record": artifact(trust_record.get("relative_path"), trust_record.get("sha256")),
        "trace_claim": artifact(trace_claim.get("relative_path"), trace_claim.get("sha256")),
        "gateway_claim": artifact(gateway_claim.get("relative_path"), gateway_claim.get("sha256")),
    },
}
summary_path.parent.mkdir(parents=True, exist_ok=True)
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

print("Real-agent readiness check passed.")
print("Run id: %s" % run_id)
print("Evidence package: %s" % ((evidence.get("artifact") or {}).get("relative_path")))
print("Evidence SHA-256: %s" % ((evidence.get("artifact") or {}).get("sha256")))
print("Policy patch: %s" % (policy_patch_artifact.get("relative_path") or ci_gate.get("policy_patch_path")))
print("Policy patch SHA-256: %s" % (policy_patch_artifact.get("sha256") or ci_gate.get("policy_patch_sha256")))
print("Customer report: %s" % ((report.get("artifact") or {}).get("relative_path")))
print("Customer report SHA-256: %s" % ((report.get("artifact") or {}).get("sha256")))
print("Enterprise trust record: %s" % trust_record.get("relative_path"))
print("Enterprise trust record SHA-256: %s" % trust_record.get("sha256"))
print("TRACE claim: %s" % trace_claim.get("relative_path"))
print("TRACE claim SHA-256: %s" % trace_claim.get("sha256"))
print("Gateway claim: %s" % gateway_claim.get("relative_path"))
print("Gateway claim SHA-256: %s" % gateway_claim.get("sha256"))
print("CI command: %s" % ci_command)
print("Headline: %s" % headline)
print("Verification summary: %s" % summary_path)
PY

echo
echo "Review session: $review_session_dir"
