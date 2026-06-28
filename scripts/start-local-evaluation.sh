#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
caller_cwd="$(pwd -P)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
preferred_console_port="${AGENT_CAPSULE_CONSOLE_PORT:-3022}"
console_mode="${AGENT_CAPSULE_CONSOLE_MODE:-production}"
case "$console_mode" in
  prod)
    console_mode="production"
    ;;
  production|dev)
    ;;
  *)
    echo "AGENT_CAPSULE_CONSOLE_MODE must be production or dev." >&2
    exit 2
    ;;
esac
console_port_explicit=false
if [[ -n "${AGENT_CAPSULE_CONSOLE_PORT:-}" ]]; then
  console_port_explicit=true
fi
reuse_console="${AGENT_CAPSULE_REUSE_CONSOLE:-0}"
evaluation_company="${AGENT_CAPSULE_EVALUATION_COMPANY:-Local Review}"
evaluation_ttl_minutes="${AGENT_CAPSULE_EVALUATION_TTL_MINUTES:-120}"
run_dir="$repo_root/.agent-capsule/run"
mkdir -p "$run_dir"

usage() {
  cat <<EOF
Usage:
  bash scripts/start-local-review.sh -- <real-agent-command>
  AGENT_CAPSULE_MANIFEST=.agent-capsule/manifests/capsule-manifest.json bash scripts/start-local-review.sh -- <real-agent-command>
  bash scripts/start-source-checkout-example.sh

The default path requires your real local agent command. The bundled Claims
Triage path is developer-only source-checkout validation and must not be used
for founder or customer scoring.

The console runs as a production Next.js server by default. Set
AGENT_CAPSULE_CONSOLE_MODE=dev only for local UI development.

Review JWTs default to 120 minutes. Set AGENT_CAPSULE_EVALUATION_TTL_MINUTES
for a shorter client window; requests above 480 minutes are capped to 8 hours.
EOF
}

use_example=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --example|--claims-triage-example)
      use_example=true
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    *)
      break
      ;;
  esac
done

agent_command=("$@")
agent_command_label="your agent command"
if [[ "$use_example" == true && ${#agent_command[@]} -gt 0 ]]; then
  echo "Use either --example or a real agent command, not both." >&2
  usage >&2
  exit 2
fi

if [[ "$use_example" == true ]]; then
  agent_command=("$python_bin" examples/claims-triage-python/claims_triage.py)
  agent_command_label="the explicit Claims Triage source-checkout example"
  agent_workdir="$repo_root"
  export NEXT_PUBLIC_AGENT_CAPSULE_SOURCE_CHECKOUT_EXAMPLES=1
  reuse_console=0
elif [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing agent command." >&2
  usage >&2
  exit 2
else
  agent_workdir="$caller_cwd"
fi
agent_command_entrypoint="$(printf '%q ' "${agent_command[@]}")"
agent_command_entrypoint="${agent_command_entrypoint% }"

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
  if [[ -n "${bridge_json:-}" && -f "$bridge_json" ]]; then
    bridge_child_pid="$(
      "$python_bin" - "$bridge_json" <<'PY' 2>/dev/null || true
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
pid = payload.get("bridge_pid")
if pid:
    print(pid)
PY
    )"
    if [[ -n "${bridge_child_pid:-}" ]]; then
      terminate_tree "$bridge_child_pid"
    fi
  fi
  if [[ -n "${bridge_pid:-}" ]]; then
    terminate_tree "$bridge_pid"
  fi
  if [[ -n "${console_pid:-}" ]]; then
    terminate_tree "$console_pid"
  fi
}

select_console_port() {
  "$python_bin" - "$preferred_console_port" <<'PY'
import socket
import sys

preferred = int(sys.argv[1])
for port in range(preferred, preferred + 50):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            continue
        print(port)
        raise SystemExit(0)
raise SystemExit("No free localhost port found")
PY
}

find_existing_console_port() {
  local seen_ports=" "
  local candidate
  local log_path

  if [[ "$reuse_console" != "1" && "$reuse_console" != "true" ]]; then
    return 1
  fi

  for candidate in "$preferred_console_port"; do
    if [[ "$seen_ports" != *" $candidate "* ]] && curl -fsS "http://127.0.0.1:${candidate}" >/dev/null 2>&1; then
      echo "$candidate"
      return 0
    fi
    seen_ports="${seen_ports}${candidate} "
  done

  if [[ "$console_port_explicit" == true ]]; then
    return 1
  fi

  for log_path in "$run_dir"/console-*.log; do
    [[ -e "$log_path" ]] || continue
    candidate="${log_path##*/console-}"
    candidate="${candidate%.log}"
    [[ "$candidate" =~ ^[0-9]+$ ]] || continue
    if [[ "$seen_ports" == *" $candidate "* ]]; then
      continue
    fi
    seen_ports="${seen_ports}${candidate} "
    if curl -fsS "http://127.0.0.1:${candidate}" >/dev/null 2>&1; then
      echo "$candidate"
      return 0
    fi
  done

  return 1
}

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

wait_for_console() {
  for _ in {1..60}; do
    if curl -fsS "http://127.0.0.1:${console_port}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "Console did not become ready. See $console_log" >&2
  exit 1
}

wait_for_bridge_url() {
  for _ in {1..20}; do
    if [[ -s "$bridge_json" ]]; then
      if signed_url="$("$python_bin" - "$bridge_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if payload.get("ok") is not True:
    error = payload.get("error") or "bridge startup failed"
    raise SystemExit(error)
url = payload.get("url")
if not isinstance(url, str) or not url.startswith("http://127.0.0.1:"):
    raise SystemExit("review service startup metadata did not include a private review link")
print(url)
PY
      )"; then
        printf '%s\n' "$signed_url"
        return 0
      fi
      echo "Review service did not produce a valid private review link. See $bridge_log" >&2
      return 1
    fi
    sleep 1
  done
  echo "Review service did not produce a private review link. See $bridge_log" >&2
  exit 1
}

snapshot_traces() {
  "$python_bin" -m agent_capsule_cli trace list --json --trace-dir "$review_trace_dir"
}

validate_review_trace() {
  if [[ "$use_example" == true ]]; then
    "$python_bin" "$repo_root/scripts/validate-local-review-trace.py" \
      "$before_trace_snapshot" \
      "$after_trace_snapshot" \
      "$review_trace_dir"
  else
    "$python_bin" "$repo_root/scripts/validate-local-review-trace.py" \
      "$before_trace_snapshot" \
      "$after_trace_snapshot" \
      "$review_trace_dir" \
      --tag-real-agent "$agent_command_entrypoint"
  fi
}

tag_example_trace() {
  "$python_bin" - "$before_trace_snapshot" "$after_trace_snapshot" "$review_trace_dir" <<'PY'
import json
import sys
from pathlib import Path

before = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
after = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
trace_dir = Path(sys.argv[3])
before_ids = {item.get("trace_id") for item in before.get("traces", [])}
usable = [
    item
    for item in after.get("traces", [])
    if item.get("trace_id") not in before_ids and int(item.get("span_count") or 0) > 0
]
if not usable:
    raise SystemExit("No usable example trace found to tag")
latest = sorted(usable, key=lambda item: item.get("created_at", ""), reverse=True)[0]
metadata_path = trace_dir / "metadata" / ("%s.json" % latest["trace_id"])
trace = json.loads(metadata_path.read_text(encoding="utf-8"))
trace["agent_under_test"] = {
    "execution_mode": "source_checkout_example",
    "evaluation_path": "source_checkout_validation",
    "language": "python",
    "source_file": "examples/claims-triage-python/claims_triage.py",
    "entrypoint": "python examples/claims-triage-python/claims_triage.py",
    "instrumentation": ["Capsule.wrap_model_client", "Capsule.wrap_tool"],
    "scenario_id": "source_checkout_example",
}
metadata_path.write_text(json.dumps(trace, indent=2, sort_keys=True), encoding="utf-8")
print("Tagged bundled Claims Triage trace for source-checkout validation.")
PY
}

trap cleanup EXIT INT TERM

require_command "$python_bin"
require_command node
require_command npm
require_command curl

resolve_caller_path() {
  case "$1" in
    /*)
      printf '%s\n' "$1"
      ;;
    *)
      printf '%s/%s\n' "$caller_cwd" "$1"
      ;;
  esac
}

manifest_args=()
if [[ -n "${AGENT_CAPSULE_MANIFEST:-}" ]]; then
  manifest_args=(--manifest "$(resolve_caller_path "$AGENT_CAPSULE_MANIFEST")")
fi
external_assurance_args=()
if [[ -n "${AGENT_CAPSULE_EXTERNAL_ASSURANCE:-}" ]]; then
  external_assurance_args=(--external-assurance-evidence "$(resolve_caller_path "$AGENT_CAPSULE_EXTERNAL_ASSURANCE")")
fi
source_checkout_bridge_args=()
if [[ "$use_example" == true ]]; then
  source_checkout_bridge_args=(--allow-source-checkout-examples)
fi

existing_console_port="$(find_existing_console_port || true)"
if [[ -n "$existing_console_port" ]]; then
  console_port="$existing_console_port"
  console_reused=true
else
  console_port="$(select_console_port)"
  console_reused=false
fi
console_log="$run_dir/console-${console_port}.log"
review_session_id="$(
  "$python_bin" - <<'PY'
from datetime import datetime, timezone
import secrets

print("%s-%s" % (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), secrets.token_hex(3)))
PY
)"
bridge_json="$run_dir/bridge-${console_port}-${review_session_id}.json"
bridge_latest_json="$run_dir/bridge-${console_port}.json"
bridge_log="$run_dir/bridge-${console_port}-${review_session_id}.log"
before_trace_snapshot="$run_dir/traces-before-${console_port}-${review_session_id}.json"
after_trace_snapshot="$run_dir/traces-after-${console_port}-${review_session_id}.json"
review_root="${AGENT_CAPSULE_REVIEW_ROOT:-$repo_root/.agent-capsule/review-sessions}"
review_session_dir="${AGENT_CAPSULE_REVIEW_SESSION_DIR:-$review_root/$review_session_id}"
review_trace_dir="${AGENT_CAPSULE_REVIEW_TRACE_DIR:-$review_session_dir/traces}"
mkdir -p "$review_trace_dir"

if [[ "$console_reused" == true ]]; then
  echo "Reusing existing Agent Capsule Console on http://127.0.0.1:${console_port}."
elif [[ "$console_port" != "$preferred_console_port" ]]; then
  echo "Port ${preferred_console_port} is busy; using http://127.0.0.1:${console_port} instead."
fi

cd "$repo_root"
source ci/python-env.sh
export PYTHONPATH="$repo_root/cli/src:$repo_root/local-api/src:$repo_root/sdk-python/src:$repo_root/policy-engine/src:${PYTHONPATH:-}"

echo "Preparing the console dependencies..."
(
  cd "$repo_root/agent-capsule-console"
  if [[ ! -d node_modules ]]; then
    npm ci --no-audit
  fi
  if [[ "$console_mode" == "production" && "${AGENT_CAPSULE_SKIP_CONSOLE_BUILD:-0}" != "1" ]]; then
    npm run build
  fi
)

if [[ "$console_reused" == true ]]; then
  wait_for_console
else
  echo "Starting Agent Capsule Console on http://127.0.0.1:${console_port} (${console_mode}) ..."
  (
    cd "$repo_root/agent-capsule-console"
    if [[ "$console_mode" == "dev" ]]; then
      npm run dev -- --port "$console_port"
    else
      npm run start -- --port "$console_port"
    fi
  ) >"$console_log" 2>&1 &
  console_pid=$!
  wait_for_console
fi

snapshot_traces >"$before_trace_snapshot"
echo "Recording a real run from ${agent_command_label}..."
echo "Agent command working directory: $agent_workdir"
set +e
(
  cd "$agent_workdir"
  "$python_bin" -m agent_capsule_cli run --mode observe --trace-dir "$review_trace_dir" -- "${agent_command[@]}"
) >/dev/null
agent_command_status=$?
set -e
if [[ "$agent_command_status" -ne 0 ]]; then
  cat >&2 <<EOF
Agent command exited with status ${agent_command_status}; no private review link was created.

Troubleshooting:
- Run the command directly from this directory: $agent_workdir
- Do not switch to --example for founder or customer review.
- Confirm your agent imports the Agent Capsule SDK, initializes Capsule, and wraps at least one model/tool call or span.
- Quick check: PYTHONPATH="$repo_root/cli/src:\$PYTHONPATH" "$python_bin" -m agent_capsule_cli trace list --trace-dir "$review_trace_dir"
EOF
  exit "$agent_command_status"
fi
snapshot_traces >"$after_trace_snapshot"
validate_review_trace
if [[ "$use_example" == true ]]; then
  tag_example_trace
fi

rm -f "$bridge_json" "$bridge_latest_json" "$bridge_log"
echo "Starting the local review service and issuing a private review link..."
"$python_bin" -m agent_capsule_cli view \
  --console-url "http://127.0.0.1:${console_port}" \
  --trace-dir "$review_trace_dir" \
  ${manifest_args[@]+"${manifest_args[@]}"} \
  ${external_assurance_args[@]+"${external_assurance_args[@]}"} \
  ${source_checkout_bridge_args[@]+"${source_checkout_bridge_args[@]}"} \
  --evaluation-company "$evaluation_company" \
  --evaluation-ttl-minutes "$evaluation_ttl_minutes" \
  --keep-alive \
  --no-open \
  --json >"$bridge_json" 2>"$bridge_log" &
bridge_pid=$!

signed_url="$(wait_for_bridge_url)"
cp "$bridge_json" "$bridge_latest_json"
review_link_expires_at="$(
  "$python_bin" - --evaluation-token-expires-at "$bridge_json" <<'PY' 2>/dev/null || true
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[-1]).read_text(encoding="utf-8"))
expires_at = payload.get("evaluation_token_expires_at")
if isinstance(expires_at, str):
    print(expires_at)
PY
)"

cat <<EOF

Agent Capsule is ready.

Open this private review link:
$signed_url

Private link access:
- Auth: bearer JWT from jwt=...
- Expires at: ${review_link_expires_at:-see local review service metadata}
- Requested JWT lifetime: ${evaluation_ttl_minutes} minutes, capped to 8 hours.

What to try:
1. Review the connected local run loaded from your trace store.
2. Inspect destinations, data classes, policy findings, and safe trace evidence.
3. Generate and verify a customer-safe evidence package.
4. Record another run by restarting this command with the agent command you want to test.

If this script exits before printing a review link:
- Do not switch to --example for founder or customer review.
- Confirm your agent imports the Agent Capsule SDK, initializes Capsule, and wraps at least one model/tool call or span.
- Quick check: PYTHONPATH="cli/src:\$PYTHONPATH" python3 -m agent_capsule_cli trace list --trace-dir "$review_trace_dir"

Founder handoff guide:
- $repo_root/FOUNDER_EVALUATION.md

Logs:
- Console: $console_log
- Local review service:  $bridge_log
- Local review service metadata: $bridge_json
- Latest local service metadata for this console port: $bridge_latest_json

Review session:
- Trace store: $review_trace_dir
- Evidence:    $(dirname "$review_trace_dir")/evidence

Press Ctrl-C in this terminal to stop the console and local review service.
EOF

wait "$bridge_pid"
