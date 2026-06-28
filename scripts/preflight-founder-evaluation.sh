#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
caller_cwd="$(pwd -P)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
preferred_console_port="${AGENT_CAPSULE_CONSOLE_PORT:-3022}"
receipt_output="${AGENT_CAPSULE_PREFLIGHT_RECEIPT:-}"
receipt_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
next_review_command=""
python_version=""
node_version=""
port_state="not_checked"
console_build_status="not_started"
agent_command_validation_status="not_provided"
agent_command_validation_issue=""
agent_command=()
required_paths=(
  "FOUNDER_EVALUATION.md"
  "agent-capsule-console/package.json"
  "agent-capsule.policy.yaml"
  "cli/src/agent_capsule_cli/main.py"
  "local-api/src/agent_capsule_local_api/server.py"
  "sdk-python/src/agent_capsule/__init__.py"
  "scripts/validate-local-review-trace.py"
  "scripts/client-readiness-check.sh"
  "scripts/write-client-readiness-receipt.py"
  "scripts/founder-clone-to-proof-check.sh"
  "scripts/create-founder-handoff-packet.py"
  "scripts/verify-real-agent-review.sh"
  "scripts/founder-feedback-summary.py"
)

usage() {
  cat <<'EOF'
Usage:
  bash scripts/preflight-local-review.sh
  bash scripts/preflight-local-review.sh -- <real-agent-command>
  bash scripts/preflight-local-review.sh --receipt-output .agent-capsule/preflight-receipts/preflight.json

For an external app checkout:
  export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
  cd "$APP_ROOT"
  bash "$AGENT_CAPSULE_CHECKOUT/scripts/preflight-local-review.sh" -- <real-agent-command>

Checks the source checkout, CLI/local API imports, console build, and preferred
local console port before a founder or customer runs their real instrumented
agent with:

  bash scripts/start-local-review.sh -- <real-agent-command>

When a command is supplied after `--`, preflight validates that command's
working directory, executable, and real-agent handoff policy without running
the agent.

Run the full client handoff gate before sending the repo:

  bash scripts/client-readiness-check.sh -- <real-agent-command>

Create a founder handoff packet:

  bash scripts/send-founder-review.sh --company "Company" -- <real-agent-command>

If the client gate already passed for the same command and commit, use the
printed Client readiness receipt with create-founder-handoff-packet.py.

Use the bundled Claims Triage example only for developer validation, not for
founder/customer scoring.
EOF
}

abs_under_repo() {
  if [[ "$1" == /* ]]; then
    printf '%s' "$1"
  else
    printf '%s/%s' "$repo_root" "$1"
  fi
}

print_ok() {
  printf 'ok   %s\n' "$1"
}

print_fail() {
  printf 'fail %s\n' "$1" >&2
}

write_receipt() {
  local status="$1"
  local reason="${2:-}"
  local generated_at

  if [[ -z "$receipt_output" ]]; then
    return 0
  fi
  if ! command -v "$python_bin" >/dev/null 2>&1; then
    return 0
  fi

  generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  mkdir -p "$(dirname "$receipt_output")"
  "$python_bin" - \
    "$receipt_output" \
    "$status" \
    "$reason" \
    "$started_at" \
    "$generated_at" \
    "$python_bin" \
    "${python_version:-}" \
    "${node_version:-}" \
    "$preferred_console_port" \
    "${port_state:-not_checked}" \
    "$console_build_status" \
    "$agent_command_validation_status" \
    "$agent_command_validation_issue" \
    "$caller_cwd" \
    "${AGENT_CAPSULE_CONSOLE_MODE:-production}" \
    "$next_review_command" \
    "${required_paths[@]}" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
status = sys.argv[2]
reason = sys.argv[3]
started_at = sys.argv[4]
generated_at = sys.argv[5]
python_bin = sys.argv[6]
python_version = sys.argv[7]
node_version = sys.argv[8]
preferred_console_port = sys.argv[9]
port_state = sys.argv[10]
console_build_status = sys.argv[11]
agent_command_validation_status = sys.argv[12]
agent_command_validation_issue = sys.argv[13]
agent_command_working_directory = sys.argv[14]
console_mode = sys.argv[15]
next_review_command = sys.argv[16]
required_paths = sys.argv[17:]

payload = {
    "receipt_type": "agent_capsule.local_review_preflight_receipt",
    "receipt_version": 1,
    "status": status,
    "failure_reason": reason or None,
    "started_at": started_at,
    "generated_at": generated_at,
    "gate": "scripts/preflight-local-review.sh",
    "python": {
        "command": python_bin,
        "version": python_version or None,
        "minimum": "3.10.0",
        "package_install_recommended": "3.10+",
    },
    "node": {
        "version": node_version or None,
        "minimum": "20.9.0",
    },
    "console": {
        "preferred_port": preferred_console_port,
        "port_state": port_state,
        "mode": console_mode,
        "build_status": console_build_status,
    },
    "agent_command_preflight": {
        "status": agent_command_validation_status,
        "issue": agent_command_validation_issue or None,
        "working_directory": agent_command_working_directory,
        "ran_agent": False,
        "contains_command_argv": False,
    },
    "required_paths_checked": required_paths,
    "privacy": {
        "contains_jwt": False,
        "contains_private_review_link": False,
        "contains_raw_payloads": False,
        "contains_bridge_logs": False,
    },
    "next_command": next_review_command if status == "passed" else None,
}
path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

fail() {
  local reason="$1"
  local code="${2:-1}"
  print_fail "$reason"
  write_receipt "failed" "$reason" || true
  if [[ -n "$receipt_output" ]]; then
    echo "Preflight receipt: $receipt_output" >&2
  fi
  exit "$code"
}

version_at_least() {
  local found="$1"
  local required="$2"
  "$python_bin" - "$found" "$required" <<'PY'
import sys

def parse(value):
    return tuple(int(part) for part in value.split(".")[:3])

raise SystemExit(0 if parse(sys.argv[1]) >= parse(sys.argv[2]) else 1)
PY
}

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "Missing required command: $1"
  fi
  print_ok "$1 is installed"
}

validate_agent_command() {
  local executable=""
  local second_arg=""
  local package_script=""
  local command_check_output=""

  if [[ ${#agent_command[@]} -eq 0 ]]; then
    agent_command_validation_status="not_provided"
    return 0
  fi

  command_check_output="$(mktemp "${TMPDIR:-/tmp}/agent-capsule-preflight-command-check.XXXXXX")"
  if ! "$python_bin" "$repo_root/scripts/check-real-agent-command.py" -- "${agent_command[@]}" >"$command_check_output" 2>&1; then
    agent_command_validation_status="failed"
    agent_command_validation_issue="$(tr '\n' ' ' <"$command_check_output")"
    rm -f "$command_check_output"
    fail "Real agent command failed real-agent handoff validation: $agent_command_validation_issue" 2
  fi
  rm -f "$command_check_output"

  executable="${agent_command[0]}"
  if [[ "$executable" == */* ]]; then
    if [[ ! -x "$caller_cwd/$executable" && ! -x "$executable" ]]; then
      agent_command_validation_status="failed"
      agent_command_validation_issue="Command executable is not executable from $caller_cwd: $executable"
      fail "$agent_command_validation_issue" 2
    fi
  elif ! command -v "$executable" >/dev/null 2>&1; then
    agent_command_validation_status="failed"
    agent_command_validation_issue="Command executable is not on PATH: $executable"
    fail "$agent_command_validation_issue" 2
  fi

  if [[ "$executable" == "npm" && "${agent_command[1]:-}" == "run" && -n "${agent_command[2]:-}" ]]; then
    package_script="${agent_command[2]}"
    if [[ ! -f "$caller_cwd/package.json" ]]; then
      agent_command_validation_status="failed"
      agent_command_validation_issue="npm run command needs package.json in $caller_cwd"
      fail "$agent_command_validation_issue" 2
    fi
    if ! "$python_bin" - "$caller_cwd/package.json" "$package_script" <<'PY'
import json
import sys
from pathlib import Path

package = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
raise SystemExit(0 if sys.argv[2] in (package.get("scripts") or {}) else 1)
PY
    then
      agent_command_validation_status="failed"
      agent_command_validation_issue="package.json does not define npm script: $package_script"
      fail "$agent_command_validation_issue" 2
    fi
  fi

  if [[ "$executable" == "go" && "${agent_command[1]:-}" == "run" && -n "${agent_command[2]:-}" ]]; then
    if [[ ! -f "$caller_cwd/go.mod" ]]; then
      agent_command_validation_status="failed"
      agent_command_validation_issue="go run command needs go.mod in $caller_cwd"
      fail "$agent_command_validation_issue" 2
    fi
  fi

  if [[ "$executable" == "cargo" && "${agent_command[1]:-}" == "run" ]]; then
    if [[ ! -f "$caller_cwd/Cargo.toml" ]]; then
      agent_command_validation_status="failed"
      agent_command_validation_issue="cargo run command needs Cargo.toml in $caller_cwd"
      fail "$agent_command_validation_issue" 2
    fi
  fi

  if [[ "$executable" == python* || "$executable" == "node" ]]; then
    second_arg="${agent_command[1]:-}"
    if [[ -n "$second_arg" && "$second_arg" != -* && "$second_arg" != "-m" && "$second_arg" != "-c" ]]; then
      if [[ ! -f "$caller_cwd/$second_arg" && ! -f "$second_arg" ]]; then
        agent_command_validation_status="failed"
        agent_command_validation_issue="$executable command entrypoint was not found from $caller_cwd: $second_arg"
        fail "$agent_command_validation_issue" 2
      fi
    fi
  fi

  agent_command_validation_status="passed"
  print_ok "real agent command preflight passed from $caller_cwd"
}

check_python() {
  local version
  version="$("$python_bin" - <<'PY'
import sys
print(".".join(str(part) for part in sys.version_info[:3]))
PY
)"
  python_version="$version"
  if ! version_at_least "$version" "3.10.0"; then
    fail "$python_bin is $version; founder/customer review requires Python 3.10 or newer"
  fi
  print_ok "$python_bin $version"
}

check_node() {
  local version
  version="$(node -p 'process.versions.node')"
  node_version="$version"
  if ! version_at_least "$version" "20.9.0"; then
    fail "node is $version; Agent Capsule requires Node.js 20.9 or newer"
  fi
  print_ok "node $version"
}

check_port() {
  "$python_bin" - "$preferred_console_port" <<'PY'
import socket
import sys

port = int(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    try:
        sock.bind(("127.0.0.1", port))
    except OSError:
        print(f"busy:{port}")
        raise SystemExit(0)
print(f"free:{port}")
PY
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --receipt-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        fail "Missing value for --receipt-output." 2
      fi
      receipt_output="$(abs_under_repo "$2")"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    --)
      shift
      agent_command=("$@")
      break
      ;;
    *)
      print_fail "Unknown argument: $1"
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$receipt_output" ]]; then
  receipt_output="$repo_root/.agent-capsule/preflight-receipts/${receipt_stamp}-local-review-preflight.json"
else
  receipt_output="$(abs_under_repo "$receipt_output")"
fi

if [[ "$caller_cwd" == "$repo_root" ]]; then
  next_review_command="bash scripts/start-local-review.sh -- <real-agent-command>"
else
  next_review_command="bash \"$repo_root/scripts/start-local-review.sh\" -- <real-agent-command>"
fi

cd "$repo_root"

require_command "$python_bin"
require_command node
require_command npm
require_command curl
check_python
check_node
validate_agent_command

for path in "${required_paths[@]}"; do
  if [[ ! -e "$path" ]]; then
    fail "Missing required repository path: $path"
  fi
done
print_ok "required repository paths are present"

source ci/python-env.sh
export PYTHONPATH="$repo_root/cli/src:$repo_root/local-api/src:$repo_root/sdk-python/src:$repo_root/policy-engine/src:${PYTHONPATH:-}"

if "$python_bin" -m py_compile \
  cli/src/agent_capsule_cli/main.py \
  local-api/src/agent_capsule_local_api/server.py \
  scripts/validate-local-review-trace.py \
  scripts/founder-feedback-summary.py; then
  :
else
  fail "CLI/local API Python compilation failed"
fi
print_ok "CLI and local API compile"

if "$python_bin" -m agent_capsule_cli --help >/dev/null; then
  :
else
  fail "capsule CLI import from source failed"
fi
print_ok "capsule CLI imports from source"

port_state="$(check_port)"
if [[ "$port_state" == busy:* ]]; then
  echo "note preferred console port ${preferred_console_port} is busy; start-local-review will reuse an existing console when possible or choose an available port"
else
  print_ok "preferred console port ${preferred_console_port} is available"
fi

if [[ "${AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD:-0}" == "1" ]]; then
  console_build_status="skipped_by_operator_override"
  echo "note console production build skipped by AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD=1"
else
  if (
    cd agent-capsule-console
    if [[ -d node_modules ]]; then
      npm run build >/dev/null
    else
      npm ci --no-audit >/dev/null
      npm run build >/dev/null
    fi
  ); then
    console_build_status="passed"
  else
    console_build_status="failed"
    fail "console dependencies and production build failed"
  fi
  print_ok "console dependencies and production build"
fi

write_receipt "passed" ""

echo
echo "Local review preflight passed."
echo "Preflight receipt: $receipt_output"
echo "Next command:"
echo "$next_review_command"
echo "This creates an isolated .agent-capsule/review-sessions/<session-id>/traces store for that review."
echo "The command must initialize Agent Capsule and record at least one model/tool call with destination metadata and observed data classes."
echo "Founder handoff guide: FOUNDER_EVALUATION.md"
