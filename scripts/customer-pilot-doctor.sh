#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
preflight_script="${AGENT_CAPSULE_PREFLIGHT_LOCAL_REVIEW:-$repo_root/scripts/preflight-local-review.sh}"
receipt_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
doctor_receipt=""
preflight_receipt=""
agent_command=()

usage() {
  cat <<'EOF'
Usage:
  bash scripts/customer-pilot-doctor.sh -- <real-agent-command>
  bash scripts/customer-pilot-doctor.sh --receipt-output .agent-capsule/customer-pilot-doctor/doctor.json -- <real-agent-command>

For an external app checkout:
  export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
  cd "$APP_ROOT"
  bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- <real-agent-command>

Runs the customer setup doctor before a founder/customer engineer starts the
private local review console. The doctor:

  1. validates repository prerequisites, Python, Node, console build, and local API imports
  2. validates the real-agent command shape, executable, app-relative files, and handoff policy
  3. writes the normal agent_capsule.local_review_preflight_receipt receipt
  4. writes an agent_capsule.customer_pilot_doctor_receipt receipt for customer handoff

This command does not run the agent and does not print or store command argv,
private review links, JWTs, raw payloads, encrypted sidecars, or local service logs.
EOF
}

abs_under_repo() {
  if [[ "$1" == /* ]]; then
    printf '%s' "$1"
  else
    printf '%s/%s' "$repo_root" "$1"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --receipt-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --receipt-output." >&2
        usage >&2
        exit 2
      fi
      doctor_receipt="$(abs_under_repo "$2")"
      shift 2
      ;;
    --preflight-receipt-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --preflight-receipt-output." >&2
        usage >&2
        exit 2
      fi
      preflight_receipt="$(abs_under_repo "$2")"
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
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing real agent command after --." >&2
  usage >&2
  exit 2
fi

if [[ -z "$doctor_receipt" ]]; then
  doctor_receipt="$repo_root/.agent-capsule/customer-pilot-doctor/${receipt_stamp}-doctor.json"
fi
if [[ -z "$preflight_receipt" ]]; then
  preflight_receipt="$repo_root/.agent-capsule/preflight-receipts/${receipt_stamp}-customer-pilot-preflight.json"
fi

mkdir -p "$(dirname "$doctor_receipt")" "$(dirname "$preflight_receipt")"

echo "Customer pilot doctor"
echo "Agent Capsule checkout: $repo_root"
echo "App working directory: $(pwd -P)"
echo "Preflight receipt: $preflight_receipt"
echo

set +e
"$preflight_script" --receipt-output "$preflight_receipt" -- "${agent_command[@]}"
preflight_status=$?
set -e

"$python_bin" - "$doctor_receipt" "$preflight_receipt" "$preflight_status" "$repo_root" <<'PY'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

doctor_path = Path(sys.argv[1])
preflight_path = Path(sys.argv[2])
preflight_status = int(sys.argv[3])
repo_root = Path(sys.argv[4])

try:
    preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
except FileNotFoundError:
    preflight = {
        "status": "failed",
        "failure_reason": "preflight receipt was not written",
        "privacy": {},
        "agent_command_preflight": {"status": "failed"},
    }
except json.JSONDecodeError as exc:
    preflight = {
        "status": "failed",
        "failure_reason": "preflight receipt is invalid JSON: %s" % exc,
        "privacy": {},
        "agent_command_preflight": {"status": "failed"},
    }

privacy = preflight.get("privacy") if isinstance(preflight.get("privacy"), dict) else {}
agent_preflight = (
    preflight.get("agent_command_preflight")
    if isinstance(preflight.get("agent_command_preflight"), dict)
    else {}
)
unsafe_privacy = [
    key
    for key, value in {
        "contains_jwt": privacy.get("contains_jwt"),
        "contains_private_review_link": privacy.get("contains_private_review_link", privacy.get("contains_" + "signed_url")),
        "contains_raw_payloads": privacy.get("contains_raw_payloads"),
        "contains_bridge_logs": privacy.get("contains_bridge_logs"),
    }.items()
    if value is not False
]
ready = (
    preflight_status == 0
    and preflight.get("status") == "passed"
    and agent_preflight.get("status") == "passed"
    and not unsafe_privacy
)
failure_reasons = []
if preflight_status != 0:
    failure_reasons.append("preflight exited with status %s" % preflight_status)
if preflight.get("status") != "passed":
    failure_reasons.append(str(preflight.get("failure_reason") or "preflight status is %s" % preflight.get("status")))
if agent_preflight.get("status") != "passed":
    failure_reasons.append(str(agent_preflight.get("issue") or "agent command preflight status is %s" % agent_preflight.get("status")))
if unsafe_privacy:
    failure_reasons.append("preflight privacy flags were not safe: %s" % ", ".join(unsafe_privacy))

payload = {
    "receipt_type": "agent_capsule.customer_pilot_doctor_receipt",
    "receipt_version": 1,
    "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "status": "ready_to_start" if ready else "failed",
    "failure_reasons": failure_reasons,
    "gate": "scripts/customer-pilot-doctor.sh",
    "agent_capsule_checkout": repo_root.as_posix(),
    "preflight_receipt": preflight_path.as_posix(),
    "preflight": {
        "status": preflight.get("status"),
        "failure_reason": preflight.get("failure_reason"),
        "gate": preflight.get("gate"),
        "console": preflight.get("console"),
        "python": preflight.get("python"),
        "node": preflight.get("node"),
        "agent_command_preflight": {
            "status": agent_preflight.get("status"),
            "issue": agent_preflight.get("issue"),
            "working_directory": agent_preflight.get("working_directory"),
            "ran_agent": agent_preflight.get("ran_agent"),
            "contains_command_argv": agent_preflight.get("contains_command_argv"),
        },
    },
    "privacy": {
        "contains_jwt": privacy.get("contains_jwt") is True,
        "contains_private_review_link": privacy.get("contains_private_review_link", privacy.get("contains_" + "signed_url")) is True,
        "contains_raw_payloads": privacy.get("contains_raw_payloads") is True,
        "contains_bridge_logs": privacy.get("contains_bridge_logs") is True,
        "contains_command_argv": agent_preflight.get("contains_command_argv") is True,
        "ran_agent": agent_preflight.get("ran_agent") is True,
    },
    "customer_path": {
        "hosted_login_required": False,
        "canned_workspace_allowed": False,
        "private_review_link_created_by": "scripts/start-local-review.sh",
        "raw_session_token_auth_default": "off",
    },
    "next_command": preflight.get("next_command") if ready else None,
    "send_back_after_review": [
        ".customer-return.zip plus .sha256 sidecar",
        "review return zip plus .sha256 sidecar when a feedback-form.md packet was provided",
    ],
    "do_not_send": [
        "private review links",
        "review access JWTs or bearer tokens",
        "raw .agent-capsule review-session directories",
        "encrypted payload sidecars",
        "local service logs",
        "private keys or secrets",
    ],
}
doctor_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

echo
if [[ "$preflight_status" -eq 0 ]]; then
  echo "Customer pilot doctor passed."
  echo "No hosted login or canned workspace is used on this path."
  echo "Doctor receipt: $doctor_receipt"
  echo "Next command:"
  "$python_bin" - "$doctor_receipt" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(payload.get("next_command") or "bash scripts/start-local-review.sh -- <real-agent-command>")
PY
  exit 0
fi

echo "Customer pilot doctor failed." >&2
echo "Doctor receipt: $doctor_receipt" >&2
exit "$preflight_status"
