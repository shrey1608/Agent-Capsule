#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
prepare_script="${AGENT_CAPSULE_PREPARE_FOUNDER_HANDOFF:-$repo_root/scripts/prepare-founder-handoff.sh}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/founder-clone-to-proof-check.sh --company "Company" -- <real-agent-command>

Runs the send/no-send clone-to-proof gate for a founder or customer-engineer
handoff. This is the operator-facing wrapper for the real product path:

  1. reject example, demo, mock, sample, fixture, and placeholder commands
  2. run prepare-founder-handoff.sh for the exact real agent command
  3. write an agent_capsule.founder_clone_to_proof_receipt JSON receipt

The receipt proves this checkout produced a sendable handoff packet for the
given command and commit. It is not a founder-readiness claim; that still
requires 25-30 distinct external real-agent feedback forms and verified
same-session artifacts.

Options:
  --company NAME          Company or evaluator name for the handoff packet.
  --receipt-output PATH   Receipt JSON path. Defaults under .agent-capsule/.
  --dry-run               Print the command that would run, without executing.
  -h, --help              Show this help.
EOF
}

shell_join() {
  printf '%q' "$1"
  shift || true
  for part in "$@"; do
    printf ' %q' "$part"
  done
}

slugify() {
  printf '%s' "$1" \
    | tr '[:upper:]' '[:lower:]' \
    | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//' \
    | sed -E 's/^$/company/'
}

company=""
receipt_output=""
dry_run=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --company)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --company." >&2
        usage >&2
        exit 2
      fi
      company="$2"
      shift 2
      ;;
    --receipt-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --receipt-output." >&2
        usage >&2
        exit 2
      fi
      receipt_output="$2"
      shift 2
      ;;
    --dry-run)
      dry_run=1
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
      echo "Unknown argument before --: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$company" ]]; then
  echo "Missing required --company." >&2
  usage >&2
  exit 2
fi

agent_command=("$@")
if [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing real agent command after --." >&2
  usage >&2
  exit 2
fi

"$python_bin" "$repo_root/scripts/check-real-agent-command.py" -- "${agent_command[@]}"

cd "$repo_root"

if [[ -z "$receipt_output" ]]; then
  receipt_dir="$repo_root/.agent-capsule/founder-handoff-readiness"
  receipt_output="$receipt_dir/$(date -u +%Y%m%dT%H%M%SZ)-$(slugify "$company").clone-to-proof-receipt.json"
fi

prepare_command=("$prepare_script" --company "$company" -- "${agent_command[@]}")

echo "Founder clone-to-proof check"
echo "Company: $company"
echo "Agent command: $(shell_join "${agent_command[@]}")"
echo "Receipt type: agent_capsule.founder_clone_to_proof_receipt"
echo
echo "Handoff gate:"
echo "$(shell_join "${prepare_command[@]}")"

if [[ "$dry_run" -eq 1 ]]; then
  echo
  echo "Dry run complete. No handoff packet or clone-to-proof receipt was created."
  exit 0
fi

started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
"${prepare_command[@]}"
finished_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

mkdir -p "$(dirname "$receipt_output")"
git_commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || printf 'unknown')"

"$python_bin" - "$receipt_output" "$company" "$git_commit" "$started_at" "$finished_at" "$prepare_script" "$(shell_join "${agent_command[@]}")" "${agent_command[@]}" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
company = sys.argv[2]
git_commit = sys.argv[3]
started_at = sys.argv[4]
finished_at = sys.argv[5]
prepare_script = sys.argv[6]
agent_command = sys.argv[7]
agent_command_argv = sys.argv[8:]

payload = {
    "receipt_type": "agent_capsule.founder_clone_to_proof_receipt",
    "receipt_version": 1,
    "status": "passed",
    "send_status": "ready_to_send_after_generated_handoff_packet",
    "founder_validation_status": "not_claimed_until_25_qualified_real_agent_reviews",
    "company": company,
    "git_commit": git_commit,
    "started_at": started_at,
    "finished_at": finished_at,
    "gate": "scripts/founder-clone-to-proof-check.sh",
    "handoff_gate": prepare_script,
    "agent_command": agent_command,
    "agent_command_argv": agent_command_argv,
    "checks": [
        "shared real-agent command policy rejected source-checkout examples, fixtures, placeholders, and other non-customer command markers",
        "prepare-founder-handoff.sh ran the client readiness gate for the exact command",
        "client readiness gate generated a same-commit readiness receipt",
        "company-specific handoff packet, enterprise checklist, manifest, and feedback form were generated",
    ],
    "produced_artifact_roots": {
        "readiness_receipts": ".agent-capsule/readiness-receipts",
        "readiness_summaries": ".agent-capsule/readiness-summaries",
        "handoff_packets": ".agent-capsule/handoffs",
        "feedback_forms": ".agent-capsule/founder-feedback",
    },
    "not_a_substitute_for": [
        "25-30 distinct external founder/developer/customer-engineer evaluations",
        "strict founder-feedback-summary.py claim receipt with verified same-session artifacts",
        "third-party TRACE/cMCP/hardware certification claims",
    ],
}
path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

echo
echo "Clone-to-proof receipt: $receipt_output"
echo "Status: ready_to_send_after_generated_handoff_packet"
echo "Founder validation is not claimed until the 25-30 external-review strict gate passes."
