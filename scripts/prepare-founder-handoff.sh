#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
caller_cwd="$(pwd -P)"
agent_workdir="${AGENT_CAPSULE_AGENT_WORKDIR:-$caller_cwd}"
readiness_script="${AGENT_CAPSULE_CLIENT_READINESS_CHECK:-$repo_root/scripts/client-readiness-check.sh}"
create_script="${AGENT_CAPSULE_CREATE_FOUNDER_HANDOFF_PACKET:-$repo_root/scripts/create-founder-handoff-packet.py}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/prepare-founder-handoff.sh --company "Company" -- <real-agent-command>

Runs the full client readiness gate for a real instrumented agent command, then
creates the founder/customer handoff packet and feedback form. This command is
for the production local review path only; it refuses source-checkout examples,
demo flags, and copy-paste placeholders. It requires a real agent command
after --.

Options:
  --company NAME        Company or evaluator name for the handoff packet.
  --feedback-batch ID  Feedback batch directory. Defaults to batch-1.
  --feedback-id ID     Feedback form filename stem, for example founder-001.
  --product-reference REF Reviewed Agent Capsule checkout/tag/install reference.
  --skip-readiness     Skip the readiness gate. Requires --internal-draft because no client receipt is created.
  --internal-draft     Explicitly create an internal draft packet without a readiness receipt. Do not send.
  --dry-run            Print the commands that would run, without executing.
  -h, --help           Show this help.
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

reject_non_customer_command() {
  "$python_bin" "$repo_root/scripts/check-real-agent-command.py" -- "$@"
}

company=""
feedback_batch="batch-1"
feedback_id=""
product_reference=""
skip_readiness=0
internal_draft=0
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
    --feedback-batch)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --feedback-batch." >&2
        usage >&2
        exit 2
      fi
      feedback_batch="$2"
      shift 2
      ;;
    --feedback-id)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --feedback-id." >&2
        usage >&2
        exit 2
      fi
      feedback_id="$2"
      shift 2
      ;;
    --product-reference)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --product-reference." >&2
        usage >&2
        exit 2
      fi
      product_reference="$2"
      shift 2
      ;;
    --skip-readiness)
      skip_readiness=1
      shift
      ;;
    --internal-draft)
      internal_draft=1
      shift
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

if [[ "$skip_readiness" -eq 1 && "$internal_draft" -ne 1 ]]; then
  echo "--skip-readiness no longer creates a sendable founder packet by itself. Add --internal-draft for an internal draft, or run the readiness gate." >&2
  exit 2
fi

agent_command=("$@")
if [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing real agent command after --." >&2
  usage >&2
  exit 2
fi

reject_non_customer_command "${agent_command[@]}"

if [[ ! -d "$agent_workdir" ]]; then
  echo "Agent command working directory does not exist: $agent_workdir" >&2
  exit 2
fi

cd "$repo_root"

packet_command=(
  "$create_script"
  --company "$company"
  --feedback-batch "$feedback_batch"
)
if [[ -n "$feedback_id" ]]; then
  packet_command+=(--feedback-id "$feedback_id")
fi
if [[ -n "$product_reference" ]]; then
  packet_command+=(--product-reference "$product_reference")
fi

readiness_command=("$readiness_script" -- "${agent_command[@]}")
readiness_receipt=""
readiness_summary=""
preflight_receipt=""

echo "Founder/customer handoff preparation"
echo "Company: $company"
echo "Agent command: $(shell_join "${agent_command[@]}")"
echo "Agent command working directory: $agent_workdir"

if [[ "$skip_readiness" -eq 0 ]]; then
  receipt_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  readiness_summary_dir="$repo_root/.agent-capsule/readiness-summaries"
  readiness_receipt_dir="$repo_root/.agent-capsule/readiness-receipts"
  preflight_receipt_dir="$repo_root/.agent-capsule/preflight-receipts"
  readiness_summary="$readiness_summary_dir/${receipt_stamp}-$(slugify "$company").real-agent-summary.json"
  readiness_receipt="$readiness_receipt_dir/${receipt_stamp}-$(slugify "$company").json"
  preflight_receipt="$preflight_receipt_dir/${receipt_stamp}-$(slugify "$company").preflight.json"
  echo
  echo "Readiness gate:"
  echo "$(shell_join "${readiness_command[@]}")"
  if [[ "$dry_run" -eq 0 ]]; then
    AGENT_CAPSULE_VERIFY_SUMMARY="$readiness_summary" \
      AGENT_CAPSULE_READINESS_RECEIPT="$readiness_receipt" \
      AGENT_CAPSULE_PREFLIGHT_RECEIPT="$preflight_receipt" \
      AGENT_CAPSULE_AGENT_WORKDIR="$agent_workdir" \
      "${readiness_command[@]}"
    if [[ ! -f "$readiness_receipt" ]]; then
      echo "Client readiness gate did not write receipt: $readiness_receipt" >&2
      exit 1
    fi
    echo "Preflight receipt: $preflight_receipt"
    echo "Real-agent verification summary: $readiness_summary"
    echo "Client readiness receipt: $readiness_receipt"
  fi
else
  echo
  echo "Readiness gate skipped by --skip-readiness. This run can only create an internal draft packet."
fi

if [[ -n "$readiness_receipt" ]]; then
  packet_command+=(--readiness-receipt "$readiness_receipt")
elif [[ "$internal_draft" -eq 1 ]]; then
  packet_command+=(--internal-draft)
fi
packet_command+=(-- "${agent_command[@]}")

echo
echo "Handoff packet command:"
echo "$(shell_join "${packet_command[@]}")"
if [[ "$dry_run" -eq 0 ]]; then
  "${packet_command[@]}"
fi

echo
echo "Evaluator start command:"
printf 'bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" --'
printf ' %q' "${agent_command[@]}"
printf '\n'

if [[ "$dry_run" -eq 1 ]]; then
  echo
  echo "Dry run complete. No readiness gate or packet generation was executed."
fi
