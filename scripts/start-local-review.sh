#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
start_script="${AGENT_CAPSULE_START_LOCAL_EVALUATION:-$repo_root/scripts/start-local-evaluation.sh}"
doctor_script="${AGENT_CAPSULE_CUSTOMER_PILOT_DOCTOR:-$repo_root/scripts/customer-pilot-doctor.sh}"
doctor_receipt="${AGENT_CAPSULE_CUSTOMER_PILOT_DOCTOR_RECEIPT:-}"
preflight_receipt="${AGENT_CAPSULE_PREFLIGHT_RECEIPT:-}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/start-local-review.sh -- <real-agent-command>

Starts the production local review console for a real instrumented agent:

  1. reject source-checkout examples, fixtures, placeholders, and other non-customer command markers
  2. run the customer pilot doctor without executing the agent
  3. run the command with an isolated Agent Capsule trace directory
  4. print a private review link only after the new trace proves real Agent Capsule instrumentation

This command never starts the bundled source-checkout example. For developer
smoke testing only, run:

  bash scripts/start-source-checkout-example.sh

The private review link uses jwt=... and bearer JWT auth to the local review
service. No hosted login is required, and raw session-token auth is off by default.
Review JWTs default to 120 minutes. Set AGENT_CAPSULE_EVALUATION_TTL_MINUTES
for a shorter client window; requests above 480 minutes are capped to 8 hours.
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
  --example|--claims-triage-example)
    echo "start-local-review.sh requires a real agent command; do not use --example." >&2
    echo "For source-checkout developer validation, run scripts/start-source-checkout-example.sh." >&2
    usage >&2
    exit 2
    ;;
  --)
    shift
    ;;
esac

agent_command=("$@")
if [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing real agent command after --." >&2
  usage >&2
  exit 2
fi

doctor_args=()
if [[ -n "$doctor_receipt" ]]; then
  doctor_args+=(--receipt-output "$doctor_receipt")
fi
if [[ -n "$preflight_receipt" ]]; then
  doctor_args+=(--preflight-receipt-output "$preflight_receipt")
fi

if [[ ${#doctor_args[@]} -gt 0 ]]; then
  "$doctor_script" "${doctor_args[@]}" -- "${agent_command[@]}"
else
  "$doctor_script" -- "${agent_command[@]}"
fi

"$python_bin" "$repo_root/scripts/check-real-agent-command.py" -- "${agent_command[@]}"

exec "$start_script" -- "${agent_command[@]}"
