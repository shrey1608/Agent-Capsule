#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/enterprise-readiness-check.sh -- <real-agent-command>

Runs the full enterprise handoff gate:
  - OSS/client release-readiness audit
  - product release gate across schemas, Python SDK, CLI, policy engine, local API,
    console, guard mode, manifest build, multi-language conformance, and proof bundles
  - real-agent founder/customer handoff gate against the provided instrumented command

This command intentionally rejects bundled examples. It is for the real local
agent a founder, customer engineer, or enterprise reviewer will evaluate.
For a manifest-bound pilot gate that must reach enterprise_pilot_ready, run
scripts/enterprise-pilot-check.sh.
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
  --example|--claims-triage-example)
    echo "enterprise-readiness-check.sh requires a real agent command; do not use --example." >&2
    usage >&2
    exit 2
    ;;
  --)
    shift
    ;;
esac

agent_command=("$@")
if [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing real agent command." >&2
  usage >&2
  exit 2
fi

for part in "${agent_command[@]}"; do
  if [[ "$part" == *"examples/claims-triage-python"* ]]; then
    echo "The bundled Claims Triage example is not allowed in the enterprise readiness gate." >&2
    exit 2
  fi
done
"$python_bin" "$repo_root/scripts/check-real-agent-command.py" -- "${agent_command[@]}"

run_step() {
  local label="$1"
  shift
  echo
  echo "==> $label"
  "$@"
}

cd "$repo_root"

run_step "Release readiness audit" "$python_bin" scripts/release-readiness-audit.py
run_step "Product release gate" bash ci/check-phase14.sh
run_step "Real-agent founder/customer handoff gate" bash scripts/client-readiness-check.sh -- "${agent_command[@]}"

echo
echo "Enterprise handoff preflight passed."
echo "For manifest-bound enterprise_pilot_ready status, run scripts/enterprise-pilot-check.sh."
echo "Founder/customer handoff command:"
printf 'bash scripts/start-local-review.sh --'
printf ' %q' "${agent_command[@]}"
printf '\n'
