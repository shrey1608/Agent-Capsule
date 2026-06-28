#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
caller_cwd="$(pwd -P)"
agent_workdir="${AGENT_CAPSULE_AGENT_WORKDIR:-$caller_cwd}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/client-readiness-check.sh -- <real-agent-command>

Runs the founder/customer handoff gate against a real instrumented local agent
command. This is intentionally a real-agent customer path.

Checks:
  - source-checkout preflight and console production build
  - public start-local-review rejects example, source-checkout, and placeholder commands
  - OSS security posture and release readiness audits for client handoff files and JWT docs
  - local API evidence/customer-report tests
  - founder feedback, status, batch, export, return-package, and return-intake tests
  - console TypeScript and Playwright UI suite
  - enterprise trust-record creation and conformance tests
  - AgentTrust-style integration packet generation tests
  - enterprise pilot readiness report tests
  - enterprise buyer packet wrapper tests
  - enterprise pilot review send wrapper tests
  - real-agent evidence package, policy patch, customer report, trust record, hashes, and CI command
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
  --example|--claims-triage-example)
    echo "client-readiness-check.sh requires a real agent command; do not use --example." >&2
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
    echo "The bundled Claims Triage example is not allowed in the client readiness gate." >&2
    exit 2
  fi
done
"$python_bin" "$repo_root/scripts/check-real-agent-command.py" -- "${agent_command[@]}"

if [[ ! -d "$agent_workdir" ]]; then
  echo "Agent command working directory does not exist: $agent_workdir" >&2
  exit 2
fi

run_step() {
  local label="$1"
  shift
  echo
  echo "==> $label"
  "$@"
}

cd "$repo_root"
echo "Agent command working directory: $agent_workdir"

receipt_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
preflight_receipt="${AGENT_CAPSULE_PREFLIGHT_RECEIPT:-$repo_root/.agent-capsule/preflight-receipts/${receipt_stamp}-client-readiness-preflight.json}"

run_step "Local review preflight" env \
  AGENT_CAPSULE_PREFLIGHT_RECEIPT="$preflight_receipt" \
  bash scripts/preflight-local-review.sh

echo
echo "==> Public review command rejects developer example mode"
if bash scripts/start-local-review.sh --example >/tmp/agent-capsule-example-rejection.out 2>&1; then
  cat /tmp/agent-capsule-example-rejection.out >&2
  echo "start-local-review.sh accepted --example; this would expose a demo path to founders." >&2
  exit 1
fi
if ! grep -q "requires a real agent command" /tmp/agent-capsule-example-rejection.out; then
  cat /tmp/agent-capsule-example-rejection.out >&2
  echo "start-local-review.sh rejected --example without the expected founder-safe guidance." >&2
  exit 1
fi
echo "ok   start-local-review.sh rejects --example"

echo
echo "==> Public review command rejects non-customer command markers"
for rejected_command in \
  "python3 examples/other-agent.py" \
  "python3 demo_agent.py" \
  "python3 mock_agent.py" \
  "python3 sample_agent.py" \
  "python3 fixtures/agent.py"; do
  if bash -c "bash scripts/start-local-review.sh -- ${rejected_command}" >/tmp/agent-capsule-non-real-rejection.out 2>&1; then
    cat /tmp/agent-capsule-non-real-rejection.out >&2
    echo "start-local-review.sh accepted a non-customer command: ${rejected_command}" >&2
    exit 1
  fi
  if ! grep -q "requires a real agent command" /tmp/agent-capsule-non-real-rejection.out; then
    cat /tmp/agent-capsule-non-real-rejection.out >&2
    echo "start-local-review.sh rejected ${rejected_command} without the expected founder-safe guidance." >&2
    exit 1
  fi
done
echo "ok   start-local-review.sh rejects non-customer command markers"

run_step "Release readiness audit" "$python_bin" scripts/release-readiness-audit.py
run_step "OSS security posture audit" "$python_bin" scripts/oss-security-posture-audit.py

run_step "Local API test suite" env \
  PYTHONPATH="$repo_root/local-api/src:$repo_root/sdk-python/src:$repo_root/policy-engine/src:${PYTHONPATH:-}" \
  "$python_bin" -m unittest local-api/tests/test_local_api.py

run_step "Founder feedback scoring tests" "$python_bin" -m unittest scripts/test_founder_feedback_summary.py
run_step "Founder review status tests" "$python_bin" -m unittest scripts/test_founder_review_status.py
run_step "Founder review loop tests" "$python_bin" -m unittest scripts/test_founder_review_loop.py
run_step "Founder review batch tests" "$python_bin" -m unittest scripts/test_founder_review_batch.py
run_step "Founder review export tests" "$python_bin" -m unittest scripts/test_founder_review_export.py
run_step "Founder review return package tests" "$python_bin" -m unittest scripts/test_founder_review_return_package.py
run_step "Founder review return intake tests" "$python_bin" -m unittest scripts/test_founder_review_return_intake.py
run_step "Client readiness receipt tests" "$python_bin" -m unittest scripts/test_client_readiness_receipt.py
run_step "Public review wrapper tests" "$python_bin" -m unittest scripts/test_public_review_wrappers.py
run_step "Local review trace provenance tests" "$python_bin" -m unittest scripts/test_validate_local_review_trace.py
run_step "Enterprise trust record tests" "$python_bin" -m unittest scripts/test_enterprise_trust_record.py
run_step "Enterprise trust record conformance tests" "$python_bin" -m unittest scripts/test_trust_record_conformance.py
run_step "AgentTrust integration packet tests" "$python_bin" -m unittest scripts/test_agentrust_integration_packet.py
run_step "AgentTrust parity audit tests" "$python_bin" -m unittest scripts/test_agentrust_parity_audit.py
run_step "Enterprise pilot asset tests" "$python_bin" -m unittest scripts/test_enterprise_pilot_assets.py
run_step "Enterprise pilot readiness report tests" "$python_bin" -m unittest scripts/test_enterprise_pilot_readiness_report.py
run_step "Enterprise buyer packet wrapper tests" "$python_bin" -m unittest scripts/test_enterprise_buyer_packet.py
run_step "Enterprise pilot review send wrapper tests" "$python_bin" -m unittest scripts/test_enterprise_pilot_review_send.py

run_step "Console TypeScript check" bash -c 'cd agent-capsule-console && npx tsc --noEmit'

if [[ -n "${PLAYWRIGHT_BASE_URL:-}" ]]; then
  run_step "Console UI real-agent and evidence flow suite" env \
    PLAYWRIGHT_BASE_URL="$PLAYWRIGHT_BASE_URL" \
    npm --prefix agent-capsule-console run test:ui -- tests/console.spec.ts
else
  playwright_port="$("$python_bin" - <<'PY'
import socket

for port in range(3118, 3168):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            continue
        print(port)
        raise SystemExit(0)
raise SystemExit("No free localhost port found for Playwright")
PY
)"
  run_step "Console UI real-agent and evidence flow suite" env \
    PLAYWRIGHT_PORT="$playwright_port" \
    PLAYWRIGHT_WEB_SERVER_COMMAND="npm run start -- --port ${playwright_port}" \
    npm --prefix agent-capsule-console run test:ui -- tests/console.spec.ts
fi

readiness_summary="${AGENT_CAPSULE_VERIFY_SUMMARY:-$repo_root/.agent-capsule/readiness-summaries/${receipt_stamp}-client-readiness.json}"
readiness_receipt="${AGENT_CAPSULE_READINESS_RECEIPT:-$repo_root/.agent-capsule/readiness-receipts/${receipt_stamp}-client-readiness.json}"
run_step "Real-agent evidence packet verification" env \
  AGENT_CAPSULE_VERIFY_SUMMARY="$readiness_summary" \
  AGENT_CAPSULE_AGENT_WORKDIR="$agent_workdir" \
  bash scripts/verify-real-agent-review.sh -- "${agent_command[@]}"

run_step "Client readiness receipt" "$python_bin" scripts/write-client-readiness-receipt.py \
  --summary "$readiness_summary" \
  --output "$readiness_receipt" \
  --preflight-receipt "$preflight_receipt" \
  --company "${AGENT_CAPSULE_EVALUATION_COMPANY:-Local Evaluation}" \
  -- "${agent_command[@]}"

echo
echo "Client readiness gate passed."
echo "Preflight receipt: $preflight_receipt"
echo "Real-agent verification summary: $readiness_summary"
echo "Client readiness receipt: $readiness_receipt"
echo "Next handoff command:"
printf 'bash scripts/create-founder-handoff-packet.py --company %q --readiness-receipt %q --' "${AGENT_CAPSULE_EVALUATION_COMPANY:-Company Name}" "$readiness_receipt"
printf ' %q' "${agent_command[@]}"
printf '\n'
