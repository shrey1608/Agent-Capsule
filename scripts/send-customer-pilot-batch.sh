#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/send-customer-pilot-batch.sh --batch batch-1 --reviewers-file reviewers.csv -- <real-agent-command>

Creates 25-30 reviewer-scoped customer/founder pilot packets for a real local agent:

  1. reject source-checkout examples, non-customer markers, and placeholder commands
  2. validate a named external reviewer cohort before expensive readiness gates
  3. run the full client readiness gate once for the exact real agent command
  4. create one handoff, enterprise checklist, and feedback form per reviewer
  5. export one reviewer-scoped zip per evaluator
  6. verify every exported reviewer zip from the recipient side
  7. write an agent_capsule.founder_review_batch_send_receipt receipt for scoring compatibility

The reviewers file must contain named real external evaluators with a balanced
founder/operator, technical-builder, and buyer/security cohort. CSV supports:
slot,company,evaluator_name,role,evaluator_type

Options are passed through to scripts/send-founder-review-batch.sh.
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
esac

export AGENT_CAPSULE_SEND_REVIEW_BATCH_TITLE="${AGENT_CAPSULE_SEND_REVIEW_BATCH_TITLE:-Customer pilot review batch send}"
export AGENT_CAPSULE_SEND_REVIEW_BATCH_READINESS_LABEL="${AGENT_CAPSULE_SEND_REVIEW_BATCH_READINESS_LABEL:-Running customer pilot batch readiness gate...}"
export AGENT_CAPSULE_SEND_REVIEW_BATCH_EXPORT_LABEL="${AGENT_CAPSULE_SEND_REVIEW_BATCH_EXPORT_LABEL:-Exporting reviewer-scoped customer pilot review zips...}"
export AGENT_CAPSULE_SEND_REVIEW_BATCH_FINAL_NOTE="${AGENT_CAPSULE_SEND_REVIEW_BATCH_FINAL_NOTE:-Send one reviewer-scoped zip to each evaluator. Customer pilot evidence is ready to review; founder-readiness is not claimed until the strict 25-30 review gate passes.}"

exec "$repo_root/scripts/send-founder-review-batch.sh" "$@"
