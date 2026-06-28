#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/send-customer-pilot-review.sh --company "Company" -- <real-agent-command>

Creates one sendable customer/founder pilot review packet for a real local agent:

  1. reject source-checkout examples, non-customer markers, and placeholder commands
  2. run the full client readiness gate or validate a receipt for the exact command and commit
  3. create the reviewer handoff packet, enterprise checklist, manifest, and feedback form
  4. export a share-safe zip that excludes local JWTs, tokens, logs, and payload sidecars
  5. verify the exported zip from the recipient side
  6. write an agent_capsule.founder_review_send_receipt receipt for scoring compatibility

Send the zip printed by this command. Do not send raw .agent-capsule review
session directories, private review links, encrypted payload sidecars, local
service logs, or internal draft packets.

Options are passed through to scripts/send-founder-review.sh.
EOF
}

case "${1:-}" in
  --help|-h)
    usage
    exit 0
    ;;
esac

export AGENT_CAPSULE_SEND_REVIEW_TITLE="${AGENT_CAPSULE_SEND_REVIEW_TITLE:-Customer pilot review send packet}"
export AGENT_CAPSULE_SEND_REVIEW_RUNNING_LABEL="${AGENT_CAPSULE_SEND_REVIEW_RUNNING_LABEL:-Running customer pilot handoff packet step...}"
export AGENT_CAPSULE_SEND_REVIEW_EXPORT_LABEL="${AGENT_CAPSULE_SEND_REVIEW_EXPORT_LABEL:-Exporting safe customer pilot review zip...}"
export AGENT_CAPSULE_SEND_REVIEW_VERIFY_LABEL="${AGENT_CAPSULE_SEND_REVIEW_VERIFY_LABEL:-Verifying exported customer pilot review zip...}"
export AGENT_CAPSULE_SEND_REVIEW_ZIP_LABEL="${AGENT_CAPSULE_SEND_REVIEW_ZIP_LABEL:-Sendable customer pilot review zip}"
export AGENT_CAPSULE_SEND_REVIEW_FINAL_NOTE="${AGENT_CAPSULE_SEND_REVIEW_FINAL_NOTE:-Send the zip only. Customer pilot evidence is ready to review; founder-readiness is not claimed until the 25-30 external-review strict gate passes.}"

exec "$repo_root/scripts/send-founder-review.sh" "$@"
