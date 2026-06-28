#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
scorer_script="${AGENT_CAPSULE_FOUNDER_FEEDBACK_SUMMARY:-$repo_root/scripts/founder-feedback-summary.py}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/score-founder-review-batch.sh --batch batch-1

Scores returned founder/developer/customer-engineer feedback forms with the
strict real-agent gate. This is the post-send review loop:

  1. discover returned feedback forms for the batch
  2. write a markdown summary report
  3. write an actionable repeated-issue fix backlog
  4. verify artifact files, .sha256 sidecars, and real-agent verification summaries
  5. write an agent_capsule.founder_review_loop_receipt
  6. write an agent_capsule.founder_readiness_claim_receipt only when claimable

This exits non-zero until the verified 25-review gate is claimable. Use the
written loop receipt and fix backlog to decide whether to collect more reviews,
fix repeated issues, or rerun the same batch after fixes.

Options:
  --batch ID                   Batch id. Defaults to batch-1.
  --input-dir DIR              Feedback form directory. Defaults to .agent-capsule/founder-feedback/<batch>.
  --artifact-root DIR          Root for resolving artifact paths. Defaults to repository root.
  --batch-manifest PATH        Batch manifest. Defaults to .agent-capsule/founder-review-batches/<batch>/manifest.json.
  --summary-output PATH        Markdown summary output path.
  --backlog-output PATH        Fix backlog JSON output path.
  --resolved-backlog PATH      Resolved repeated-issue backlog receipt.
  --verify-backlog-fixes       Verify resolved backlog artifact hashes before closing issue themes.
  --claim-receipt-output PATH  Verified claim receipt output path.
  --loop-receipt-output PATH   Review loop receipt output path.
  --json-summary-output PATH   Raw scorer JSON summary path.
  -h, --help                   Show this help.
EOF
}

slugify() {
  printf '%s' "$1" \
    | tr '[:upper:]' '[:lower:]' \
    | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//' \
    | sed -E 's/^$/batch/'
}

batch="batch-1"
input_dir=""
artifact_root="$repo_root"
batch_manifest=""
summary_output=""
backlog_output=""
resolved_backlog=""
verify_backlog_fixes=0
claim_receipt_output=""
loop_receipt_output=""
json_summary_output=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --batch)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --batch." >&2
        usage >&2
        exit 2
      fi
      batch="$2"
      shift 2
      ;;
    --input-dir)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --input-dir." >&2
        usage >&2
        exit 2
      fi
      input_dir="$2"
      shift 2
      ;;
    --artifact-root)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --artifact-root." >&2
        usage >&2
        exit 2
      fi
      artifact_root="$2"
      shift 2
      ;;
    --batch-manifest)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --batch-manifest." >&2
        usage >&2
        exit 2
      fi
      batch_manifest="$2"
      shift 2
      ;;
    --summary-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --summary-output." >&2
        usage >&2
        exit 2
      fi
      summary_output="$2"
      shift 2
      ;;
    --backlog-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --backlog-output." >&2
        usage >&2
        exit 2
      fi
      backlog_output="$2"
      shift 2
      ;;
    --resolved-backlog)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --resolved-backlog." >&2
        usage >&2
        exit 2
      fi
      resolved_backlog="$2"
      shift 2
      ;;
    --verify-backlog-fixes)
      verify_backlog_fixes=1
      shift
      ;;
    --claim-receipt-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --claim-receipt-output." >&2
        usage >&2
        exit 2
      fi
      claim_receipt_output="$2"
      shift 2
      ;;
    --loop-receipt-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --loop-receipt-output." >&2
        usage >&2
        exit 2
      fi
      loop_receipt_output="$2"
      shift 2
      ;;
    --json-summary-output)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --json-summary-output." >&2
        usage >&2
        exit 2
      fi
      json_summary_output="$2"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

cd "$repo_root"

batch_slug="$(slugify "$batch")"
if [[ -z "$input_dir" ]]; then
  input_dir="$repo_root/.agent-capsule/founder-feedback/$batch_slug"
fi
if [[ -z "$batch_manifest" ]]; then
  batch_manifest="$repo_root/.agent-capsule/founder-review-batches/$batch_slug/manifest.json"
  artifact_root_manifest="$artifact_root/.agent-capsule/founder-review-batches/$batch_slug/manifest.json"
  if [[ ! -f "$batch_manifest" && -f "$artifact_root_manifest" ]]; then
    batch_manifest="$artifact_root_manifest"
  fi
fi
if [[ -z "$summary_output" ]]; then
  summary_output="$repo_root/.agent-capsule/founder-feedback/${batch_slug}-summary.md"
fi
if [[ -z "$backlog_output" ]]; then
  backlog_output="$repo_root/.agent-capsule/founder-feedback/${batch_slug}-fix-backlog.json"
fi
if [[ -z "$claim_receipt_output" ]]; then
  claim_receipt_output="$repo_root/.agent-capsule/founder-feedback/${batch_slug}-claim-receipt.json"
fi
if [[ -z "$loop_receipt_output" ]]; then
  loop_receipt_output="$repo_root/.agent-capsule/founder-feedback/${batch_slug}-review-loop-receipt.json"
fi
if [[ -z "$json_summary_output" ]]; then
  json_summary_output="$repo_root/.agent-capsule/founder-feedback/${batch_slug}-summary.json"
fi

if [[ -n "$resolved_backlog" && "$verify_backlog_fixes" -ne 1 ]]; then
  echo "--resolved-backlog requires --verify-backlog-fixes so repeated issue closure is hash-verified." >&2
  exit 2
fi

mkdir -p "$(dirname "$summary_output")" "$(dirname "$backlog_output")" "$(dirname "$claim_receipt_output")" "$(dirname "$loop_receipt_output")" "$(dirname "$json_summary_output")"
stderr_output="$repo_root/.agent-capsule/tmp/${batch_slug}-founder-review-loop.stderr"
mkdir -p "$(dirname "$stderr_output")"

echo "Founder review batch scoring"
echo "Batch: $batch_slug"
echo "Input: $input_dir"
echo "Artifact root: $artifact_root"
echo "Batch manifest: $batch_manifest"
echo "Summary: $summary_output"
echo "Backlog: $backlog_output"
if [[ -n "$resolved_backlog" ]]; then
  echo "Resolved backlog: $resolved_backlog"
fi
echo "Claim receipt: $claim_receipt_output"
echo "Loop receipt: $loop_receipt_output"
echo

if [[ -f "$claim_receipt_output" ]]; then
  rm -f "$claim_receipt_output"
fi

set +e
scorer_command=(
  "$python_bin" "$scorer_script"
  --input-dir "$input_dir"
  --output "$summary_output"
  --backlog-output "$backlog_output"
  --verify-artifacts
  --require-verification-summary
  --artifact-root "$artifact_root"
  --batch-manifest "$batch_manifest"
  --claim-receipt-output "$claim_receipt_output"
  --strict
  --json
)
if [[ -n "$resolved_backlog" ]]; then
  scorer_command+=(--resolved-backlog "$resolved_backlog")
fi
if [[ "$verify_backlog_fixes" -eq 1 ]]; then
  scorer_command+=(--verify-backlog-fixes)
fi
"${scorer_command[@]}" \
  >"$json_summary_output" \
  2>"$stderr_output"
scorer_status=$?
set -e

"$python_bin" - "$loop_receipt_output" "$batch_slug" "$input_dir" "$artifact_root" "$batch_manifest" "$summary_output" "$backlog_output" "$resolved_backlog" "$verify_backlog_fixes" "$claim_receipt_output" "$json_summary_output" "$stderr_output" "$scorer_status" <<'PY'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

path = Path(sys.argv[1])
batch = sys.argv[2]
input_dir = sys.argv[3]
artifact_root = sys.argv[4]
batch_manifest = sys.argv[5]
summary_output = sys.argv[6]
backlog_output = sys.argv[7]
resolved_backlog = sys.argv[8]
verify_backlog_fixes = sys.argv[9] == "1"
claim_receipt_output = sys.argv[10]
json_summary_output = Path(sys.argv[11])
stderr_output = Path(sys.argv[12])
scorer_status = int(sys.argv[13])

summary = json.loads(json_summary_output.read_text(encoding="utf-8"))
backlog = json.loads(Path(backlog_output).read_text(encoding="utf-8")) if Path(backlog_output).exists() else {}
claim_receipt_exists = scorer_status == 0 and Path(claim_receipt_output).exists()
ok_to_claim = bool(summary.get("ok_to_claim_founder_readiness")) and claim_receipt_exists and scorer_status == 0
if ok_to_claim:
    status = "verified_founder_ready"
elif summary.get("metrics", {}).get("forms_found", 0) < summary.get("thresholds", {}).get("completed_real_evaluations", 25):
    status = "more_reviews_required"
elif backlog.get("open_repeated_issue_count", 0):
    status = "fixes_required_before_next_batch"
else:
    status = "not_claimable"

payload = {
    "receipt_type": "agent_capsule.founder_review_loop_receipt",
    "receipt_version": 1,
    "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "batch": batch,
    "status": status,
    "ok_to_claim_founder_readiness": ok_to_claim,
    "scorer_exit_code": scorer_status,
    "input_dir": input_dir,
    "artifact_root": artifact_root,
    "batch_manifest": batch_manifest,
    "summary_output": summary_output,
    "backlog_output": backlog_output,
    "resolved_backlog": resolved_backlog or None,
    "verify_backlog_fixes": verify_backlog_fixes,
    "claim_receipt_output": claim_receipt_output if claim_receipt_exists else None,
    "json_summary_output": str(json_summary_output),
    "stderr_output": str(stderr_output),
    "metrics": summary.get("metrics", {}),
    "gates": summary.get("gates", {}),
    "claim_readiness_blockers": summary.get("claim_readiness_blockers", []),
    "open_repeated_issue_count": backlog.get("open_repeated_issue_count", 0),
    "resolved_repeated_issue_count": backlog.get("resolved_repeated_issue_count", 0),
    "resolved_backlog_verification": summary.get("resolved_backlog_verification"),
    "fix_backlog_type": backlog.get("backlog_type"),
    "next_action": (
        "Founder readiness can be claimed from the written claim receipt."
        if ok_to_claim
        else "Collect missing reviews, fix repeated issue themes, or rerun the same reviewers after fixes; do not claim founder readiness."
    ),
}
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

echo "Loop receipt: $loop_receipt_output"
if [[ "$scorer_status" -eq 0 && -f "$claim_receipt_output" ]]; then
  echo "Founder readiness claim receipt: $claim_receipt_output"
else
  echo "Founder readiness claim receipt: not written"
fi
echo "Scorer exit code: $scorer_status"

if [[ "$scorer_status" -ne 0 ]]; then
  cat "$stderr_output" >&2
fi
exit "$scorer_status"
