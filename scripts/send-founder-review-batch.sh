#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
caller_cwd="$(pwd -P)"
agent_workdir="${AGENT_CAPSULE_AGENT_WORKDIR:-$caller_cwd}"
client_readiness_script="${AGENT_CAPSULE_CLIENT_READINESS_CHECK:-$repo_root/scripts/client-readiness-check.sh}"
batch_script="${AGENT_CAPSULE_CREATE_FOUNDER_REVIEW_BATCH:-$repo_root/scripts/create-founder-review-batch.py}"
export_script="${AGENT_CAPSULE_EXPORT_FOUNDER_REVIEW_PACKET:-$repo_root/scripts/export-founder-review-packet.py}"
verify_export_script="${AGENT_CAPSULE_VERIFY_FOUNDER_REVIEW_PACKET:-$repo_root/scripts/verify-founder-review-packet.py}"
send_readiness_script="${AGENT_CAPSULE_VERIFY_FOUNDER_REVIEW_SEND_READINESS:-$repo_root/scripts/verify-founder-review-send-readiness.py}"
send_batch_title="${AGENT_CAPSULE_SEND_REVIEW_BATCH_TITLE:-Founder review batch send}"
send_batch_readiness_label="${AGENT_CAPSULE_SEND_REVIEW_BATCH_READINESS_LABEL:-Running founder batch readiness gate...}"
send_batch_export_label="${AGENT_CAPSULE_SEND_REVIEW_BATCH_EXPORT_LABEL:-Exporting reviewer-scoped founder review zips...}"
send_batch_final_note="${AGENT_CAPSULE_SEND_REVIEW_BATCH_FINAL_NOTE:-Send one reviewer-scoped zip to each evaluator. Founder validation is not claimed until the strict 25-30 review gate passes.}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/send-founder-review-batch.sh --batch batch-1 --reviewers-file reviewers.csv -- <real-agent-command>

Creates a 25-30 reviewer founder/developer/customer-engineer packet batch:

  1. reject source-checkout examples, fixtures, placeholders, and other non-customer command markers
  2. validate the named external reviewer cohort before expensive readiness gates
  3. run the full client readiness gate once for the exact real agent command
  4. create one handoff, enterprise checklist, and feedback form per reviewer
  5. export one reviewer-scoped zip per evaluator
  6. verify every exported reviewer zip from the recipient side
  7. write an agent_capsule.founder_review_batch_send_receipt receipt
  8. write an agent_capsule.founder_review_send_readiness receipt/report

The reviewers file must contain named real external evaluators with a balanced
founder/operator, technical-builder, and buyer/security cohort. CSV supports:
slot,company,evaluator_name,role,evaluator_type

Options:
  --batch ID              Batch id. Defaults to batch-1.
  --reviewers-file PATH   CSV file with 25-30 named real reviewers.
  --batch-root DIR        Batch tracker/manifest root. Defaults under .agent-capsule/.
  --handoff-root DIR      Handoff packet root. Defaults under .agent-capsule/.
  --feedback-root DIR     Feedback form root. Defaults under .agent-capsule/.
  --product-reference REF Reviewed Agent Capsule checkout/tag/install reference.
  --export-output-dir DIR Directory for reviewer zip exports. Defaults under .agent-capsule/.
  --receipt-output PATH   Batch send receipt JSON path. Defaults under .agent-capsule/.
  --dry-run               Print the commands that would run, without executing.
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
    | sed -E 's/^$/batch/'
}

batch="batch-1"
reviewers_file=""
batch_root="$repo_root/.agent-capsule/founder-review-batches"
handoff_root="$repo_root/.agent-capsule/handoffs"
feedback_root="$repo_root/.agent-capsule/founder-feedback"
product_reference=""
export_output_dir="$repo_root/.agent-capsule/founder-review-exports"
receipt_output=""
dry_run=0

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
    --reviewers-file)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --reviewers-file." >&2
        usage >&2
        exit 2
      fi
      reviewers_file="$2"
      shift 2
      ;;
    --company)
      echo "Company-only batch input cannot produce a sendable founder review cohort." >&2
      echo "Use --reviewers-file with slot,company,evaluator_name,role,evaluator_type for 25-30 named external reviewers." >&2
      echo "For internal draft planning, use scripts/create-founder-review-batch.py --internal-draft instead." >&2
      exit 2
      ;;
    --batch-root)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --batch-root." >&2
        usage >&2
        exit 2
      fi
      batch_root="$2"
      shift 2
      ;;
    --handoff-root)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --handoff-root." >&2
        usage >&2
        exit 2
      fi
      handoff_root="$2"
      shift 2
      ;;
    --feedback-root)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --feedback-root." >&2
        usage >&2
        exit 2
      fi
      feedback_root="$2"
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
    --export-output-dir)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --export-output-dir." >&2
        usage >&2
        exit 2
      fi
      export_output_dir="$2"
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

agent_command=("$@")
if [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing real agent command after --." >&2
  usage >&2
  exit 2
fi

"$python_bin" "$repo_root/scripts/check-real-agent-command.py" -- "${agent_command[@]}"

if [[ ! -d "$agent_workdir" ]]; then
  echo "Agent command working directory does not exist: $agent_workdir" >&2
  exit 2
fi

if [[ -z "$reviewers_file" ]]; then
  echo "Founder batch send requires --reviewers-file with 25-30 named real reviewers." >&2
  echo "Company-only or newline company lists are draft-only and cannot pass the sendable cohort gate." >&2
  exit 2
fi

cd "$repo_root"

batch_slug="$(slugify "$batch")"
if [[ -z "$receipt_output" ]]; then
  receipt_output="$repo_root/.agent-capsule/founder-review-send-receipts/$(date -u +%Y%m%dT%H%M%SZ)-${batch_slug}.batch-send-receipt.json"
fi

git_commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || printf 'unknown')"
if [[ -z "$product_reference" ]]; then
  if [[ "$git_commit" != "unknown" ]]; then
    product_reference="Agent Capsule checkout at commit ${git_commit}"
  else
    product_reference="Agent Capsule checkout from the current working tree"
  fi
fi

readiness_command=("$client_readiness_script" -- "${agent_command[@]}")
batch_command=(
  "$python_bin" "$batch_script"
  --batch "$batch"
  --batch-root "$batch_root"
  --handoff-root "$handoff_root"
  --feedback-root "$feedback_root"
  --product-reference "$product_reference"
)
if [[ -n "$reviewers_file" ]]; then
  batch_command+=(--reviewers-file "$reviewers_file")
fi
cohort_preflight_command=("$python_bin" "$batch_script" --validate-cohort-only --batch "$batch")
if [[ -n "$reviewers_file" ]]; then
  cohort_preflight_command+=(--reviewers-file "$reviewers_file")
fi
batch_command_display=("${batch_command[@]}" --readiness-receipt "<generated-readiness-receipt>" -- "${agent_command[@]}")
batch_manifest="$batch_root/$batch_slug/manifest.json"
export_command=("$python_bin" "$export_script" --batch-manifest "$batch_manifest" --output-dir "$export_output_dir" --json)
verify_command_display=("$python_bin" "$verify_export_script" "<each-reviewer-zip>" --json)
send_readiness_command_display=(
  "$python_bin" "$send_readiness_script"
  --batch-manifest "$batch_manifest"
  --send-receipt "<batch-send-receipt>"
  --receipt-output "<send-readiness-receipt>"
  --output "<send-readiness-report>"
)

echo "$send_batch_title"
echo "Batch: $batch"
echo "Agent command: $(shell_join "${agent_command[@]}")"
echo "Agent command working directory: $agent_workdir"
echo "Reviewed product: $product_reference"
echo "Receipt type: agent_capsule.founder_review_batch_send_receipt"
echo
echo "1. Reviewer cohort preflight:"
echo "$(shell_join "${cohort_preflight_command[@]}")"
echo
echo "2. Readiness gate:"
echo "$(shell_join "${readiness_command[@]}")"
echo
echo "3. Batch packet generation:"
echo "$(shell_join "${batch_command_display[@]}")"
echo
echo "4. Reviewer-scoped zip export:"
echo "$(shell_join "${export_command[@]}")"
echo
echo "5. Recipient-side verification for every reviewer zip:"
echo "$(shell_join "${verify_command_display[@]}")"
echo
echo "6. Campaign send-readiness verification:"
echo "$(shell_join "${send_readiness_command_display[@]}")"

if [[ "$dry_run" -eq 1 ]]; then
  echo
  echo "Dry run complete. No reviewer cohort validation, readiness gate, batch packets, zip exports, or batch send receipt was created."
  exit 0
fi

tmp_dir="$repo_root/.agent-capsule/tmp"
mkdir -p "$tmp_dir"
batch_log="$(mktemp "$tmp_dir/send-founder-review-batch.XXXXXX")"
export_json_file="$(mktemp "$tmp_dir/send-founder-review-batch-export.XXXXXX")"
verification_json_file="$(mktemp "$tmp_dir/send-founder-review-batch-verification.XXXXXX")"
summary_dir="$repo_root/.agent-capsule/readiness-summaries"
receipt_dir="$repo_root/.agent-capsule/readiness-receipts"
preflight_receipt_dir="$repo_root/.agent-capsule/preflight-receipts"
mkdir -p "$summary_dir" "$receipt_dir" "$preflight_receipt_dir"
receipt_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
readiness_summary="$summary_dir/${receipt_stamp}-${batch_slug}.real-agent-summary.json"
readiness_receipt="$receipt_dir/${receipt_stamp}-${batch_slug}.json"
preflight_receipt="$preflight_receipt_dir/${receipt_stamp}-${batch_slug}.preflight.json"

echo
echo "Validating reviewer cohort before readiness gate..."
"${cohort_preflight_command[@]}" >/dev/null

echo
echo "$send_batch_readiness_label"
AGENT_CAPSULE_VERIFY_SUMMARY="$readiness_summary" \
  AGENT_CAPSULE_READINESS_RECEIPT="$readiness_receipt" \
  AGENT_CAPSULE_PREFLIGHT_RECEIPT="$preflight_receipt" \
  AGENT_CAPSULE_EVALUATION_COMPANY="$batch" \
  AGENT_CAPSULE_AGENT_WORKDIR="$agent_workdir" \
  "${readiness_command[@]}"
if [[ ! -f "$readiness_receipt" ]]; then
  echo "Client readiness gate did not write receipt: $readiness_receipt" >&2
  exit 1
fi
echo "Preflight receipt: $preflight_receipt"
echo "Real-agent verification summary: $readiness_summary"
echo "Client readiness receipt: $readiness_receipt"

batch_command+=(--readiness-receipt "$readiness_receipt" -- "${agent_command[@]}")

echo
echo "Creating 25-30 reviewer handoff batch..."
"${batch_command[@]}" | tee "$batch_log"

if [[ ! -f "$batch_manifest" ]]; then
  echo "Generated batch manifest does not exist: $batch_manifest" >&2
  exit 1
fi

echo
echo "$send_batch_export_label"
"${export_command[@]}" | tee "$export_json_file"

echo
echo "Verifying every exported reviewer zip..."
"$python_bin" - "$export_json_file" "$verification_json_file" "$python_bin" "$verify_export_script" <<'PY'
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

export_summary = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
output_path = Path(sys.argv[2])
python_bin = sys.argv[3]
verify_script = sys.argv[4]
items = []
for item in export_summary.get("exports") or []:
    zip_path = str(item.get("zip_path") or "")
    result = subprocess.run(
        [python_bin, verify_script, zip_path, "--json"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    try:
        verification = json.loads(result.stdout)
    except json.JSONDecodeError:
        verification = {
            "receipt_type": "agent_capsule.founder_review_packet_verification",
            "ok": False,
            "status": "failed",
            "error": result.stderr.strip() or result.stdout.strip(),
        }
    items.append({
        "slot": item.get("slot"),
        "company": item.get("company"),
        "zip_path": zip_path,
        "returncode": result.returncode,
        "verification": verification,
    })
failed = [item for item in items if item["returncode"] != 0 or item["verification"].get("ok") is not True]
payload = {
    "receipt_type": "agent_capsule.founder_review_batch_packet_verification",
    "receipt_version": 1,
    "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "status": "passed" if not failed else "failed",
    "reviewer_count": len(items),
    "failed_count": len(failed),
    "items": items,
}
output_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
if failed:
    raise SystemExit("one or more reviewer zip verifications failed")
print(json.dumps(payload, indent=2, sort_keys=True))
PY

"$python_bin" - "$receipt_output" "$batch" "$git_commit" "$batch_manifest" "$product_reference" "$export_json_file" "$verification_json_file" "$(shell_join "${agent_command[@]}")" "${agent_command[@]}" <<'PY'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

path = Path(sys.argv[1])
batch = sys.argv[2]
git_commit = sys.argv[3]
batch_manifest = sys.argv[4]
product_reference = sys.argv[5]
export_summary_path = Path(sys.argv[6])
verification_path = Path(sys.argv[7])
agent_command = sys.argv[8]
agent_command_argv = sys.argv[9:]
export_summary = json.loads(export_summary_path.read_text(encoding="utf-8"))
verification_summary = json.loads(verification_path.read_text(encoding="utf-8"))
if export_summary.get("export_type") != "agent_capsule.founder_review_batch_export":
    raise SystemExit("export did not produce agent_capsule.founder_review_batch_export")
if verification_summary.get("status") != "passed" or verification_summary.get("failed_count") != 0:
    raise SystemExit("batch reviewer zip verification did not pass")
manifest_payload = json.loads(Path(batch_manifest).read_text(encoding="utf-8"))
cohort_quality = manifest_payload.get("cohort_quality") or {}
if cohort_quality.get("status") != "passed":
    raise SystemExit("batch manifest cohort_quality must be passed before send receipt is written")
reviewer_count = int(export_summary.get("reviewer_count") or 0)
if reviewer_count < 25 or reviewer_count > 30:
    raise SystemExit("batch export reviewer_count must be 25-30")
zips = []
for item in export_summary.get("exports") or []:
    zip_path = str(item.get("zip_path") or "")
    if not zip_path or not Path(zip_path).exists():
        raise SystemExit("batch export zip missing: %s" % zip_path)
    zips.append({
        "slot": item.get("slot"),
        "company": item.get("company"),
        "zip_path": zip_path,
        "export_type": item.get("export_type"),
    })
reviewers = manifest_payload.get("reviewers")
if not isinstance(reviewers, list):
    raise SystemExit("batch manifest reviewers must be a list")
reviewer_by_slot = {
    str(reviewer.get("slot") or "").strip(): reviewer
    for reviewer in reviewers
    if isinstance(reviewer, dict) and str(reviewer.get("slot") or "").strip()
}
reviewer_send_plan = []
for item in zips:
    slot = str(item.get("slot") or "").strip()
    reviewer = reviewer_by_slot.get(slot, {})
    company = str(item.get("company") or reviewer.get("company") or "").strip()
    evaluator_name = str(reviewer.get("evaluator_name") or "").strip()
    reviewer_type = str(reviewer.get("evaluator_type") or reviewer.get("role") or "").strip()
    target = company or "the reviewer"
    if evaluator_name:
        target = "%s (%s)" % (target, evaluator_name)
    reviewer_send_plan.append({
        "slot": slot,
        "company": company,
        "evaluator_name": evaluator_name,
        "reviewer_type": reviewer_type,
        "zip_path": item["zip_path"],
        "send_message": (
            "Send only %s to %s with reviewed Agent Capsule product reference: %s. Ask them to unzip it, open START_HERE.md first, "
            "run the populated real-agent commands, complete the console evidence flow, "
            "and follow the requested return mode. Evidence-only return: generated .customer-return.zip plus "
            ".sha256 sidecar. Scored feedback return: generated review return zip plus .sha256 sidecar after feedback-form.md."
        ) % (item["zip_path"], target, product_reference),
        "expected_return": [
            "evidence-only: generated .customer-return.zip",
            "evidence-only: generated .customer-return.zip .sha256 sidecar",
            "scored feedback: generated review return zip",
            "scored feedback: generated review return zip .sha256 sidecar",
        ],
    })
if len(reviewer_send_plan) != len(zips):
    raise SystemExit("batch reviewer send plan must include one entry per reviewer zip")

payload = {
    "receipt_type": "agent_capsule.founder_review_batch_send_receipt",
    "receipt_version": 1,
    "status": "ready_to_send",
    "send_status": "ready_to_send_reviewer_zip_exports_created",
    "founder_validation_status": "not_claimed_until_25_qualified_real_agent_reviews",
    "batch": batch,
    "git_commit": git_commit,
    "reviewed_product_reference": product_reference,
    "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "gate": "scripts/send-founder-review-batch.sh",
    "agent_command": agent_command,
    "agent_command_argv": agent_command_argv,
    "batch_manifest": batch_manifest,
    "reviewer_count": reviewer_count,
    "cohort_quality": cohort_quality,
    "export_output_dir": export_summary.get("output_dir"),
    "operator_send_briefing": export_summary.get("operator_send_briefing_path"),
    "reviewer_zips": zips,
    "reviewer_send_plan": reviewer_send_plan,
    "reviewer_zip_verification": verification_summary,
    "reviewer_zip_verification_path": verification_path.as_posix(),
    "send_readiness_verifier": "scripts/verify-founder-review-send-readiness.py",
    "checks": [
        "shared real-agent command policy rejected source-checkout examples, fixtures, placeholders, and other non-customer command markers",
        "reviewer cohort preflight passed before the client readiness gate ran",
        "client readiness gate produced a same-command real-agent verification receipt",
        "create-founder-review-batch.py generated 25-30 ready_to_send reviewer packet sets",
        "create-founder-review-batch.py verified named external cohort mix before send",
        "export-founder-review-packet.py created one reviewer-scoped zip per evaluator",
        "verify-founder-review-packet.py re-verified every reviewer-scoped zip from the recipient side",
        "verify-founder-review-send-readiness.py writes a campaign send-readiness receipt before external sending",
        "individual zips exclude the full batch manifest and other reviewer entries",
    ],
    "send_only": [
        "one reviewer zip per evaluator",
    ],
    "operator_next_steps": [
        "send exactly one reviewer_send_plan zip to each matching evaluator",
        "include reviewed_product_reference beside each reviewer zip in the secure send channel",
        "tell each evaluator to open packet-local START_HERE.md first",
        "choose evidence-only or scored feedback before sending each packet",
        "collect only the files listed for that review type in return_contract",
        "intake each returned zip with scripts/intake-founder-review-return.py before scoring",
        "run scripts/founder-review-status.py after each intake",
        "do not claim founder readiness until strict_claim_gate writes a claim receipt",
    ],
    "expected_reviewer_return": [
        "evidence-only: generated .customer-return.zip",
        "evidence-only: generated .customer-return.zip .sha256 sidecar",
        "scored feedback: generated review return zip",
        "scored feedback: generated review return zip .sha256 sidecar",
    ],
    "return_contract": [
        {
            "review_type": "evidence_only",
            "expected_files": [
                "generated .customer-return.zip",
                "generated .customer-return.zip .sha256 sidecar",
            ],
            "operator_action": "run verify-customer-return-package.py, then store customer-safe evidence; do not score it as founder feedback",
        },
        {
            "review_type": "scored_founder_customer_feedback",
            "expected_files": [
                "generated review return zip",
                "generated review return zip .sha256 sidecar",
            ],
            "operator_action": "run intake-founder-review-return.py, founder-review-status.py, and strict scoring before counting it",
        },
    ],
    "do_not_send": [
        "full batch manifest to individual reviewers",
        "private review links",
        "review access JWTs or bearer tokens",
        "raw .agent-capsule review session directories",
        "encrypted payload sidecars",
        "local service logs",
        "private keys or signing secrets",
        "internal draft packets",
    ],
    "strict_claim_gate": "bash scripts/score-founder-review-batch.sh --batch %s" % batch,
}
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

send_readiness_receipt="${receipt_output%.json}.send-readiness.json"
send_readiness_report="${receipt_output%.json}.send-readiness.md"

echo
echo "Writing founder review campaign send-readiness receipt..."
"$python_bin" "$send_readiness_script" \
  --batch-manifest "$batch_manifest" \
  --send-receipt "$receipt_output" \
  --receipt-output "$send_readiness_receipt" \
  --output "$send_readiness_report"

echo
echo "Reviewer zip output directory: $("$python_bin" - "$export_json_file" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["output_dir"])
PY
)"
echo "Operator send briefing: $("$python_bin" - "$export_json_file" <<'PY'
import json, sys
print(json.load(open(sys.argv[1])).get("operator_send_briefing_path") or "")
PY
)"
echo "Batch send receipt: $receipt_output"
echo "Campaign send-readiness receipt: $send_readiness_receipt"
echo "Campaign send-readiness report: $send_readiness_report"
echo "Reviewed product reference: $product_reference"
echo "Final send checklist: open $send_readiness_report, then send one verified reviewer-scoped zip to each evaluator listed in reviewer_send_plan."
echo "Reviewer send plan: open $receipt_output or $send_readiness_report and send each reviewer_send_plan zip to the matching evaluator."
echo "Status: ready_to_send_reviewer_zip_exports_created"
echo "$send_batch_final_note"
