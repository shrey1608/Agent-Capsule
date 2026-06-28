#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
caller_cwd="$(pwd -P)"
agent_workdir="${AGENT_CAPSULE_AGENT_WORKDIR:-$caller_cwd}"
prepare_script="${AGENT_CAPSULE_PREPARE_FOUNDER_HANDOFF:-$repo_root/scripts/prepare-founder-handoff.sh}"
create_script="${AGENT_CAPSULE_CREATE_FOUNDER_HANDOFF_PACKET:-$repo_root/scripts/create-founder-handoff-packet.py}"
export_script="${AGENT_CAPSULE_EXPORT_FOUNDER_REVIEW_PACKET:-$repo_root/scripts/export-founder-review-packet.py}"
verify_export_script="${AGENT_CAPSULE_VERIFY_FOUNDER_REVIEW_PACKET:-$repo_root/scripts/verify-founder-review-packet.py}"
send_readiness_script="${AGENT_CAPSULE_VERIFY_FOUNDER_REVIEW_SEND_READINESS:-$repo_root/scripts/verify-founder-review-send-readiness.py}"
handoff_output_root="${AGENT_CAPSULE_FOUNDER_HANDOFF_OUTPUT_ROOT:-}"
send_review_title="${AGENT_CAPSULE_SEND_REVIEW_TITLE:-Founder review send packet}"
send_review_running_label="${AGENT_CAPSULE_SEND_REVIEW_RUNNING_LABEL:-Running founder handoff packet step...}"
send_review_export_label="${AGENT_CAPSULE_SEND_REVIEW_EXPORT_LABEL:-Exporting safe founder review zip...}"
send_review_verify_label="${AGENT_CAPSULE_SEND_REVIEW_VERIFY_LABEL:-Verifying exported founder review zip...}"
send_review_zip_label="${AGENT_CAPSULE_SEND_REVIEW_ZIP_LABEL:-Sendable founder review zip}"
send_review_final_note="${AGENT_CAPSULE_SEND_REVIEW_FINAL_NOTE:-Send the zip only. Founder validation is not claimed until the 25-30 external-review strict gate passes.}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/send-founder-review.sh --company "Company" -- <real-agent-command>

Creates the sendable founder/customer review packet for one real local agent:

  1. reject source-checkout examples, fixtures, placeholders, and other non-customer command markers
  2. run the full client readiness gate or validate a passed receipt for the exact command and commit
  3. create the company-specific handoff packet, checklist, manifest, and feedback form
  4. export a share-safe zip that excludes local JWTs, tokens, logs, and payload sidecars
  5. verify the exported zip from the recipient side
  6. write an agent_capsule.founder_review_send_receipt receipt
  7. write an agent_capsule.founder_review_send_readiness receipt/report

Send the zip printed by this command. Do not send raw .agent-capsule review
session directories, private review links, encrypted payload sidecars, local
service logs, private keys, signing secrets, or internal draft packets.

Options:
  --company NAME          Company or evaluator name for the handoff packet.
  --feedback-batch ID     Feedback batch directory. Defaults to batch-1.
  --feedback-id ID        Feedback form filename stem, for example founder-001.
  --product-reference REF Reviewed Agent Capsule checkout/tag/install reference.
  --readiness-receipt PATH Reuse a passed client-readiness-check receipt for the
                          same command and commit instead of rerunning the gate.
  --export-output-dir DIR Directory for share-safe zip exports. Defaults under .agent-capsule/.
  --receipt-output PATH   Send receipt JSON path. Defaults under .agent-capsule/.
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
    | sed -E 's/^$/company/'
}

company=""
feedback_batch="batch-1"
feedback_id=""
product_reference=""
readiness_receipt=""
export_output_dir="$repo_root/.agent-capsule/founder-review-exports"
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
    --readiness-receipt)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --readiness-receipt." >&2
        usage >&2
        exit 2
      fi
      readiness_receipt="$2"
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

if [[ ! -d "$agent_workdir" ]]; then
  echo "Agent command working directory does not exist: $agent_workdir" >&2
  exit 2
fi

cd "$repo_root"

company_slug="$(slugify "$company")"
if [[ -z "$receipt_output" ]]; then
  receipt_output="$repo_root/.agent-capsule/founder-review-send-receipts/$(date -u +%Y%m%dT%H%M%SZ)-${company_slug}.send-receipt.json"
fi

git_commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || printf 'unknown')"
if [[ -z "$product_reference" ]]; then
  if [[ "$git_commit" != "unknown" ]]; then
    product_reference="Agent Capsule checkout at commit ${git_commit}"
  else
    product_reference="Agent Capsule checkout from the current working tree"
  fi
fi

if [[ -n "$readiness_receipt" ]]; then
  if [[ "$git_commit" == "unknown" ]]; then
    echo "Cannot reuse --readiness-receipt because the current git commit could not be determined." >&2
    exit 1
  fi
  "$python_bin" - "$readiness_receipt" "$git_commit" <<'PY'
import json
import sys
from pathlib import Path

receipt_path = Path(sys.argv[1])
current_git_commit = sys.argv[2]
try:
    payload = json.loads(receipt_path.read_text(encoding="utf-8"))
except FileNotFoundError as exc:
    raise SystemExit("Readiness receipt does not exist: %s" % receipt_path) from exc
except json.JSONDecodeError as exc:
    raise SystemExit("Readiness receipt is not valid JSON: %s" % receipt_path) from exc
receipt_git_commit = str(payload.get("git_commit") or "").strip()
if receipt_git_commit != current_git_commit:
    raise SystemExit(
        "Readiness receipt %s was generated for git_commit %s, but the current checkout is %s"
        % (receipt_path, receipt_git_commit or "<missing>", current_git_commit)
    )
PY
fi

if [[ -n "$readiness_receipt" ]]; then
  handoff_command=("$python_bin" "$create_script" --company "$company" --feedback-batch "$feedback_batch")
  if [[ -n "$handoff_output_root" ]]; then
    handoff_command+=(--output-root "$handoff_output_root")
  fi
  if [[ -n "$feedback_id" ]]; then
    handoff_command+=(--feedback-id "$feedback_id")
  fi
  handoff_command+=(--product-reference "$product_reference")
  handoff_command+=(--readiness-receipt "$readiness_receipt" -- "${agent_command[@]}")
  handoff_step_title="Receipt-verified handoff packet"
else
  handoff_command=("$prepare_script" --company "$company" --feedback-batch "$feedback_batch")
  if [[ -n "$feedback_id" ]]; then
    handoff_command+=(--feedback-id "$feedback_id")
  fi
  handoff_command+=(--product-reference "$product_reference")
  handoff_command+=(-- "${agent_command[@]}")
  handoff_step_title="Handoff gate"
fi

export_command_display=("$python_bin" "$export_script" --manifest "<generated-handoff-manifest>" --output-dir "$export_output_dir" --json)
verify_command_display=("$python_bin" "$verify_export_script" "<exported-zip>" --json)
send_readiness_command_display=(
  "$python_bin" "$send_readiness_script"
  --manifest "<generated-handoff-manifest>"
  --send-receipt "<send-receipt>"
  --receipt-output "<send-readiness-receipt>"
  --output "<send-readiness-report>"
)

echo "$send_review_title"
echo "Company: $company"
echo "Agent command: $(shell_join "${agent_command[@]}")"
echo "Agent command working directory: $agent_workdir"
echo "Reviewed product: $product_reference"
echo "Receipt type: agent_capsule.founder_review_send_receipt"
if [[ -n "$readiness_receipt" ]]; then
  echo "Readiness receipt: $readiness_receipt"
fi
echo
echo "1. $handoff_step_title:"
echo "$(shell_join "${handoff_command[@]}")"
echo
echo "2. Safe zip export:"
echo "$(shell_join "${export_command_display[@]}")"
echo
echo "3. Recipient-side packet verification:"
echo "$(shell_join "${verify_command_display[@]}")"
echo
echo "4. Send-readiness verification:"
echo "$(shell_join "${send_readiness_command_display[@]}")"

if [[ "$dry_run" -eq 1 ]]; then
  echo
  echo "Dry run complete. No handoff packet, zip export, or send receipt was created."
  exit 0
fi

tmp_dir="$repo_root/.agent-capsule/tmp"
mkdir -p "$tmp_dir"
prepare_log="$(mktemp "$tmp_dir/send-founder-review-handoff.XXXXXX")"
export_json_file="$(mktemp "$tmp_dir/send-founder-review-export.XXXXXX")"
verification_json_file="$(mktemp "$tmp_dir/send-founder-review-verification.XXXXXX")"

echo
echo "$send_review_running_label"
AGENT_CAPSULE_AGENT_WORKDIR="$agent_workdir" "${handoff_command[@]}" | tee "$prepare_log"

manifest_path="$("$python_bin" - "$prepare_log" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
manifest = ""
for line in path.read_text(encoding="utf-8").splitlines():
    if line.startswith("Manifest:"):
        manifest = line.split(":", 1)[1].strip()
if not manifest:
    raise SystemExit("prepare-founder-handoff output did not include a Manifest: line")
print(manifest)
PY
)"

if [[ ! -f "$manifest_path" ]]; then
  echo "Generated handoff manifest does not exist: $manifest_path" >&2
  exit 1
fi

echo
echo "$send_review_export_label"
"$python_bin" "$export_script" --manifest "$manifest_path" --output-dir "$export_output_dir" --json | tee "$export_json_file"

zip_path="$("$python_bin" - "$export_json_file" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if payload.get("export_type") != "agent_capsule.founder_review_packet_export":
    raise SystemExit("export did not produce agent_capsule.founder_review_packet_export")
zip_path = str(payload.get("zip_path") or "")
if not zip_path:
    raise SystemExit("export did not return zip_path")
print(zip_path)
PY
)"

operator_briefing_path="$("$python_bin" - "$export_json_file" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(str(payload.get("operator_send_briefing_path") or ""))
PY
)"

if [[ ! -f "$zip_path" ]]; then
  echo "Exported founder review zip does not exist: $zip_path" >&2
  exit 1
fi
if [[ -z "$operator_briefing_path" || ! -f "$operator_briefing_path" ]]; then
  echo "Operator send briefing does not exist: $operator_briefing_path" >&2
  exit 1
fi

echo
echo "$send_review_verify_label"
"$python_bin" "$verify_export_script" "$zip_path" --json | tee "$verification_json_file"
"$python_bin" - "$verification_json_file" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if payload.get("receipt_type") != "agent_capsule.founder_review_packet_verification":
    raise SystemExit("verification did not produce agent_capsule.founder_review_packet_verification")
if payload.get("ok") is not True:
    raise SystemExit("exported founder review packet verification failed")
PY

mkdir -p "$(dirname "$receipt_output")"
started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

"$python_bin" - "$receipt_output" "$company" "$git_commit" "$started_at" "$manifest_path" "$zip_path" "$operator_briefing_path" "$export_json_file" "$verification_json_file" "$readiness_receipt" "$(shell_join "${handoff_command[@]}")" "$product_reference" "$(shell_join "${agent_command[@]}")" "${agent_command[@]}" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
company = sys.argv[2]
git_commit = sys.argv[3]
generated_at = sys.argv[4]
manifest_path = sys.argv[5]
zip_path = sys.argv[6]
operator_briefing_path = sys.argv[7]
export_summary_path = Path(sys.argv[8])
verification_path = Path(sys.argv[9])
readiness_receipt = sys.argv[10] or None
handoff_command = sys.argv[11]
product_reference = sys.argv[12]
agent_command = sys.argv[13]
agent_command_argv = sys.argv[14:]
export_summary = json.loads(export_summary_path.read_text(encoding="utf-8"))
verification = json.loads(verification_path.read_text(encoding="utf-8"))

payload = {
    "receipt_type": "agent_capsule.founder_review_send_receipt",
    "receipt_version": 1,
    "status": "ready_to_send",
    "send_status": "ready_to_send_zip_export_created",
    "founder_validation_status": "not_claimed_until_25_qualified_real_agent_reviews",
    "company": company,
    "git_commit": git_commit,
    "reviewed_product_reference": product_reference,
    "generated_at": generated_at,
    "gate": "scripts/send-founder-review.sh",
    "agent_command": agent_command,
    "agent_command_argv": agent_command_argv,
    "readiness_receipt": readiness_receipt,
    "handoff_command": handoff_command,
    "handoff_manifest": manifest_path,
    "sendable_zip": zip_path,
    "operator_send_briefing": operator_briefing_path,
    "founder_send_message": (
        "Send only %s to %s with reviewed Agent Capsule product reference: %s. Ask them to unzip it, open START_HERE.md first, run the populated real-agent commands, "
        "and complete the console evidence flow. For evidence-only review, they should return only the generated "
        ".customer-return.zip plus its .sha256 sidecar. For scored feedback, they should fill feedback-form.md "
        "and return only the generated review return zip plus its .sha256 sidecar."
    ) % (zip_path, company, product_reference),
    "operator_next_steps": [
        "send only sendable_zip to the reviewer",
        "include reviewed_product_reference beside the packet zip in the secure send channel",
        "tell the reviewer to open packet-local START_HERE.md first",
        "choose evidence-only or scored feedback before sending",
        "collect only the files listed for that review type in return_contract",
        "intake the returned zip with scripts/intake-founder-review-return.py before scoring",
        "do not claim founder readiness until scripts/score-founder-review-batch.sh writes a claim receipt",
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
    "export": export_summary,
    "export_verification": verification,
    "export_verification_path": verification_path.as_posix(),
    "checks": [
        "shared real-agent command policy rejected source-checkout examples, fixtures, placeholders, and other non-customer command markers",
        "the handoff step either ran prepare-founder-handoff.sh or validated an existing client readiness receipt with create-founder-handoff-packet.py for the exact command",
        "export-founder-review-packet.py scanned the packet for private review links, JWTs, bearer/evaluation/session tokens, private keys, logs, and encrypted payload sidecars",
        "verify-founder-review-packet.py re-verified the exported zip from the recipient side",
        "sendable zip exists and includes an agent_capsule.founder_review_packet_export manifest",
    ],
    "send_only": [
        "sendable_zip",
        "START_HERE.md",
        "handoff.md",
        "ENTERPRISE_REVIEW_CHECKLIST.md",
        "feedback-form.md",
        "manifest.json",
        "EXPORT_MANIFEST.json",
    ],
    "do_not_send": [
        "private review links",
        "review access JWTs or bearer tokens",
        "raw .agent-capsule review session directories",
        "encrypted payload sidecars",
        "local service logs",
        "private keys or signing secrets",
        "internal draft packets",
    ],
    "not_a_substitute_for": [
        "25-30 distinct external founder/developer/customer-engineer evaluations",
        "strict founder-feedback-summary.py claim receipt with verified same-session artifacts",
        "third-party TRACE/cMCP/hardware certification claims",
    ],
}
path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

send_readiness_receipt="${receipt_output%.json}.send-readiness.json"
send_readiness_report="${receipt_output%.json}.send-readiness.md"

echo
echo "Writing founder review send-readiness receipt..."
"$python_bin" "$send_readiness_script" \
  --manifest "$manifest_path" \
  --send-receipt "$receipt_output" \
  --receipt-output "$send_readiness_receipt" \
  --output "$send_readiness_report"

echo
echo "$send_review_zip_label: $zip_path"
echo "Operator send briefing: $operator_briefing_path"
echo "Send receipt: $receipt_output"
echo "Send-readiness receipt: $send_readiness_receipt"
echo "Send-readiness report: $send_readiness_report"
echo "Reviewed product reference: $product_reference"
echo "Final send checklist: open $send_readiness_report, then send the verified zip listed in reviewer_send_plan."
echo "Founder send message: Send only $zip_path to $company with reviewed Agent Capsule product reference: $product_reference. Ask them to unzip it, open START_HERE.md first, run the populated real-agent commands, and complete the console evidence flow. Evidence-only return: .customer-return.zip plus .sha256 sidecar. Scored feedback return: generated review return zip plus .sha256 sidecar after feedback-form.md."
echo "Status: ready_to_send_zip_export_created"
echo "$send_review_final_note"
