#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
asset_script="${AGENT_CAPSULE_CREATE_ENTERPRISE_PILOT_ASSETS:-$repo_root/scripts/create-enterprise-pilot-assets.py}"
pilot_script="${AGENT_CAPSULE_ENTERPRISE_PILOT_CHECK:-$repo_root/scripts/enterprise-pilot-check.sh}"
buyer_script="${AGENT_CAPSULE_CREATE_ENTERPRISE_BUYER_PACKET:-$repo_root/scripts/create-enterprise-buyer-packet.sh}"
buyer_verify_script="${AGENT_CAPSULE_VERIFY_ENTERPRISE_BUYER_PACKET:-$repo_root/scripts/verify-enterprise-buyer-packet.py}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/send-enterprise-pilot-review.sh --agent-name "Agent" --container-digest sha256:<64 hex> --destination ID:TYPE:DOMAIN:RISK --model-provider "Provider" --model "model" -- <real-agent-command>

Creates the sendable enterprise pilot review packet for one real local agent:

  1. reject source-checkout examples, fixtures, placeholders, and other non-customer command markers
  2. create committed enterprise pilot assets with create-enterprise-pilot-assets.py
  3. run the strict manifest-bound real-agent gate with enterprise-pilot-check.sh
  4. create the enterprise buyer packet with create-enterprise-buyer-packet.sh --require-enterprise-ready
  5. verify the final zip with verify-enterprise-buyer-packet.py
  6. write an agent_capsule.enterprise_pilot_review_send_receipt receipt

Send only the enterprise buyer zip printed by this command. Do not send raw
.agent-capsule review session directories, private review links, review access
JWTs, bearer tokens, encrypted payload sidecars, local service logs, or signing secrets.

Options:
  --agent-name NAME              Real pilot agent name.
  --agent-version VERSION        Agent version. Defaults to 0.1.0.
  --owner NAME                   Owner for generated policy metadata.
  --source-dir DIR               Source directory for capsule build input.
  --output-root DIR              Wrapper run output root. Defaults under .agent-capsule/.
  --asset-output-dir DIR         Generated asset directory.
  --policy-output PATH           Generated policy path.
  --manifest-output PATH         Generated signed manifest path.
  --build-report-output PATH     Generated build report path.
  --language NAME                python, typescript, java, go, or rust.
  --runtime-version VERSION      Runtime version for manifest metadata.
  --sdk-version VERSION          SDK version for manifest metadata.
  --container-digest DIGEST      Required immutable pilot image digest, sha256:<64 hex>.
  --destination ID:TYPE:DOMAIN:RISK
                                Repeat for each declared destination.
  --allowed-data ID=a,b          Repeat for declared allowed data classes.
  --redact-data ID=a,b           Repeat for data classes redacted by policy.
  --require-approval-data ID=a,b Repeat for data classes requiring approval.
  --model-provider NAME          Model provider for manifest metadata.
  --model NAME                   Model name for manifest metadata.
  --required-secret NAME         Repeat for required secret names.
  --usage-meter NAME:UNIT        Repeat for usage meters.
  --signing-key VALUE            Optional manifest signing key; hidden from receipts.
  --key-id ID                    Manifest signing key id.
  --trust-record-signing-secret SECRET
                                Optional private conformance secret; hidden from receipts.
  --trust-record-ed25519-public-key PATH
                                Optional public key for buyer-side trust-record signature verification.
  --require-public-signature    Refuse the send unless the final buyer zip verifies with packet-local public signature evidence.
                                Automatically enabled when --trust-record-ed25519-public-key or AGENT_CAPSULE_TRUST_RECORD_ED25519_PUBLIC_KEY is set.
  --verify-agentrust-public-baseline
                                Record and require live public AgentTrust GitHub baseline verification in the buyer packet.
  --external-assurance-evidence PATH
                                Optional agent_capsule.external_assurance_evidence.v1 JSON from create-external-assurance-evidence.py.
  --buyer-output-root DIR        Enterprise buyer packet output root.
  --buyer-receipt-output PATH    Enterprise buyer packet receipt path.
  --receipt-output PATH          Wrapper send receipt path.
  --dry-run                      Print commands without executing.
  -h, --help                     Show this help.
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
    | sed -E 's/^$/agent/'
}

abs_under_repo() {
  if [[ "$1" == /* ]]; then
    printf '%s' "$1"
  else
    printf '%s/%s' "$repo_root" "$1"
  fi
}

agent_name=""
agent_version="0.1.0"
owner=""
source_dir=""
output_root="$repo_root/.agent-capsule/enterprise-pilot-review-sends"
asset_output_dir=""
policy_output=""
manifest_output=""
build_report_output=""
language=""
runtime_version=""
sdk_version=""
container_digest=""
destinations=()
allowed_data=()
redact_data=()
approval_data=()
model_provider=""
model=""
required_secrets=()
usage_meters=()
signing_key=""
key_id=""
trust_record_signing_secret=""
trust_record_ed25519_public_key="${AGENT_CAPSULE_TRUST_RECORD_ED25519_PUBLIC_KEY:-}"
require_public_signature=0
verify_agentrust_public_baseline=0
external_assurance_evidence="${AGENT_CAPSULE_EXTERNAL_ASSURANCE:-}"
buyer_output_root=""
buyer_receipt_output=""
receipt_output=""
dry_run=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --agent-name)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --agent-name." >&2; usage >&2; exit 2; }
      agent_name="$2"
      shift 2
      ;;
    --agent-version)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --agent-version." >&2; usage >&2; exit 2; }
      agent_version="$2"
      shift 2
      ;;
    --owner)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --owner." >&2; usage >&2; exit 2; }
      owner="$2"
      shift 2
      ;;
    --source-dir)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --source-dir." >&2; usage >&2; exit 2; }
      source_dir="$2"
      shift 2
      ;;
    --output-root)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --output-root." >&2; usage >&2; exit 2; }
      output_root="$(abs_under_repo "$2")"
      shift 2
      ;;
    --asset-output-dir)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --asset-output-dir." >&2; usage >&2; exit 2; }
      asset_output_dir="$(abs_under_repo "$2")"
      shift 2
      ;;
    --policy-output)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --policy-output." >&2; usage >&2; exit 2; }
      policy_output="$(abs_under_repo "$2")"
      shift 2
      ;;
    --manifest-output)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --manifest-output." >&2; usage >&2; exit 2; }
      manifest_output="$(abs_under_repo "$2")"
      shift 2
      ;;
    --build-report-output)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --build-report-output." >&2; usage >&2; exit 2; }
      build_report_output="$(abs_under_repo "$2")"
      shift 2
      ;;
    --language)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --language." >&2; usage >&2; exit 2; }
      language="$2"
      shift 2
      ;;
    --runtime-version)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --runtime-version." >&2; usage >&2; exit 2; }
      runtime_version="$2"
      shift 2
      ;;
    --sdk-version)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --sdk-version." >&2; usage >&2; exit 2; }
      sdk_version="$2"
      shift 2
      ;;
    --container-digest)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --container-digest." >&2; usage >&2; exit 2; }
      container_digest="$2"
      shift 2
      ;;
    --destination)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --destination." >&2; usage >&2; exit 2; }
      destinations+=("$2")
      shift 2
      ;;
    --allowed-data)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --allowed-data." >&2; usage >&2; exit 2; }
      allowed_data+=("$2")
      shift 2
      ;;
    --redact-data)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --redact-data." >&2; usage >&2; exit 2; }
      redact_data+=("$2")
      shift 2
      ;;
    --require-approval-data)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --require-approval-data." >&2; usage >&2; exit 2; }
      approval_data+=("$2")
      shift 2
      ;;
    --model-provider)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --model-provider." >&2; usage >&2; exit 2; }
      model_provider="$2"
      shift 2
      ;;
    --model)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --model." >&2; usage >&2; exit 2; }
      model="$2"
      shift 2
      ;;
    --required-secret)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --required-secret." >&2; usage >&2; exit 2; }
      required_secrets+=("$2")
      shift 2
      ;;
    --usage-meter)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --usage-meter." >&2; usage >&2; exit 2; }
      usage_meters+=("$2")
      shift 2
      ;;
    --signing-key)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --signing-key." >&2; usage >&2; exit 2; }
      signing_key="$2"
      shift 2
      ;;
    --key-id)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --key-id." >&2; usage >&2; exit 2; }
      key_id="$2"
      shift 2
      ;;
    --trust-record-signing-secret)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --trust-record-signing-secret." >&2; usage >&2; exit 2; }
      trust_record_signing_secret="$2"
      shift 2
      ;;
    --trust-record-ed25519-public-key)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --trust-record-ed25519-public-key." >&2; usage >&2; exit 2; }
      trust_record_ed25519_public_key="$2"
      shift 2
      ;;
    --require-public-signature)
      require_public_signature=1
      shift
      ;;
    --verify-agentrust-public-baseline)
      verify_agentrust_public_baseline=1
      shift
      ;;
    --external-assurance-evidence)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --external-assurance-evidence." >&2; usage >&2; exit 2; }
      external_assurance_evidence="$(abs_under_repo "$2")"
      shift 2
      ;;
    --buyer-output-root)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --buyer-output-root." >&2; usage >&2; exit 2; }
      buyer_output_root="$(abs_under_repo "$2")"
      shift 2
      ;;
    --buyer-receipt-output)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --buyer-receipt-output." >&2; usage >&2; exit 2; }
      buyer_receipt_output="$(abs_under_repo "$2")"
      shift 2
      ;;
    --receipt-output)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Missing value for --receipt-output." >&2; usage >&2; exit 2; }
      receipt_output="$(abs_under_repo "$2")"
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

if [[ -z "$agent_name" ]]; then
  echo "Missing required --agent-name." >&2
  usage >&2
  exit 2
fi
if [[ -z "$container_digest" ]]; then
  echo "Missing required --container-digest." >&2
  usage >&2
  exit 2
fi
if [[ ${#destinations[@]} -eq 0 ]]; then
  echo "Missing required --destination." >&2
  usage >&2
  exit 2
fi
if [[ -z "$model_provider" ]]; then
  echo "Missing required --model-provider." >&2
  usage >&2
  exit 2
fi
if [[ -z "$model" ]]; then
  echo "Missing required --model." >&2
  usage >&2
  exit 2
fi
if [[ -n "$trust_record_ed25519_public_key" ]]; then
  require_public_signature=1
fi
if [[ "$require_public_signature" -eq 1 && -z "$trust_record_ed25519_public_key" ]]; then
  echo "--require-public-signature requires --trust-record-ed25519-public-key or AGENT_CAPSULE_TRUST_RECORD_ED25519_PUBLIC_KEY." >&2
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

agent_slug="$(slugify "$agent_name")"
created_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
send_dir="$output_root/${created_stamp}-${agent_slug}"

if [[ -n "$external_assurance_evidence" && "$external_assurance_evidence" != /* ]]; then
  external_assurance_evidence="$(abs_under_repo "$external_assurance_evidence")"
fi
if [[ -n "$external_assurance_evidence" && ! -f "$external_assurance_evidence" ]]; then
  echo "External assurance evidence does not exist: $external_assurance_evidence" >&2
  exit 2
fi

if [[ -z "$asset_output_dir" ]]; then
  asset_output_dir="$send_dir/enterprise-pilot-assets/$agent_slug"
fi
if [[ -z "$policy_output" ]]; then
  policy_output="$asset_output_dir/agent-capsule.policy.yaml"
fi
if [[ -z "$manifest_output" ]]; then
  manifest_output="$send_dir/manifests/${agent_slug}-capsule-manifest.json"
fi
if [[ -z "$build_report_output" ]]; then
  build_report_output="$send_dir/manifests/${agent_slug}-capsule-manifest.build-report.json"
fi
if [[ -z "$buyer_output_root" ]]; then
  buyer_output_root="$send_dir/enterprise-buyer-packets"
fi
if [[ -z "$buyer_receipt_output" ]]; then
  buyer_receipt_output="$send_dir/ENTERPRISE_BUYER_PACKET_RECEIPT.json"
fi
if [[ -z "$receipt_output" ]]; then
  receipt_output="$send_dir/ENTERPRISE_PILOT_REVIEW_SEND_RECEIPT.json"
fi
buyer_verification_output="$send_dir/ENTERPRISE_BUYER_PACKET_VERIFICATION.json"

asset_command=("$python_bin" "$asset_script" --agent-name "$agent_name" --agent-version "$agent_version" --container-digest "$container_digest" --model-provider "$model_provider" --model "$model" --output-dir "$asset_output_dir" --policy-output "$policy_output" --manifest-output "$manifest_output" --build-report-output "$build_report_output" --json)
asset_command_display=("${asset_command[@]}")
if [[ -n "$owner" ]]; then
  asset_command+=(--owner "$owner")
  asset_command_display+=(--owner "$owner")
fi
if [[ -n "$source_dir" ]]; then
  asset_command+=(--source-dir "$source_dir")
  asset_command_display+=(--source-dir "$source_dir")
fi
if [[ -n "$language" ]]; then
  asset_command+=(--language "$language")
  asset_command_display+=(--language "$language")
fi
if [[ -n "$runtime_version" ]]; then
  asset_command+=(--runtime-version "$runtime_version")
  asset_command_display+=(--runtime-version "$runtime_version")
fi
if [[ -n "$sdk_version" ]]; then
  asset_command+=(--sdk-version "$sdk_version")
  asset_command_display+=(--sdk-version "$sdk_version")
fi
for value in "${destinations[@]}"; do
  asset_command+=(--destination "$value")
  asset_command_display+=(--destination "$value")
done
if [[ ${#allowed_data[@]} -gt 0 ]]; then
  for value in "${allowed_data[@]}"; do
    asset_command+=(--allowed-data "$value")
    asset_command_display+=(--allowed-data "$value")
  done
fi
if [[ ${#redact_data[@]} -gt 0 ]]; then
  for value in "${redact_data[@]}"; do
    asset_command+=(--redact-data "$value")
    asset_command_display+=(--redact-data "$value")
  done
fi
if [[ ${#approval_data[@]} -gt 0 ]]; then
  for value in "${approval_data[@]}"; do
    asset_command+=(--require-approval-data "$value")
    asset_command_display+=(--require-approval-data "$value")
  done
fi
if [[ ${#required_secrets[@]} -gt 0 ]]; then
  for value in "${required_secrets[@]}"; do
    asset_command+=(--required-secret "$value")
    asset_command_display+=(--required-secret "$value")
  done
fi
if [[ ${#usage_meters[@]} -gt 0 ]]; then
  for value in "${usage_meters[@]}"; do
    asset_command+=(--usage-meter "$value")
    asset_command_display+=(--usage-meter "$value")
  done
fi
if [[ -n "$signing_key" ]]; then
  asset_command+=(--signing-key "$signing_key")
  asset_command_display+=(--signing-key "<provided-signing-key-hidden>")
fi
if [[ -n "$key_id" ]]; then
  asset_command+=(--key-id "$key_id")
  asset_command_display+=(--key-id "$key_id")
fi

pilot_command_preview=("$pilot_script" --manifest "$manifest_output" --policy "$policy_output")
if [[ -n "$external_assurance_evidence" ]]; then
  pilot_command_preview+=(--external-assurance-evidence "$external_assurance_evidence")
fi
pilot_command_preview+=(-- "${agent_command[@]}")
buyer_command_preview=("$buyer_script" --trust-record "<generated-enterprise-trust-record>" --output-root "$buyer_output_root" --receipt-output "$buyer_receipt_output" --require-enterprise-ready)
if [[ -n "$trust_record_signing_secret" ]]; then
  buyer_command_preview+=(--signing-secret "<provided-secret-hidden>")
fi
if [[ -n "$trust_record_ed25519_public_key" ]]; then
  buyer_command_preview+=(--ed25519-public-key "<provided-public-key>")
fi
if [[ "$verify_agentrust_public_baseline" -eq 1 ]]; then
  buyer_command_preview+=(--verify-agentrust-public-baseline)
fi
buyer_verify_command_preview=("$python_bin" "$buyer_verify_script" "<generated-sendable-enterprise-buyer-zip>" --json)
if [[ "$require_public_signature" -eq 1 ]]; then
  buyer_verify_command_preview+=(--require-public-signature)
fi
if [[ "$verify_agentrust_public_baseline" -eq 1 ]]; then
  buyer_verify_command_preview+=(--require-agentrust-public-baseline)
fi

echo "Enterprise pilot review send packet"
echo "Agent: $agent_name"
echo "Agent command: $(shell_join "${agent_command[@]}")"
if [[ -n "$external_assurance_evidence" ]]; then
  echo "External assurance evidence: $external_assurance_evidence"
fi
echo "Receipt type: agent_capsule.enterprise_pilot_review_send_receipt"
echo
echo "1. Enterprise pilot assets:"
echo "$(shell_join "${asset_command_display[@]}")"
echo
echo "2. Strict manifest-bound pilot gate:"
echo "$(shell_join "${pilot_command_preview[@]}")"
echo
echo "3. Enterprise buyer packet:"
echo "$(shell_join "${buyer_command_preview[@]}")"
echo
echo "4. Recipient-side buyer packet verification:"
echo "$(shell_join "${buyer_verify_command_preview[@]}")"
echo
echo "Guardrails: send_only and do_not_send are written to the receipt; no third-party AgentTrust acceptance, external TRACE certification, external cMCP gateway certification, or hardware-backed TEE attestation is claimed without attached external evidence."

if [[ "$dry_run" -eq 1 ]]; then
  echo
  echo "Dry run complete. No enterprise pilot assets, real-agent review, buyer packet, zip, or send receipt was created."
  exit 0
fi

mkdir -p "$send_dir" "$(dirname "$receipt_output")"
asset_json="$send_dir/enterprise-pilot-assets.json"
pilot_log="$send_dir/enterprise-pilot-check.log"
buyer_log="$send_dir/enterprise-buyer-packet.log"

cd "$repo_root"

echo
echo "Creating enterprise pilot assets..."
"${asset_command[@]}" | tee "$asset_json"

policy_path=""
manifest_path=""
build_report_path=""
asset_dir=""
asset_paths_output="$("$python_bin" - "$asset_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for key in ("policy", "manifest", "build_report", "asset_dir"):
    value = str(payload.get(key) or "")
    if not value:
        raise SystemExit("enterprise pilot assets output did not include %s" % key)
    print(value)
PY
)"
policy_path="$(printf '%s\n' "$asset_paths_output" | sed -n '1p')"
manifest_path="$(printf '%s\n' "$asset_paths_output" | sed -n '2p')"
build_report_path="$(printf '%s\n' "$asset_paths_output" | sed -n '3p')"
asset_dir="$(printf '%s\n' "$asset_paths_output" | sed -n '4p')"

if [[ -z "${policy_path:-}" || -z "${manifest_path:-}" || -z "${build_report_path:-}" || -z "${asset_dir:-}" ]]; then
  echo "Generated enterprise pilot asset output did not include policy, manifest, build report, and asset directory paths." >&2
  exit 1
fi
for generated_path in "$policy_path" "$manifest_path" "$build_report_path"; do
  current_generated_path="${generated_path:-}"
  if [[ -z "$current_generated_path" || ! -f "$current_generated_path" ]]; then
    echo "Generated enterprise pilot asset does not exist: $current_generated_path" >&2
    exit 1
  fi
done

pilot_command=("$pilot_script" --manifest "$manifest_path" --policy "$policy_path")
if [[ -n "$external_assurance_evidence" ]]; then
  pilot_command+=(--external-assurance-evidence "$external_assurance_evidence")
fi
pilot_command+=(-- "${agent_command[@]}")

echo
echo "Running strict enterprise pilot gate..."
"${pilot_command[@]}" | tee "$pilot_log"

trust_record_path=""
readiness_report_path=""
pilot_summary_path=""
pilot_paths_output="$("$python_bin" - "$pilot_log" <<'PY'
import sys
from pathlib import Path

values = {"trust": "", "report": "", "summary": ""}
for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    if line.startswith("Trust record:"):
        values["trust"] = line.split(":", 1)[1].strip()
    elif line.startswith("Readiness report:"):
        values["report"] = line.split(":", 1)[1].strip()
    elif line.startswith("Summary:"):
        values["summary"] = line.split(":", 1)[1].strip()
for key in ("trust", "report", "summary"):
    if not values[key]:
        raise SystemExit("enterprise-pilot-check output did not include %s path" % key)
    print(values[key])
PY
)"
trust_record_path="$(printf '%s\n' "$pilot_paths_output" | sed -n '1p')"
readiness_report_path="$(printf '%s\n' "$pilot_paths_output" | sed -n '2p')"
pilot_summary_path="$(printf '%s\n' "$pilot_paths_output" | sed -n '3p')"

if [[ ! -f "$trust_record_path" ]]; then
  echo "Enterprise trust record does not exist: $trust_record_path" >&2
  exit 1
fi

buyer_command=("$buyer_script" --trust-record "$trust_record_path" --output-root "$buyer_output_root" --receipt-output "$buyer_receipt_output" --require-enterprise-ready)
buyer_command_display=("${buyer_command[@]}")
if [[ -n "$trust_record_signing_secret" ]]; then
  buyer_command+=(--signing-secret "$trust_record_signing_secret")
  buyer_command_display+=(--signing-secret "<provided-secret-hidden>")
fi
if [[ -n "$trust_record_ed25519_public_key" ]]; then
  buyer_command+=(--ed25519-public-key "$trust_record_ed25519_public_key")
  buyer_command_display+=(--ed25519-public-key "<provided-public-key>")
fi
if [[ "$verify_agentrust_public_baseline" -eq 1 ]]; then
  buyer_command+=(--verify-agentrust-public-baseline)
  buyer_command_display+=(--verify-agentrust-public-baseline)
fi

echo
echo "Creating enterprise buyer packet..."
"${buyer_command[@]}" | tee "$buyer_log"

if [[ ! -f "$buyer_receipt_output" ]]; then
  echo "Enterprise buyer packet receipt does not exist: $buyer_receipt_output" >&2
  exit 1
fi

sendable_zip="$("$python_bin" - "$buyer_receipt_output" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
zip_path = str(payload.get("sendable_zip") or "")
if not zip_path:
    raise SystemExit("enterprise buyer packet receipt did not include sendable_zip")
print(zip_path)
PY
)"

if [[ ! -f "$sendable_zip" ]]; then
  echo "Sendable enterprise buyer zip does not exist: $sendable_zip" >&2
  exit 1
fi

buyer_verify_command=("$python_bin" "$buyer_verify_script" "$sendable_zip" --json)
buyer_verify_command_display=("${buyer_verify_command[@]}")
if [[ "$require_public_signature" -eq 1 ]]; then
  buyer_verify_command+=(--require-public-signature)
  buyer_verify_command_display+=(--require-public-signature)
fi
if [[ "$verify_agentrust_public_baseline" -eq 1 ]]; then
  buyer_verify_command+=(--require-agentrust-public-baseline)
  buyer_verify_command_display+=(--require-agentrust-public-baseline)
fi

echo
echo "Verifying recipient-side enterprise buyer packet..."
"${buyer_verify_command[@]}" | tee "$buyer_verification_output"

"$python_bin" - "$buyer_verification_output" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not payload.get("ok"):
    raise SystemExit("enterprise buyer packet recipient verification did not pass: %s" % payload.get("status", "failed"))
PY

git_commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || printf 'unknown')"
generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

"$python_bin" - \
  "$receipt_output" \
  "$git_commit" \
  "$generated_at" \
  "$agent_name" \
  "$agent_version" \
  "$asset_json" \
  "$asset_dir" \
  "$policy_path" \
  "$manifest_path" \
  "$build_report_path" \
  "$pilot_log" \
  "$trust_record_path" \
  "$readiness_report_path" \
  "$pilot_summary_path" \
  "$buyer_log" \
  "$buyer_receipt_output" \
  "$sendable_zip" \
  "$buyer_verification_output" \
  "$(shell_join "${asset_command_display[@]}")" \
  "$(shell_join "${pilot_command[@]}")" \
  "$(shell_join "${buyer_command_display[@]}")" \
  "$(shell_join "${buyer_verify_command_display[@]}")" \
  "$(shell_join "${agent_command[@]}")" \
  "$external_assurance_evidence" \
  "$signing_key" \
  "$trust_record_signing_secret" \
  "$trust_record_ed25519_public_key" \
  "$require_public_signature" \
  "$verify_agentrust_public_baseline" \
  "${agent_command[@]}" <<'PY'
import json
import sys
from pathlib import Path

receipt_path = Path(sys.argv[1])
git_commit = sys.argv[2]
generated_at = sys.argv[3]
agent_name = sys.argv[4]
agent_version = sys.argv[5]
asset_json_path = Path(sys.argv[6])
asset_dir = sys.argv[7]
policy_path = sys.argv[8]
manifest_path = sys.argv[9]
build_report_path = sys.argv[10]
pilot_log = sys.argv[11]
trust_record_path = sys.argv[12]
readiness_report_path = sys.argv[13]
pilot_summary_path = sys.argv[14]
buyer_log = sys.argv[15]
buyer_receipt_path = Path(sys.argv[16])
sendable_zip = sys.argv[17]
buyer_verification_path = Path(sys.argv[18])
asset_command = sys.argv[19]
pilot_command = sys.argv[20]
buyer_command = sys.argv[21]
buyer_verify_command = sys.argv[22]
agent_command = sys.argv[23]
external_assurance_evidence = sys.argv[24]
signing_key_provided = bool(sys.argv[25])
trust_record_signing_secret_provided = bool(sys.argv[26])
trust_record_ed25519_public_key_provided = bool(sys.argv[27])
require_public_signature = sys.argv[28] == "1"
verify_agentrust_public_baseline = sys.argv[29] == "1"
agent_command_argv = sys.argv[30:]

asset_payload = json.loads(asset_json_path.read_text(encoding="utf-8"))
buyer_receipt = json.loads(buyer_receipt_path.read_text(encoding="utf-8"))
buyer_verification = json.loads(buyer_verification_path.read_text(encoding="utf-8"))
overall_status = (
    (buyer_receipt.get("readiness_report") or {}).get("overall_status")
    or "unknown"
)
if overall_status != "enterprise_pilot_ready":
    raise SystemExit("buyer receipt is not enterprise_pilot_ready: %s" % overall_status)
if not buyer_verification.get("ok"):
    raise SystemExit("buyer packet recipient verification is not ok: %s" % buyer_verification.get("status", "failed"))

payload = {
    "receipt_type": "agent_capsule.enterprise_pilot_review_send_receipt",
    "receipt_version": 1,
    "status": "ready_to_send",
    "send_status": "enterprise_pilot_ready_buyer_packet_created",
    "founder_validation_status": "not_claimed_until_25_qualified_real_agent_reviews",
    "generated_at": generated_at,
    "git_commit": git_commit,
    "gate": "scripts/send-enterprise-pilot-review.sh",
    "agent_name": agent_name,
    "agent_version": agent_version,
    "agent_command": agent_command,
    "agent_command_argv": agent_command_argv,
    "enterprise_pilot_status": overall_status,
    "external_assurance_attached": bool(external_assurance_evidence),
    "external_assurance_evidence": external_assurance_evidence or None,
    "signing_key_provided": signing_key_provided,
    "trust_record_signing_secret_provided": trust_record_signing_secret_provided,
    "trust_record_ed25519_public_key_provided": trust_record_ed25519_public_key_provided,
    "public_signature_required": require_public_signature,
    "agentrust_public_baseline_required": verify_agentrust_public_baseline,
    "enterprise_pilot_assets": {
        "command": asset_command,
        "json": asset_json_path.as_posix(),
        "asset_dir": asset_dir,
        "policy": policy_path,
        "manifest": manifest_path,
        "build_report": build_report_path,
        "profile": asset_payload.get("profile"),
        "status": asset_payload.get("status"),
    },
    "strict_pilot_gate": {
        "command": pilot_command,
        "log": pilot_log,
        "trust_record": trust_record_path,
        "readiness_report": readiness_report_path,
        "summary": pilot_summary_path,
    },
    "enterprise_buyer_packet": {
        "command": buyer_command,
        "log": buyer_log,
        "receipt": buyer_receipt_path.as_posix(),
        "enterprise_buyer_packet_dir": buyer_receipt.get("enterprise_buyer_packet_dir"),
        "sendable_zip": sendable_zip,
        "readiness_report": buyer_receipt.get("readiness_report"),
        "agentrust_parity": buyer_receipt.get("agentrust_parity"),
        "safety": buyer_receipt.get("safety"),
    },
    "enterprise_buyer_packet_verification": {
        "command": buyer_verify_command,
        "output": buyer_verification_path.as_posix(),
        "receipt_type": buyer_verification.get("receipt_type"),
        "status": buyer_verification.get("status"),
        "ok": buyer_verification.get("ok"),
        "signature_verification": buyer_verification.get("signature_verification"),
        "agentrust_capability_matrix": buyer_verification.get("agentrust_capability_matrix"),
        "warning_count": buyer_verification.get("warning_count"),
    },
    "checks": [
        "shared real-agent command policy rejected source-checkout examples, fixtures, placeholders, and other non-customer command markers",
        "create-enterprise-pilot-assets.py created explicit policy, inventory, signed manifest, and build-report inputs",
        "enterprise-pilot-check.sh ran the real agent against the generated manifest and policy with AGENT_CAPSULE_POLICY_COMMIT_VERIFIED=1",
        "external assurance evidence was passed into the enterprise pilot gate when provided",
        "create-enterprise-buyer-packet.sh ran with --require-enterprise-ready and created a safe enterprise buyer zip",
        "buyer packet receipt reports enterprise_pilot_ready before this send receipt is written",
        "verify-enterprise-buyer-packet.py verified the final sendable zip before this send receipt is written",
        "packet-local public signature verification was required when an Ed25519 public key was provided",
    ],
    "send_only": [
        "sendable_zip"
    ],
    "zip_contents_include": [
        "enterprise buyer packet directory contents",
        "enterprise pilot readiness JSON/Markdown report",
        "AgentTrust-style parity audit JSON/Markdown report",
        "integration packet files",
        "enterprise buyer packet receipt",
        "enterprise pilot review send receipt",
    ],
    "do_not_send": [
        "private review links",
        "review access JWTs or bearer tokens",
        "AGENT_CAPSULE_TRUST_RECORD_SECRET or any signing secret",
        "raw .agent-capsule review session directories",
        "encrypted payload sidecars",
        "raw trace payloads",
        "raw prompts, documents, model outputs, or tool payloads",
        "private keys",
        "local service logs",
        "internal draft founder packets",
    ],
    "not_a_substitute_for": [
        "third-party AgentTrust acceptance",
        "external TRACE certification",
        "external cMCP gateway certification",
        "hardware-backed TEE attestation",
        "customer procurement approval",
        "25-30 distinct external founder/developer/customer-engineer evaluations",
    ],
}
receipt_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

echo
echo "Sendable enterprise buyer zip: $sendable_zip"
echo "Enterprise buyer packet receipt: $buyer_receipt_output"
echo "Enterprise buyer packet verification: $buyer_verification_output"
echo "Enterprise pilot review send receipt: $receipt_output"
echo "Status: enterprise_pilot_ready_buyer_packet_created"
echo "Send the enterprise buyer zip only. No third-party AgentTrust, TRACE, cMCP, or hardware certification is claimed without attached external evidence."
