#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
conformance_script="${AGENT_CAPSULE_TRUST_RECORD_CONFORMANCE:-$repo_root/scripts/trust-record-conformance.py}"
packet_script="${AGENT_CAPSULE_CREATE_AGENTTRUST_PACKET:-$repo_root/scripts/create-agentrust-integration-packet.py}"
report_script="${AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT:-$repo_root/scripts/enterprise-pilot-readiness-report.py}"
parity_script="${AGENT_CAPSULE_AGENTTRUST_PARITY_AUDIT:-$repo_root/scripts/agentrust-parity-audit.py}"
matrix_script="${AGENT_CAPSULE_AGENTTRUST_CAPABILITY_MATRIX:-$repo_root/scripts/agentrust-capability-matrix.py}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/create-enterprise-buyer-packet.sh --trust-record <enterprise-trust-record.json>

Creates a shareable enterprise buyer packet from one real-agent trust record:

  1. run trust-record conformance
  2. create and verify an AgentTrust-style integration packet
  3. create an AgentTrust-style parity audit Markdown report
  4. create an AgentTrust capability matrix JSON/Markdown report
  5. create enterprise pilot readiness JSON and Markdown reports
  6. write an agent_capsule.enterprise_buyer_packet_receipt receipt
  7. create a sendable zip unless --no-zip is set

Options:
  --trust-record PATH          Enterprise trust record JSON from a real customer-agent review.
  --output-root DIR            Output root. Defaults to .agent-capsule/enterprise-buyer-packets.
  --receipt-output PATH        Receipt JSON path. Defaults inside the generated packet directory.
  --signing-secret SECRET      Optional trust-record HS256 secret. Defaults to AGENT_CAPSULE_TRUST_RECORD_SECRET.
  --ed25519-public-key PATH    Optional trust-record Ed25519 public key JSON/PEM/raw value. Defaults to AGENT_CAPSULE_TRUST_RECORD_ED25519_PUBLIC_KEY.
  --verify-agentrust-public-baseline
                              Fetch the current public agentrust-io GitHub repo list and fail if the static comparison baseline is stale.
  --require-enterprise-ready   Exit non-zero unless the readiness report is enterprise_pilot_ready.
  --no-zip                    Do not create the sendable zip.
  --dry-run                   Print the commands that would run, without executing.
  -h, --help                  Show this help.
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
    | sed -E 's/^$/enterprise-buyer-packet/'
}

trust_record=""
output_root="$repo_root/.agent-capsule/enterprise-buyer-packets"
receipt_output=""
signing_secret="${AGENT_CAPSULE_TRUST_RECORD_SECRET:-}"
ed25519_public_key="${AGENT_CAPSULE_TRUST_RECORD_ED25519_PUBLIC_KEY:-}"
require_enterprise_ready=0
verify_agentrust_public_baseline=0
create_zip=1
dry_run=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --trust-record)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --trust-record." >&2
        usage >&2
        exit 2
      fi
      trust_record="$2"
      shift 2
      ;;
    --output-root)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --output-root." >&2
        usage >&2
        exit 2
      fi
      output_root="$2"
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
    --signing-secret)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --signing-secret." >&2
        usage >&2
        exit 2
      fi
      signing_secret="$2"
      shift 2
      ;;
    --ed25519-public-key)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --ed25519-public-key." >&2
        usage >&2
        exit 2
      fi
      ed25519_public_key="$2"
      shift 2
      ;;
    --require-enterprise-ready)
      require_enterprise_ready=1
      shift
      ;;
    --verify-agentrust-public-baseline)
      verify_agentrust_public_baseline=1
      shift
      ;;
    --no-zip)
      create_zip=0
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
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$trust_record" ]]; then
  echo "Missing required --trust-record." >&2
  usage >&2
  exit 2
fi

if [[ ! -f "$trust_record" && -f "$repo_root/$trust_record" ]]; then
  trust_record="$repo_root/$trust_record"
fi
if [[ ! -f "$trust_record" ]]; then
  echo "Trust record does not exist: $trust_record" >&2
  exit 2
fi

trust_record="$(cd "$(dirname "$trust_record")" && pwd)/$(basename "$trust_record")"
if [[ "$output_root" != /* ]]; then
  output_root="$repo_root/$output_root"
fi
if [[ -n "$ed25519_public_key" && "$ed25519_public_key" != ed25519:* ]]; then
  if [[ ! -f "$ed25519_public_key" && -f "$repo_root/$ed25519_public_key" ]]; then
    ed25519_public_key="$repo_root/$ed25519_public_key"
  fi
fi

package_id="$("$python_bin" - "$trust_record" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
value = payload.get("package_id") or Path(sys.argv[1]).name.replace(".enterprise-trust-record.json", "")
print(value)
PY
)"
packet_slug="$(slugify "$package_id")"
created_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
buyer_dir="$output_root/${created_stamp}-${packet_slug}"
default_receipt="$buyer_dir/ENTERPRISE_BUYER_PACKET_RECEIPT.json"
if [[ -z "$receipt_output" ]]; then
  receipt_output="$default_receipt"
elif [[ "$receipt_output" != /* ]]; then
  receipt_output="$repo_root/$receipt_output"
fi

conformance_command=("$python_bin" "$conformance_script" "$trust_record" --json)
conformance_command_display=("${conformance_command[@]}")
if [[ -n "$signing_secret" ]]; then
  conformance_command+=("--signing-secret" "$signing_secret")
  conformance_command_display+=("--signing-secret" "<provided-secret-hidden>")
fi
if [[ -n "$ed25519_public_key" ]]; then
  conformance_command+=("--ed25519-public-key" "$ed25519_public_key")
  conformance_command_display+=("--ed25519-public-key" "<provided-public-key>")
fi
packet_command=("$python_bin" "$packet_script" "$trust_record" --output-root "$buyer_dir/agentrust-integration-packets" --json)
packet_verify_display=("$python_bin" "$packet_script" --verify "<generated-packet-dir>" --json)
parity_command=("$python_bin" "$parity_script" --trust-record "$trust_record" --json --output "$buyer_dir/agentrust-parity-audit.md")
matrix_command=("$python_bin" "$matrix_script" --trust-record "$trust_record" --output "$buyer_dir/agentrust-capability-matrix.json" --markdown "$buyer_dir/agentrust-capability-matrix.md" --json)
if [[ "$verify_agentrust_public_baseline" -eq 1 ]]; then
  matrix_command+=(--verify-public-baseline)
fi
report_json_command=("$python_bin" "$report_script" "$trust_record" --output "$buyer_dir/enterprise-pilot-readiness.json" --json)
report_md_command=("$python_bin" "$report_script" "$trust_record" --output "$buyer_dir/enterprise-pilot-readiness.md" --markdown --json)

echo "Enterprise buyer packet"
echo "Trust record: $trust_record"
echo "Receipt type: agent_capsule.enterprise_buyer_packet_receipt"
echo
echo "1. Trust-record conformance:"
echo "$(shell_join "${conformance_command_display[@]}")"
echo
echo "2. AgentTrust-style integration packet:"
echo "$(shell_join "${packet_command[@]}")"
echo "$(shell_join "${packet_verify_display[@]}")"
echo
echo "3. AgentTrust-style parity audit:"
echo "$(shell_join "${parity_command[@]}")"
echo
echo "4. AgentTrust capability matrix:"
echo "$(shell_join "${matrix_command[@]}")"
echo
echo "5. Enterprise readiness reports:"
echo "$(shell_join "${report_json_command[@]}")"
echo "$(shell_join "${report_md_command[@]}")"
if [[ "$require_enterprise_ready" -eq 1 ]]; then
  echo
  echo "Strict mode: enterprise_pilot_ready is required before enterprise-ready handoff."
fi

if [[ "$dry_run" -eq 1 ]]; then
  echo
  echo "Dry run complete. No conformance output, packet directory, readiness report, zip, or receipt was created."
  exit 0
fi

mkdir -p "$buyer_dir" "$(dirname "$receipt_output")"
conformance_json="$buyer_dir/trust-record-conformance.json"
packet_json="$buyer_dir/agentrust-integration-packet.json"
packet_verify_json="$buyer_dir/agentrust-integration-packet.verify.json"
parity_json="$buyer_dir/agentrust-parity-audit.json"
parity_md="$buyer_dir/agentrust-parity-audit.md"
matrix_json="$buyer_dir/agentrust-capability-matrix.json"
matrix_md="$buyer_dir/agentrust-capability-matrix.md"
matrix_command_json="$buyer_dir/agentrust-capability-matrix.command.json"
report_json="$buyer_dir/enterprise-pilot-readiness.json"
report_md="$buyer_dir/enterprise-pilot-readiness.md"
report_json_result="$buyer_dir/enterprise-pilot-readiness.command.json"
report_md_result="$buyer_dir/enterprise-pilot-readiness.markdown-command.json"
public_key_artifact=""

if [[ -n "$ed25519_public_key" ]]; then
  public_key_dir="$buyer_dir/public-verification"
  mkdir -p "$public_key_dir"
  if [[ -f "$ed25519_public_key" ]]; then
    key_suffix=".json"
    case "$ed25519_public_key" in
      *.pem) key_suffix=".pem" ;;
      *.pub) key_suffix=".pub" ;;
      *.txt) key_suffix=".txt" ;;
      *.json) key_suffix=".json" ;;
    esac
    public_key_artifact="$public_key_dir/trust-record-ed25519-public-key$key_suffix"
    cp "$ed25519_public_key" "$public_key_artifact"
  else
    public_key_artifact="$public_key_dir/trust-record-ed25519-public-key.json"
    "$python_bin" - "$ed25519_public_key" "$public_key_artifact" <<'PY'
import json
import sys
from pathlib import Path

value = sys.argv[1].strip()
if not value.startswith("ed25519:"):
    raise SystemExit("inline Ed25519 public key must use ed25519:<raw-base64url>")
output = Path(sys.argv[2])
output.write_text(json.dumps({
    "key_type": "Ed25519",
    "public_key": value,
    "format": "raw-base64url",
    "usage": "agent_capsule.enterprise_trust_record signature verification",
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
  fi
fi

if [[ -n "$public_key_artifact" ]]; then
  conformance_command=("$python_bin" "$conformance_script" "$trust_record" --json)
  if [[ -n "$signing_secret" ]]; then
    conformance_command+=("--signing-secret" "$signing_secret")
  fi
  conformance_command+=("--ed25519-public-key" "$public_key_artifact")
fi

echo
echo "Running trust-record conformance..."
"${conformance_command[@]}" | tee "$conformance_json"
if [[ -n "$ed25519_public_key" ]]; then
  "$python_bin" - "$conformance_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
checks = {
    str(check.get("id")): str(check.get("status"))
    for check in (payload.get("checks") or [])
    if isinstance(check, dict)
}
if checks.get("signature_verified") != "pass":
    raise SystemExit("Ed25519 public-key verification was requested but signature_verified did not pass")
if checks.get("signature_public_key_sha256") != "pass":
    raise SystemExit("Ed25519 public-key verification was requested but signature_public_key_sha256 did not pass")
PY
fi

echo
echo "Creating AgentTrust-style integration packet..."
"${packet_command[@]}" | tee "$packet_json"
packet_dir="$("$python_bin" - "$packet_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
packet_dir = str(payload.get("packet_dir") or "")
if not packet_dir:
    raise SystemExit("packet creation output did not include packet_dir")
print(packet_dir)
PY
)"

echo
echo "Verifying AgentTrust-style integration packet..."
"$python_bin" "$packet_script" --verify "$packet_dir" --json | tee "$packet_verify_json"

echo
echo "Writing AgentTrust-style parity audit report..."
"$python_bin" "$parity_script" --trust-record "$trust_record" --json --output "$parity_md" | tee "$parity_json"

echo
echo "Writing AgentTrust capability matrix..."
"$python_bin" "$matrix_script" --trust-record "$trust_record" --output "$matrix_json" --markdown "$matrix_md" --json | tee "$matrix_command_json"

echo
echo "Writing enterprise pilot readiness reports..."
"$python_bin" "$report_script" "$trust_record" --output "$report_json" --json | tee "$report_json_result"
"$python_bin" "$report_script" "$trust_record" --output "$report_md" --markdown --json | tee "$report_md_result"

overall_status="$("$python_bin" - "$report_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(payload.get("overall_status") or "not_ready")
PY
)"

zip_path=""
if [[ "$create_zip" -eq 1 ]]; then
  zip_path="$output_root/${created_stamp}-${packet_slug}.enterprise-buyer-packet.zip"
fi
git_commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || printf 'unknown')"

"$python_bin" - \
  "$receipt_output" \
  "$buyer_dir" \
  "$trust_record" \
  "$conformance_json" \
  "$packet_json" \
  "$packet_verify_json" \
  "$packet_dir" \
  "$parity_json" \
  "$parity_md" \
  "$matrix_json" \
  "$matrix_md" \
  "$report_json" \
  "$report_md" \
  "$zip_path" \
  "$overall_status" \
  "$require_enterprise_ready" \
  "$signing_secret" \
  "$ed25519_public_key" \
  "$public_key_artifact" \
  "$git_commit" \
  "$verify_agentrust_public_baseline" <<'PY'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

receipt_path = Path(sys.argv[1])
buyer_dir = Path(sys.argv[2])
trust_record = Path(sys.argv[3])
conformance_path = Path(sys.argv[4])
packet_path = Path(sys.argv[5])
packet_verify_path = Path(sys.argv[6])
packet_dir = sys.argv[7]
parity_json_path = Path(sys.argv[8])
parity_md_path = Path(sys.argv[9])
matrix_json_path = Path(sys.argv[10])
matrix_md_path = Path(sys.argv[11])
report_json_path = Path(sys.argv[12])
report_md_path = Path(sys.argv[13])
zip_path = sys.argv[14]
overall_status = sys.argv[15]
require_enterprise_ready = sys.argv[16] == "1"
signing_secret_provided = bool(sys.argv[17])
ed25519_public_key_provided = bool(sys.argv[18])
public_key_artifact = sys.argv[19]
git_commit = sys.argv[20]
verify_agentrust_public_baseline = sys.argv[21] == "1"

conformance = json.loads(conformance_path.read_text(encoding="utf-8"))
packet = json.loads(packet_path.read_text(encoding="utf-8"))
packet_verify = json.loads(packet_verify_path.read_text(encoding="utf-8"))
parity = json.loads(parity_json_path.read_text(encoding="utf-8"))
matrix = json.loads(matrix_json_path.read_text(encoding="utf-8"))
report = json.loads(report_json_path.read_text(encoding="utf-8"))
enterprise_ready = overall_status == "enterprise_pilot_ready"
sendable_for_review = overall_status in {"enterprise_pilot_ready", "single_run_customer_review_ready_enterprise_gaps"}
if enterprise_ready:
    status = "ready_to_send"
    send_status = "enterprise_pilot_ready_packet_created"
elif sendable_for_review:
    status = "ready_to_send_with_enterprise_gaps"
    send_status = "buyer_review_ready_enterprise_gaps_packet_created"
else:
    status = "not_ready"
    send_status = "not_ready_buyer_packet_created"
strict_status = "passed"
if require_enterprise_ready and not enterprise_ready:
    strict_status = "failed_enterprise_required_gates"
conformance_checks = {
    str(check.get("id")): str(check.get("status"))
    for check in (conformance.get("checks") or [])
    if isinstance(check, dict)
}
signature_verified = conformance_checks.get("signature_verified")
if ed25519_public_key_provided:
    signature_verification_mode = "ed25519_public_key"
elif signing_secret_provided:
    signature_verification_mode = "hs256_private_secret"
elif signature_verified == "pass":
    signature_verification_mode = "embedded_public_key"
else:
    signature_verification_mode = "profile_only"

payload = {
    "receipt_type": "agent_capsule.enterprise_buyer_packet_receipt",
    "receipt_version": 1,
    "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "git_commit": git_commit,
    "gate": "scripts/create-enterprise-buyer-packet.sh",
    "status": status,
    "send_status": send_status,
    "strict_status": strict_status,
    "require_enterprise_ready": require_enterprise_ready,
    "trust_record": trust_record.as_posix(),
    "trust_record_sha256": conformance.get("record_sha256"),
    "signing_secret_provided": signing_secret_provided,
    "ed25519_public_key_provided": ed25519_public_key_provided,
    "public_key_artifact": public_key_artifact or None,
    "conformance": {
        "path": conformance_path.as_posix(),
        "ok": conformance.get("ok"),
        "profile": conformance.get("profile"),
        "summary": conformance.get("summary"),
        "signature_verification": {
            "mode": signature_verification_mode,
            "signature_verified": signature_verified or "not_requested",
            "public_key_artifact": public_key_artifact or None,
            "signed_payload_hash": conformance_checks.get("signed_payload_hash"),
            "public_key_sha256": conformance_checks.get("signature_public_key_sha256"),
        },
    },
    "integration_packet": {
        "create_result": packet_path.as_posix(),
        "verify_result": packet_verify_path.as_posix(),
        "packet_dir": packet_dir,
        "artifact_manifest": packet.get("artifact_manifest"),
        "integration_yaml": packet.get("integration_yaml"),
        "artifacts_checked": packet_verify.get("artifacts_checked"),
    },
    "agentrust_parity": {
        "json": parity_json_path.as_posix(),
        "markdown": parity_md_path.as_posix(),
        "status": parity.get("status"),
        "scope": parity.get("scope"),
        "check_count": len(parity.get("checks") or []),
        "failed_check_count": len([check for check in parity.get("checks") or [] if check.get("status") != "passed"])
        + len([check for check in ((parity.get("record_audit") or {}).get("checks") or []) if check.get("status") != "passed"]),
        "record_check_count": len(((parity.get("record_audit") or {}).get("checks") or [])),
        "record_failed_check_count": len([check for check in ((parity.get("record_audit") or {}).get("checks") or []) if check.get("status") != "passed"]),
    },
    "agentrust_capability_matrix": {
        "json": matrix_json_path.as_posix(),
        "markdown": matrix_md_path.as_posix(),
        "status": matrix.get("status"),
        "summary": matrix.get("summary"),
        "row_count": len(matrix.get("rows") or []),
        "public_baseline_verification_required": verify_agentrust_public_baseline,
        "public_baseline_verification": matrix.get("agentrust_public_baseline_verification"),
        "non_claims": matrix.get("non_claims") or [],
    },
    "readiness_report": {
        "json": report_json_path.as_posix(),
        "markdown": report_md_path.as_posix(),
        "overall_status": overall_status,
        "lanes": report.get("lanes"),
        "counts": report.get("counts"),
        "required_action_count": len(report.get("required_actions") or []),
        "required_actions": report.get("required_actions") or [],
        "optional_actions": report.get("optional_actions") or [],
        "non_claims": report.get("non_claims") or [],
    },
    "enterprise_buyer_packet_dir": buyer_dir.as_posix(),
    "sendable_zip": zip_path or None,
    "checks": [
        "trust-record-conformance.py passed for a real customer-agent trust record",
        "create-agentrust-integration-packet.py created and verified a portable integration packet",
        "agentrust-parity-audit.py wrote a buyer-reviewable trust-fundamentals mapping report",
        "agentrust-capability-matrix.py wrote a buyer-reviewable capability and non-claim matrix",
        "optional live AgentTrust public-baseline verification is recorded when --verify-agentrust-public-baseline is used",
        "enterprise-pilot-readiness-report.py wrote JSON and Markdown reports from the same trust record",
        "enterprise buyer packet safety scan runs before zip export",
        "external TRACE/cMCP/hardware certification claims remain gated by attached external assurance evidence",
    ],
    "safety": {
        "scan": "required_before_zip_export",
        "signed_urls_and_tokens_scanned": True,
        "raw_payload_sidecars_included": False,
        "local_service_logs_included": False,
    },
    "send_only": [
        "enterprise_buyer_packet_dir",
        "sendable_zip",
        "public_key_artifact when ed25519_public_key_provided is true",
        "integration packet directory",
        "enterprise pilot readiness JSON/Markdown report",
        "AgentTrust-style parity audit JSON/Markdown report",
        "AgentTrust capability matrix JSON/Markdown report",
        "enterprise buyer packet receipt",
    ],
    "do_not_send": [
        "private review links",
        "review access JWTs or bearer tokens",
        "AGENT_CAPSULE_TRUST_RECORD_SECRET or any signing secret",
        "Ed25519 private keys",
        "raw .agent-capsule review session directories",
        "encrypted payload sidecars",
        "raw trace payloads",
        "local service logs",
        "internal draft founder packets",
    ],
    "not_a_substitute_for": [
        "third-party AgentTrust acceptance",
        "external TRACE certification",
        "external cMCP gateway certification",
        "hardware-backed TEE attestation",
        "customer procurement approval",
        "25-30 distinct external founder/developer feedback forms",
    ],
}
receipt_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

if [[ "$receipt_output" != "$default_receipt" ]]; then
  cp "$receipt_output" "$default_receipt"
fi

safety_report="$buyer_dir/ENTERPRISE_BUYER_PACKET_SAFETY.json"
"$python_bin" - "$buyer_dir" "$safety_report" <<'PY'
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

root = Path(sys.argv[1]).resolve()
safety_report = Path(sys.argv[2]).resolve()

forbidden_content_patterns = [
    (re.compile(r"jwt=", re.IGNORECASE), "private review link or JWT query parameter"),
    (re.compile(r"https?://(?:127\.0\.0\.1|localhost|\[::1\])[:/?#][^\s\"')>]*(?:jwt|session)=", re.IGNORECASE), "private localhost review link"),
    (re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "Authorization bearer token"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9_.-]{24,}", re.IGNORECASE), "bearer token"),
    (re.compile(r"evaluation_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "evaluation token"),
    (re.compile(r"session_token[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "session token"),
    (re.compile(r"review_jwt[\"':=\s]+[A-Za-z0-9_.-]{12,}", re.IGNORECASE), "review JWT"),
    (re.compile(r"AGENT_CAPSULE_TRUST_RECORD_SECRET[\"':=\s]+[A-Za-z0-9_.-]{8,}"), "trust-record signing secret value"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
]
forbidden_suffixes = {".enc", ".log"}
forbidden_path_parts = {"payloads", "keys"}
problems: list[dict[str, str]] = []
scanned_files = 0

for path in sorted(root.rglob("*")):
    if not path.is_file() or path.resolve() == safety_report:
        continue
    relative = path.relative_to(root).as_posix()
    parts = set(Path(relative).parts)
    if path.suffix in forbidden_suffixes:
        problems.append({"path": relative, "reason": "forbidden local artifact suffix %s" % path.suffix})
    if parts & forbidden_path_parts:
        problems.append({"path": relative, "reason": "raw local payload/key directory is not sendable"})
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        problems.append({"path": relative, "reason": "non-text artifact requires explicit export review"})
        continue
    scanned_files += 1
    for pattern, reason in forbidden_content_patterns:
        if pattern.search(text):
            problems.append({"path": relative, "reason": reason})

payload = {
    "receipt_type": "agent_capsule.enterprise_buyer_packet_safety_scan",
    "receipt_version": 1,
    "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "root": root.as_posix(),
    "status": "passed" if not problems else "failed",
    "scanned_files": scanned_files,
    "forbidden_suffixes": sorted(forbidden_suffixes),
    "forbidden_path_parts": sorted(forbidden_path_parts),
    "forbidden_content_checks": [reason for _pattern, reason in forbidden_content_patterns],
    "problems": problems,
}
safety_report.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
if problems:
    for problem in problems:
        print("Unsafe enterprise buyer packet file: %s (%s)" % (problem["path"], problem["reason"]), file=sys.stderr)
    raise SystemExit("enterprise buyer packet safety scan failed")
PY

if [[ -n "$zip_path" ]]; then
  "$python_bin" - "$buyer_dir" "$zip_path" <<'PY'
import sys
import zipfile
from pathlib import Path

root = Path(sys.argv[1]).resolve()
zip_path = Path(sys.argv[2]).resolve()
zip_path.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for path in sorted(root.rglob("*")):
        if path.is_file():
            archive.write(path, path.relative_to(root.parent).as_posix())
PY
fi

echo
echo "Enterprise buyer packet directory: $buyer_dir"
if [[ -n "$zip_path" ]]; then
  echo "Sendable enterprise buyer zip: $zip_path"
fi
echo "Enterprise buyer packet receipt: $receipt_output"
echo "Readiness status: $overall_status"

if [[ "$require_enterprise_ready" -eq 1 && "$overall_status" != "enterprise_pilot_ready" ]]; then
  echo "Enterprise buyer packet created, but enterprise-ready handoff is blocked because status is $overall_status." >&2
  echo "Open $report_md for the required actions." >&2
  exit 1
fi

echo "Status: enterprise buyer packet created."
