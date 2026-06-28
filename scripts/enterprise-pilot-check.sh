#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
verify_script="${AGENT_CAPSULE_VERIFY_REAL_AGENT_REVIEW:-$repo_root/scripts/verify-real-agent-review.sh}"
report_script="${AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT:-$repo_root/scripts/enterprise-pilot-readiness-report.py}"
output_root="${AGENT_CAPSULE_ENTERPRISE_PILOT_OUTPUT_ROOT:-$repo_root/.agent-capsule/run/enterprise-pilot-checks}"
manifest_path="${AGENT_CAPSULE_MANIFEST:-}"
policy_path="${AGENT_CAPSULE_POLICY:-$repo_root/agent-capsule.policy.yaml}"
external_assurance_evidence="${AGENT_CAPSULE_EXTERNAL_ASSURANCE:-}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/enterprise-pilot-check.sh --manifest .agent-capsule/manifests/capsule-manifest.json --policy agent-capsule.policy.yaml -- <real-agent-command>
  AGENT_CAPSULE_MANIFEST=.agent-capsule/manifests/capsule-manifest.json bash scripts/enterprise-pilot-check.sh -- <real-agent-command>

Runs a real-agent review, generates the enterprise pilot readiness report from
the resulting trust record, and fails unless the report status is
enterprise_pilot_ready.

Use this for high-expectation pilots only. First founder tests can use
client-readiness-check.sh and start-local-review.sh; this gate requires a
signed manifest, committed policy, and enterprise attachments.

Options:
  --external-assurance-evidence PATH
      Optional agent_capsule.external_assurance_evidence.v1 JSON created with
      scripts/create-external-assurance-evidence.py. The lower-level trust
      record generator only upgrades external TRACE/cMCP/hardware/etc claims
      for validated, hash-bound sections.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --manifest." >&2
        usage >&2
        exit 2
      fi
      manifest_path="$2"
      shift 2
      ;;
    --policy)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --policy." >&2
        usage >&2
        exit 2
      fi
      policy_path="$2"
      shift 2
      ;;
    --external-assurance-evidence)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Missing value for --external-assurance-evidence." >&2
        usage >&2
        exit 2
      fi
      external_assurance_evidence="$2"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    --example|--claims-triage-example)
      echo "enterprise-pilot-check.sh requires a real agent command; do not use --example." >&2
      usage >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

agent_command=("$@")
if [[ ${#agent_command[@]} -eq 0 ]]; then
  echo "Missing real agent command." >&2
  usage >&2
  exit 2
fi

"$python_bin" "$repo_root/scripts/check-real-agent-command.py" -- "${agent_command[@]}"

if [[ -z "$manifest_path" ]]; then
  echo "enterprise-pilot-check.sh requires --manifest or AGENT_CAPSULE_MANIFEST." >&2
  echo "Run capsule build first, then rerun this gate with the signed manifest." >&2
  exit 2
fi

if [[ ! -f "$manifest_path" ]]; then
  echo "Manifest not found: $manifest_path" >&2
  exit 2
fi

if [[ ! -f "$policy_path" ]]; then
  echo "Policy not found: $policy_path" >&2
  echo "Enterprise pilot checks require the committed policy that declares the observed high-risk destinations." >&2
  exit 2
fi

if [[ -n "$external_assurance_evidence" && ! -f "$external_assurance_evidence" ]]; then
  echo "External assurance evidence not found: $external_assurance_evidence" >&2
  exit 2
fi

run_id="$("$python_bin" - <<'PY'
from datetime import datetime, timezone
import secrets

print("%s-%s" % (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), secrets.token_hex(3)))
PY
)"
output_dir="$output_root/$run_id"
mkdir -p "$output_dir"
verify_log="$output_dir/verify-real-agent-review.log"
report_json="$output_dir/enterprise-pilot-readiness.json"
report_md="$output_dir/enterprise-pilot-readiness.md"
summary_json="$output_dir/summary.json"

cd "$repo_root"

echo "Enterprise pilot check"
echo "Manifest: $manifest_path"
echo "Policy: $policy_path"
if [[ -n "$external_assurance_evidence" ]]; then
  echo "External assurance evidence: $external_assurance_evidence"
fi
echo "Agent command: ${agent_command[*]}"

AGENT_CAPSULE_MANIFEST="$manifest_path" \
AGENT_CAPSULE_POLICY="$policy_path" \
AGENT_CAPSULE_EXTERNAL_ASSURANCE="$external_assurance_evidence" \
AGENT_CAPSULE_POLICY_COMMIT_VERIFIED=1 \
  "$verify_script" -- "${agent_command[@]}" | tee "$verify_log"

trust_record_path="$(
  "$python_bin" - "$verify_log" <<'PY'
import sys
from pathlib import Path

for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    if line.startswith("Enterprise trust record: "):
        print(line.split(": ", 1)[1].strip())
        raise SystemExit(0)
raise SystemExit(1)
PY
)" || {
  echo "Could not find enterprise trust record path in $verify_log" >&2
  exit 1
}

if [[ ! -f "$trust_record_path" ]]; then
  echo "Enterprise trust record file not found: $trust_record_path" >&2
  exit 1
fi

"$python_bin" "$report_script" "$trust_record_path" --output "$report_json" --json >"$summary_json"
"$python_bin" "$report_script" "$trust_record_path" --output "$report_md" --markdown >/dev/null

overall_status="$("$python_bin" - "$report_json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(payload.get("overall_status") or "")
PY
)"

if [[ "$overall_status" != "enterprise_pilot_ready" ]]; then
  echo "Enterprise pilot check failed: $overall_status" >&2
  "$python_bin" - "$report_json" <<'PY' >&2
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for action in payload.get("required_actions", []):
    print("- %s" % action)
PY
  echo "Readiness report: $report_md" >&2
  exit 1
fi

cat <<EOF

Enterprise pilot check passed.
Trust record: $trust_record_path
Readiness report: $report_md
Summary: $summary_json
EOF
