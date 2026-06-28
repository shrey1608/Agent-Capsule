#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

bash ci/check-phase12.sh
source ci/python-env.sh
export PYTHONPATH="$repo_root/cli/src:$PYTHONPATH"

(
  cd sdk-typescript
  npm ci --no-audit
  npm run typecheck
  npm test
)

"${AGENT_CAPSULE_PYTHON:-python3}" - <<'PY'
import json
from pathlib import Path

from agent_capsule.safe_trace import export_safe_trace_from_store, scan_safe_trace
from agent_capsule.trace_store import EncryptedTraceStore

trace_dir = Path("sdk-typescript/build/conformance/typescript-trace-store")
store = EncryptedTraceStore(trace_dir)
summaries = store.list_traces()
assert summaries, "TypeScript trace store did not contain trace metadata"
summary = summaries[-1]
trace = store.read_trace(summary["trace_id"])
assert trace["language"] == "typescript"
index_path = trace_dir / "payload-index" / ("%s.json" % trace["trace_id"])
payload_index = json.loads(index_path.read_text(encoding="utf-8"))
assert payload_index, "TypeScript trace store did not contain payload index records"
payload = store.read_payload(trace["trace_id"], payload_index[0]["payload_id"])
assert payload["content_hash"] == payload_index[0]["content_hash"]
safe_trace = export_safe_trace_from_store(store, trace["run_id"])
assert safe_trace["content_hashes"]
assert not scan_safe_trace(safe_trace)
print("TypeScript local trace store is readable by the Python bridge.")
PY

if javac -version >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
  rm -rf sdk-java/build
  mkdir -p sdk-java/build/classes
  find sdk-java/src/main/java sdk-java/src/test/java -name '*.java' | sort > sdk-java/build/sources.txt
  javac -d sdk-java/build/classes @sdk-java/build/sources.txt
  java -cp sdk-java/build/classes dev.agentcapsule.ConformanceTest
  "${AGENT_CAPSULE_PYTHON:-python3}" - <<'PY'
import json
from pathlib import Path

from agent_capsule.safe_trace import export_safe_trace_from_store, scan_safe_trace
from agent_capsule.trace_store import EncryptedTraceStore

trace_dir = Path("sdk-java/build/conformance/java-trace-store")
store = EncryptedTraceStore(trace_dir)
summaries = store.list_traces()
assert summaries, "Java trace store did not contain trace metadata"
summary = summaries[-1]
trace = store.read_trace(summary["trace_id"])
assert trace["language"] == "java"
index_path = trace_dir / "payload-index" / ("%s.json" % trace["trace_id"])
payload_index = json.loads(index_path.read_text(encoding="utf-8"))
assert payload_index, "Java trace store did not contain payload index records"
payload = store.read_payload(trace["trace_id"], payload_index[0]["payload_id"])
assert payload["content_hash"] == payload_index[0]["content_hash"]
safe_trace = export_safe_trace_from_store(store, trace["run_id"])
assert safe_trace["content_hashes"]
assert not scan_safe_trace(safe_trace)
print("Java local trace store is readable by the Python bridge.")
PY
else
  echo "Skipping Java native tests because a JDK is not installed."
fi

if command -v go >/dev/null 2>&1; then
  (cd sdk-go && go test ./...)
  "${AGENT_CAPSULE_PYTHON:-python3}" - <<'PY'
import json
from pathlib import Path

from agent_capsule.safe_trace import export_safe_trace_from_store, scan_safe_trace
from agent_capsule.trace_store import EncryptedTraceStore

trace_dir = Path("sdk-go/build/conformance/go-trace-store")
store = EncryptedTraceStore(trace_dir)
summaries = store.list_traces()
assert summaries, "Go trace store did not contain trace metadata"
summary = summaries[-1]
trace = store.read_trace(summary["trace_id"])
assert trace["language"] == "go"
index_path = trace_dir / "payload-index" / ("%s.json" % trace["trace_id"])
payload_index = json.loads(index_path.read_text(encoding="utf-8"))
assert payload_index, "Go trace store did not contain payload index records"
payload = store.read_payload(trace["trace_id"], payload_index[0]["payload_id"])
assert payload["content_hash"] == payload_index[0]["content_hash"]
safe_trace = export_safe_trace_from_store(store, trace["run_id"])
assert safe_trace["content_hashes"]
assert not scan_safe_trace(safe_trace)
print("Go local trace store is readable by the Python bridge.")
PY
else
  echo "Skipping Go native tests because Go is not installed."
fi

if command -v cargo >/dev/null 2>&1; then
  (cd sdk-rust && cargo test)
  "${AGENT_CAPSULE_PYTHON:-python3}" - <<'PY'
import json
from pathlib import Path

from agent_capsule.safe_trace import export_safe_trace_from_store, scan_safe_trace
from agent_capsule.trace_store import EncryptedTraceStore

trace_dir = Path("sdk-rust/build/conformance/rust-trace-store")
store = EncryptedTraceStore(trace_dir)
summaries = store.list_traces()
assert summaries, "Rust trace store did not contain trace metadata"
summary = summaries[-1]
trace = store.read_trace(summary["trace_id"])
assert trace["language"] == "rust"
index_path = trace_dir / "payload-index" / ("%s.json" % trace["trace_id"])
payload_index = json.loads(index_path.read_text(encoding="utf-8"))
assert payload_index, "Rust trace store did not contain payload index records"
payload = store.read_payload(trace["trace_id"], payload_index[0]["payload_id"])
assert payload["content_hash"] == payload_index[0]["content_hash"]
safe_trace = export_safe_trace_from_store(store, trace["run_id"])
assert safe_trace["content_hashes"]
assert not scan_safe_trace(safe_trace)
print("Rust local trace store is readable by the Python bridge.")
PY
else
  echo "Skipping Rust native tests because Cargo is not installed."
fi

python3 ci/validate-phase13.py

echo "Phase 13 multi-language SDK checks passed."
