#!/usr/bin/env bash
set -euo pipefail

deps_dir="${TMPDIR:-/tmp}/agent-capsule-python-deps"
python_bin="${AGENT_CAPSULE_PYTHON:-python3}"
if [ -n "${BASH_SOURCE:-}" ]; then
  script_path="${BASH_SOURCE[0]}"
elif [ -n "${ZSH_VERSION:-}" ]; then
  eval 'script_path="${(%):-%x}"'
else
  script_path="$0"
fi
repo_root="$(cd "$(dirname "$script_path")/.." && pwd)"
mkdir -p "$deps_dir"

if ! PYTHONPATH="$deps_dir" "$python_bin" -c "import cryptography" >/dev/null 2>&1; then
  PIP_DISABLE_PIP_VERSION_CHECK=1 "$python_bin" -m pip install --quiet --target "$deps_dir" "cryptography>=42.0.0"
fi

export PYTHONPATH="$deps_dir:$repo_root/local-api/src:$repo_root/policy-engine/src:$repo_root/sdk-python/src${PYTHONPATH:+:$PYTHONPATH}"
