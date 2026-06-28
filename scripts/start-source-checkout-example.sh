#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export AGENT_CAPSULE_CONSOLE_MODE="${AGENT_CAPSULE_CONSOLE_MODE:-dev}"
exec "$repo_root/scripts/start-local-evaluation.sh" --example "$@"
