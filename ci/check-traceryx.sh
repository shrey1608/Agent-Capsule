#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

(
  cd agent-capsule-console
  export PLAYWRIGHT_HOST="${PLAYWRIGHT_HOST:-127.0.0.1}"
  export PLAYWRIGHT_PORT="${PLAYWRIGHT_PORT:-3018}"
  export PLAYWRIGHT_WEB_SERVER_COMMAND="TRACERYX_ALLOW_LOCAL_AGENT=1 TRACERYX_INSECURE_LOCAL_COOKIES=1 TRACERYX_RUNTIME_DATA_NAMESPACE=playwright TRACERYX_JWT_SECRET=playwright-runtime-secret HOSTNAME=${PLAYWRIGHT_HOST} PORT=${PLAYWRIGHT_PORT} node .next/standalone/server.js"
  npm run lint
  npm run build
  rm -rf .next/standalone/.next/static .next/standalone/public
  cp -R .next/static .next/standalone/.next/static
  cp -R public .next/standalone/public
  npx tsc --noEmit
  npm run test:ui
)

python3 scripts/traceryx-release-audit.py

echo "TracerYX release gate passed."
