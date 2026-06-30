#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${PLAYWRIGHT_BASE_URL:-}" ]]; then
  PLAYWRIGHT_PORT="$(
    python3 - <<'PY'
import os
import socket

preferred = int(os.environ.get("PLAYWRIGHT_PORT", "3018"))
for port in range(preferred, preferred + 100):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            continue
        print(port)
        raise SystemExit(0)
raise SystemExit("No free localhost port found for Playwright")
PY
  )"
  export PLAYWRIGHT_PORT
  export PLAYWRIGHT_WEB_SERVER_COMMAND="TRACERYX_ALLOW_LOCAL_AGENT=1 TRACERYX_RUNTIME_DATA_NAMESPACE=playwright TRACERYX_JWT_SECRET=playwright-runtime-secret TRACERYX_INSECURE_LOCAL_COOKIES=1 npm run start -- --port ${PLAYWRIGHT_PORT}"
fi

bash ci/check-phase7.sh

(
  cd agent-capsule-console
  npm ci --no-audit
  if [[ "${AGENT_CAPSULE_ENABLE_NPM_AUDIT:-0}" == "1" ]]; then
    npm audit --audit-level=moderate
  else
    echo "Skipping npm audit in local phase gate; set AGENT_CAPSULE_ENABLE_NPM_AUDIT=1 to run it."
  fi
  npm run build
  npx playwright install chromium
  npm run test:ui
)

echo "Phase 8 console checks passed."
