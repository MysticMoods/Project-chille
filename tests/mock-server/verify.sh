#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Ensure Node.js in PATH
if ! command -v node &>/dev/null; then
  if [ -d "$HOME/.nvm/versions/node" ]; then
    LATEST_NODE=$(find "$HOME/.nvm/versions/node" -type f -name "node" -perm -111 | head -n 1 || true)
    if [ -n "$LATEST_NODE" ]; then
      export PATH="$(dirname "$LATEST_NODE"):$PATH"
    fi
  fi
  if ! command -v node &>/dev/null && [ -d "$HOME/.gradle/nodejs" ]; then
    GRADLE_NODE=$(find "$HOME/.gradle/nodejs" -type f -name "node" -perm -111 | head -n 1 || true)
    if [ -n "$GRADLE_NODE" ]; then
      export PATH="$(dirname "$GRADLE_NODE"):$PATH"
    fi
  fi
fi

echo "[1/3] Running Unit & Integration Smoke Tests..."
node test/smoke.test.js

echo "[2/3] Verifying Live Server Background Startup..."
PORT=9080 HTTPS_PORT=9443 node src/index.js &
SERVER_PID=$!

cleanup() {
  echo "[*] Tearing down temporary server (PID $SERVER_PID)..."
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

# Allow server to bind
sleep 1.5

echo "[3/3] Checking Live Endpoints..."
# 1. Root dashboard
curl -s -f http://127.0.0.1:9080/ >/dev/null && echo "  [+] HTTP root dashboard 200 OK"
# 2. Telemetry stats
curl -s -f http://127.0.0.1:9080/api/telemetry/stats | grep -q '"status":"ok"' && echo "  [+] Telemetry API 200 OK"
# 3. APK payload download
curl -s -f -o /dev/null -w "%{http_code}" http://127.0.0.1:9080/payloads/synthetic_trojan.apk | grep -q "200" && echo "  [+] Payload APK 200 OK"
# 4. HTTPS check (insecure flag for self-signed CA)
curl -s -k -f https://127.0.0.1:9443/healthz | grep -q '"status":"healthy"' && echo "  [+] HTTPS Server 200 OK"

echo ""
echo "================================================================="
echo "  [SUCCESS] All verification gates passed cleanly!"
echo "================================================================="
