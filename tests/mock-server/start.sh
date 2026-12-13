#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Ensure Node.js & npm are discoverable in PATH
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

if ! command -v node &>/dev/null; then
  echo "[-] ERROR: Node.js runtime not found in PATH or ~/.nvm"
  exit 1
fi

echo "[*] Using Node.js: $(node --version) at $(which node)"

# 1. Ensure node dependencies installed
if [ ! -d "node_modules" ]; then
  echo "[*] Installing node dependencies..."
  npm install --quiet
fi

# 2. Ensure test TLS certificates exist
if [ ! -f "certs/server.crt" ] || [ ! -f "certs/server.key" ]; then
  echo "[*] Generating test TLS certificates..."
  bash certs/generate-certs.sh
fi

# 3. Ensure safe synthetic artifacts exist
if [ ! -f "artifacts/synthetic_trojan.apk" ] || [ ! -f "artifacts/Salary_Statement_2026.zip" ]; then
  echo "[*] Compiling synthetic safe artifacts..."
  bash artifacts/build-artifacts.sh
fi

PORT="${PORT:-8080}"
HTTPS_PORT="${HTTPS_PORT:-8443}"
HOST="${HOST:-0.0.0.0}"

echo "================================================================="
echo "  Project Chille - Safe Mock Attacker Server (Squad 4)"
echo "================================================================="
echo "  HTTP Server:   http://${HOST}:${PORT}"
echo "  HTTPS Server:  https://${HOST}:${HTTPS_PORT}"
echo "  Dashboard:     http://localhost:${PORT}/"
echo "  Telemetry API: http://localhost:${PORT}/api/telemetry"
echo "================================================================="

exec node src/index.js
