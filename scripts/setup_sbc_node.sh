#!/usr/bin/env bash
# ==============================================================================
# PROJECT CHILLE - SBC HARDWARE NODE PROVISIONING SCRIPT
# Provisions an ARM64 Single-Board Computer (Raspberry Pi 4/5, Rockchip RK3588)
# as an ephemeral micro-sandbox worker node.
# ==============================================================================

set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${BOLD}${CYAN}===================================================================${NC}"
echo -e "${BOLD}${CYAN}     PROJECT CHILLE - ARM64 SBC NODE PROVISIONING & REGISTRATION   ${NC}"
echo -e "${BOLD}${CYAN}===================================================================${NC}"

# 1. Architecture Check
ARCH=$(uname -m)
echo "Checking host architecture: $ARCH"
if [ "$ARCH" != "aarch64" ] && [ "$ARCH" != "arm64" ] && [ "$ARCH" != "x86_64" ]; then
    echo -e "${RED}Error: Unsupported architecture $ARCH. Project Chille supports ARM64 (production) and x86_64 (emulated dev).${NC}"
    exit 1
fi

# 2. Discover Physical MAC Address
MAC_ADDR=$(ip link show | awk '/ether/ {print $2}' | head -n 1)
if [ -z "$MAC_ADDR" ]; then
    echo -e "${RED}Error: Could not discover physical MAC address for network interface.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Discovered physical hardware MAC address: ${MAC_ADDR}${NC}"

# 3. Check / Install Chromium for Headless Sandboxing
echo "Verifying Chromium installation..."
if ! command -v chromium &>/dev/null && ! command -v chromium-browser &>/dev/null; then
    echo -e "${YELLOW}Chromium not found. Installing system Chromium...${NC}"
    if command -v apt-get &>/dev/null; then
        sudo apt-get update && sudo apt-get install -y chromium-browser chromium
    else
        echo -e "${RED}Please install chromium manually using your package manager.${NC}"
        exit 1
    fi
fi
echo -e "${GREEN}✓ Chromium runtime ready.${NC}"

# 4. Check Node.js and Python 3
command -v node >/dev/null 2>&1 || { echo -e "${RED}Node.js is required but not installed.${NC}"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo -e "${RED}Python 3 is required but not installed.${NC}"; exit 1; }
echo -e "${GREEN}✓ Node.js $(node -v) and $(python3 --version) detected.${NC}"

# 5. Generate Systemd Unit Template
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE_FILE="/tmp/chille-worker.service"

cat <<EOF > "$SERVICE_FILE"
[Unit]
Description=Project Chille Ephemeral Micro-Sandbox Worker
After=network.target

[Service]
Type=simple
User=$(whoami)
WorkingDirectory=${SCRIPT_DIR}/services/sandbox-worker
Environment="NODE_ENV=production"
Environment="PORT=8001"
Environment="ANALYZER_PATH=${SCRIPT_DIR}/services/threat-analyzer/analyze.py"
ExecStart=$(which node) --import tsx/esm src/index.ts
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

echo -e "${GREEN}✓ Generated systemd service template at ${SERVICE_FILE}${NC}"
echo "To install as a permanent background service:"
echo "  sudo cp ${SERVICE_FILE} /etc/systemd/system/chille-worker.service"
echo "  sudo systemctl daemon-reload && sudo systemctl enable --now chille-worker"
echo

# 6. Node Registration with Central Dispatcher
DISPATCHER_URL="${1:-http://127.0.0.1:8000}"
echo "Attempting node registration with Dispatcher at ${DISPATCHER_URL}..."

REG_PAYLOAD=$(cat <<EOF
{
  "id": "sbc-$(hostname)",
  "url": "http://$(hostname -I | awk '{print $1}'):8001",
  "mac": "${MAC_ADDR}",
  "arch": "${ARCH}",
  "maxConcurrency": 4
}
EOF
)

if curl -s -X POST "${DISPATCHER_URL}/api/v1/workers" \
    -H "Content-Type: application/json" \
    -d "$REG_PAYLOAD" > /tmp/reg_response.json 2>&1; then
    echo -e "${GREEN}✓ Successfully registered node with Central Dispatcher:${NC}"
    cat /tmp/reg_response.json
    echo
else
    echo -e "${YELLOW}Note: Central Dispatcher not reachable at ${DISPATCHER_URL}. Node can register automatically on boot.${NC}"
fi

echo -e "${BOLD}${GREEN}===================================================================${NC}"
echo -e "${BOLD}${GREEN}           SBC NODE PROVISIONING PREPARATION COMPLETE!             ${NC}"
echo -e "${BOLD}${GREEN}===================================================================${NC}"
