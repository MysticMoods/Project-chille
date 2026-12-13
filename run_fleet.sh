#!/usr/bin/env bash
# ==============================================================================
# PROJECT CHILLE - FLEET STARTUP ORCHESTRATION
# Starts all Project Chille distributed microservices in the background.
# ==============================================================================

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="/home/john/.nvm/versions/node/v24.20.0/bin:$PATH"
export ANALYZER_PATH="$PROJECT_ROOT/services/threat-analyzer/analyze.py"
TSX="$PROJECT_ROOT/services/dispatcher/node_modules/.bin/tsx"

PID_DIR="$PROJECT_ROOT/.run"
mkdir -p "$PID_DIR"
LOG_DIR="$PROJECT_ROOT/logs"
mkdir -p "$LOG_DIR"

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${BOLD}${CYAN}===================================================================${NC}"
echo -e "${BOLD}${CYAN}            PROJECT CHILLE - STARTING DISTRIBUTED FLEET            ${NC}"
echo -e "${BOLD}${CYAN}===================================================================${NC}"

# Check if services are already running
if [ -f "$PID_DIR/mock_server.pid" ] && kill -0 "$(cat "$PID_DIR/mock_server.pid")" 2>/dev/null; then
    echo -e "${YELLOW}Warning: Services appear to already be running. Run ./stop_fleet.sh first.${NC}"
    exit 1
fi

# 1. Start Safe Mock Attacker Server (Ports 9080, 9443)
echo -e "${BOLD}[1/3] Starting Safe Mock Attacker Server on ports 9080 (HTTP) & 9443 (HTTPS)...${NC}"
(
    cd "$PROJECT_ROOT/tests/mock-server"
    PORT=9080 HTTPS_PORT=9443 nohup ./start.sh > "$LOG_DIR/mock_server.log" 2>&1 &
    echo $! > "$PID_DIR/mock_server.pid"
)

# 2. Start SBC Detonation Worker (Port 8001)
echo -e "${BOLD}[2/3] Starting Ephemeral Sandbox Detonation Worker on port 8001...${NC}"
(
    cd "$PROJECT_ROOT/services/sandbox-worker"
    PORT=8001 ANALYZER_PATH="$ANALYZER_PATH" nohup "$TSX" src/index.ts > "$LOG_DIR/sandbox_worker.log" 2>&1 &
    echo $! > "$PID_DIR/sandbox_worker.pid"
)

# 3. Start Central Dispatcher (Port 8000)
echo -e "${BOLD}[3/3] Starting Central Threat Hash Dispatcher on port 8000...${NC}"
(
    cd "$PROJECT_ROOT/services/dispatcher"
    PORT=8000 WORKER_URLS="http://127.0.0.1:8001" nohup "$TSX" src/index.ts > "$LOG_DIR/dispatcher.log" 2>&1 &
    echo $! > "$PID_DIR/dispatcher.pid"
)

# Wait and verify healthz endpoints
echo "Waiting for all microservices to report healthy..."
HEALTH_TIMEOUT=15

check_service() {
    local url="$1"
    local name="$2"
    local counter=0
    while [ $counter -lt $HEALTH_TIMEOUT ]; do
        if curl -sf "$url" > /dev/null 2>&1; then
            echo -e "${GREEN}✓ ${name} is UP and responding.${NC}"
            return 0
        fi
        sleep 0.5
        counter=$((counter + 1))
    done
    echo -e "${YELLOW}! ${name} took longer than expected to report healthy.${NC}"
    return 1
}

check_service "http://127.0.0.1:9080/healthz" "Safe Mock Server" || true
check_service "http://127.0.0.1:8001/healthz" "Detonation Worker" || true
check_service "http://127.0.0.1:8000/healthz" "Central Dispatcher" || true

echo
echo -e "${BOLD}${GREEN}===================================================================${NC}"
echo -e "${BOLD}${GREEN}             PROJECT CHILLE FLEET IS ONLINE & ACTIVE!              ${NC}"
echo -e "${BOLD}${GREEN}===================================================================${NC}"
echo -e "  - Central Ingestion API:      http://127.0.0.1:8000"
echo -e "  - Sandbox Worker Node:        http://127.0.0.1:8001"
echo -e "  - Safe Mock Attacker Server:  http://127.0.0.1:9080 & https://127.0.0.1:9443"
echo -e "  - Logs stored in:             $LOG_DIR/"
echo -e "  - Stop fleet with:            ./stop_fleet.sh"
echo
