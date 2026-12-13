#!/usr/bin/env bash
# ==============================================================================
# PROJECT CHILLE - FLEET TEARDOWN SCRIPT
# Gracefully stops all Project Chille distributed microservices.
# ==============================================================================

set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_DIR="$PROJECT_ROOT/.run"

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${BOLD}${CYAN}===================================================================${NC}"
echo -e "${BOLD}${CYAN}             PROJECT CHILLE - STOPPING FLEET                       ${NC}"
echo -e "${BOLD}${CYAN}===================================================================${NC}"

stop_pid() {
    local name="$1"
    local pid_file="$2"
    if [ -f "$pid_file" ]; then
        local pid=$(cat "$pid_file")
        if kill -0 "$pid" 2>/dev/null; then
            echo "Stopping ${name} (PID: ${pid})..."
            kill "$pid" 2>/dev/null || true
            sleep 0.5
            if kill -0 "$pid" 2>/dev/null; then
                kill -9 "$pid" 2>/dev/null || true
            fi
            echo -e "${GREEN}✓ ${name} stopped.${NC}"
        else
            echo "${name} was not running."
        fi
        rm -f "$pid_file"
    fi
}

stop_pid "Central Dispatcher" "$PID_DIR/dispatcher.pid"
stop_pid "Sandbox Worker" "$PID_DIR/sandbox_worker.pid"
stop_pid "Safe Mock Server" "$PID_DIR/mock_server.pid"

# Cleanup any orphaned processes on known fleet ports
for port in 8000 8001 9080 9443; do
    pids=$(lsof -ti:${port} 2>/dev/null || true)
    if [ -n "$pids" ]; then
        echo -e "${YELLOW}Killing remaining process on port ${port}...${NC}"
        kill -9 $pids 2>/dev/null || true
    fi
done

echo
echo -e "${BOLD}${GREEN}All Project Chille services stopped cleanly.${NC}"
