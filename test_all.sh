#!/usr/bin/env bash
# ==============================================================================
# PROJECT CHILLE - UNIFIED MASTER TEST GAUNTLET
# Runs all 8 test suites across backend, mobile wire protocol, and adversary tiers.
# ==============================================================================

set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="/home/john/.nvm/versions/node/v24.20.0/bin:$PATH"
TSX="$PROJECT_ROOT/services/dispatcher/node_modules/.bin/tsx"

GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m' # No Color

TOTAL_SUITES=9
PASSED_SUITES=0
FAILED_SUITES=0
FAILED_NAMES=()

echo -e "${BOLD}${CYAN}===================================================================${NC}"
echo -e "${BOLD}${CYAN}           PROJECT CHILLE - COMPLETE SYSTEM TEST GAUNTLET          ${NC}"
echo -e "${BOLD}${CYAN}===================================================================${NC}"
echo "Executing test gauntlet across all squads and components..."
echo

run_suite() {
    local suite_num="$1"
    local name="$2"
    local cmd="$3"
    local dir="$4"

    echo -e "${BOLD}[${suite_num}/${TOTAL_SUITES}] Running ${name}...${NC}"
    local start_time=$(date +%s)
    
    (cd "$dir" && eval "$cmd") > /tmp/chille_test_output.log 2>&1
    local status=$?
    local end_time=$(date +%s)
    local duration=$((end_time - start_time))

    if [ $status -eq 0 ]; then
        echo -e "${GREEN}✓ [PASS] ${name} (${duration}s)${NC}"
        PASSED_SUITES=$((PASSED_SUITES + 1))
    else
        echo -e "${RED}✗ [FAIL] ${name} (exit code ${status}, ${duration}s)${NC}"
        cat /tmp/chille_test_output.log | tail -n 25
        FAILED_SUITES=$((FAILED_SUITES + 1))
        FAILED_NAMES+=("$name")
    fi
    echo "-------------------------------------------------------------------"
}

# 1. Mock Attacker Server
run_suite 1 "Safe Mock Attacker Server (26 tests)" \
    "./verify.sh" \
    "$PROJECT_ROOT/tests/mock-server"

# 2. Pure-Python Zero-JVM Threat Analyzer
run_suite 2 "Threat Intelligence Engine (34 tests)" \
    "python3 -m unittest discover -s services/threat-analyzer/tests" \
    "$PROJECT_ROOT"

# 3. ARM64 Micro-Sandbox Detonation Worker
run_suite 3 "Sandbox Detonation Worker (20 tests)" \
    "npm test" \
    "$PROJECT_ROOT/services/sandbox-worker"

# 4. Central Ingestion & Threat Hash Dispatcher
run_suite 4 "Central Ingestion & Threat Hash Cache (22 tests)" \
    "npm test" \
    "$PROJECT_ROOT/services/dispatcher"

# 5. Mobile Wire-Level Protocol & Synthesis
run_suite 5 "Mobile Wire-Level Protocol (4 tests)" \
    "\"$TSX\" ../../android/test-harness/verify_wire_protocol.ts" \
    "$PROJECT_ROOT/services/dispatcher"

# 6. Native Android Gradle Unit Tests
run_suite 6 "Native Android Client Unit Tests (3 tests)" \
    "./gradlew testDebugUnitTest --quiet" \
    "$PROJECT_ROOT/android"

# 7. End-to-End Fleet Simulation
run_suite 7 "Closed-Loop E2E Fleet Simulation (6 stages)" \
    "\"$TSX\" tests/e2e_fleet_simulation.ts" \
    "$PROJECT_ROOT"

# 8. Live-Fire Adversary Gauntlet with Compiled Threat APKs
run_suite 8 "Live-Fire Adversary Gauntlet (6 tests)" \
    "\"$TSX\" tests/live_fire_adversary_test.ts" \
    "$PROJECT_ROOT"

# 9. Chaos & Adversary Fuzzing Gauntlet
run_suite 9 "Chaos Adversary Fuzzing Gauntlet (4 tests)" \
    "\"$TSX\" tests/chaos_adversary_fuzzing.ts" \
    "$PROJECT_ROOT"

# Final Audit Report
echo
echo -e "${BOLD}${CYAN}===================================================================${NC}"
echo -e "${BOLD}${CYAN}                       FINAL AUDIT REPORT                          ${NC}"
echo -e "${BOLD}${CYAN}===================================================================${NC}"
echo -e "Total Test Suites: ${TOTAL_SUITES}"
echo -e "${GREEN}Passed Suites:     ${PASSED_SUITES}${NC}"

if [ $FAILED_SUITES -eq 0 ]; then
    echo -e "${BOLD}${GREEN}ALL 125+ TESTS PASSED PERFECTLY - ZERO DEFECTS DETECTED!${NC}"
    exit 0
else
    echo -e "${RED}Failed Suites:     ${FAILED_SUITES}${NC}"
    for failed in "${FAILED_NAMES[@]}"; do
        echo -e "  - ${RED}${failed}${NC}"
    done
    exit 1
fi
