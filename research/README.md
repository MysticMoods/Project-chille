# Project Chille - Research & Analysis Documentation

This directory contains the formal **Research & Analysis Reports** produced by each specialized squad prior to any implementation phase.

## Squad Research Deliverables:

1. **`01_SANDBOX_ENGINE_RESEARCH.md`** (Squad 1: Sandbox Engine & Runtime)
   - Minimal containerized Chromium/Blink footprint on Linux ARM64.
   - Chrome DevTools Protocol (CDP) event trapping (`Page`, `Network`, `Fetch`).
   - JavaScript virtual timer fast-forwarding (`setTimeout`, `setInterval`).
   - Crash-Triage mechanics and process isolation.

2. **`02_THREAT_INTELLIGENCE_RESEARCH.md`** (Squad 2: Security & Threat Intelligence)
   - Lightweight Android binary/AXML parsing without full JVM dependencies.
   - Hazardous permission clustering & mathematical risk scoring model ($0–100$).
   - Password scraping heuristics for encrypted archives.
   - Non-APK payload threat detection (`.ics`, `.mobileconfig`, `.pdf`).

3. **`03_MOBILE_SYSTEMS_RESEARCH.md`** (Squad 3: Mobile Systems - Android Native)
   - Native Android `VpnService` TUN interface loopback DNS interception.
   - Handling Android Private DNS (DoT / Port 853) fallback without root.
   - `NotificationListenerService` and `ClipboardManager` lifecycle & battery optimization.
   - Safe View isolated rendering client interface.

4. **`04_RED_TEAM_TEST_HARNESS_RESEARCH.md`** (Squad 4: Adversary Simulation & QA)
   - Synthetic attack scenario design (drive-by triggers, cloaked redirects, memory crasher payloads).
   - Safe mock test server specification.
   - Verification matrix mapping to all 16 defense rules from `SYSTEM_DESIGN_PLAN.md`.
