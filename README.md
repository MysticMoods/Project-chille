# Project Chille 🛡️⚡
> **Proactive Mobile Link Inspection & Ephemeral Threat Containment Platform**

[![Tests](https://img.shields.io/badge/tests-125%20passed-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/platform-Android%20%7C%20ARM64%20SBC-blue.svg)]()
[![Zero-JVM](https://img.shields.io/badge/detonation-zero--JVM%20Python%2FNode-success.svg)]()
[![Privacy](https://img.shields.io/badge/privacy-Rule%20N%20zero--leakage-purple.svg)]()

Project Chille is an edge-native threat containment platform designed to neutralize drive-by APK downloads, zero-day phishing schemes, and social engineering traps **before** a mobile user taps a link.

---

## 🏛️ System Architecture

```
[ Incoming Notification / Clipboard ]
                  │
                  ▼
         [ The Scout (Rule N) ]
    (Zero-leakage URL extraction & immediate RAM wipe)
                  │
                  ▼
       [ The Gatekeeper (VPN TUN) ] ──────────────┐
  (UDP Port 53 Hold Queue / Port 853 DoT RST)     │
                  │                               │
                  ▼                               ▼
       [ Central Dispatcher ]          [ 0ms Herd Immunity ]
  (Bloom Filter + Whitelist + LRU)    (Local ThreatRepository DB)
                  │
         ┌────────┴────────┐
         ▼                 ▼
   [ Cache HIT ]     [ Cache MISS ]
  (Instant Verdict)        │
                           ▼
             [ ARM64 SBC Micro-Sandbox ]
           (CDP Trap + Timer Warp + CTA Click)
                           │
                           ▼
             [ Threat Intelligence Engine ]
         (Zero-JVM Pure Python AXML Analyzer)
```

### The 4 Pillars
1. **The Mobile Client (`android/`)**:
   - **The Scout:** Uses `NotificationListenerService` and `ClipboardManager` to capture incoming unverified URLs proactively. Enforces **Rule N (User Privacy Invariant)** by immediately zeroing memory buffers via `TransientMemoryWiper`.
   - **The Gatekeeper:** Employs a zero-leakage loopback `VpnService` (`10.254.1.1/32` pointing to DNS `10.254.1.2/32`). Forges RFC 1035 **NXDOMAIN in < 0.1ms** on UDP Port 53 for blocked domains, and emits **TCP RST-ACK in < 0.5ms** on TCP Port 853 to instantly collapse Private DNS (DoT) fallbacks. Maintains a strict **1,500ms fail-open hold budget**.
   - **User Experience:** Native Jetpack Compose dashboard, threat alert modal, and isolated, script-hardened **Safe View** activity.

2. **Central Ingestion & Threat Hash Dispatcher (`services/dispatcher/`)**:
   - Sub-millisecond Two-Tier Whitelist for global domains (e.g., google.com, github.com).
   - Double-hashed Bloom Filter ($n=100,000, p=0.01$) for $O(1)$ negative lookup.
   - Adaptive-TTL LRU Cache (48 hours for malware, 2 hours for safe domains).
   - Least-connections load balancer routing inspection jobs across physical ARM64 SBC worker nodes.

3. **Ephemeral Micro-Sandbox Detonation Worker (`services/sandbox-worker/`):**
   - Headless Chromium CDP runner optimized for ARM64 Single-Board Computers (Raspberry Pi 4/5, Rockchip RK3588).
   - Chrome DevTools Protocol (`Network.requestWillBeSent`, `Page.downloadWillBegin`) trapping background payloads and `intent://` scheme launches.
   - Two-phase virtual timer warping (+60,000ms acceleration) to defeat dormancy evasion.
   - Autonomous DOM clicker for high-probability Call-to-Action (CTA) triggers.

4. **Zero-JVM Threat Intelligence Engine (`services/threat-analyzer/`):**
   - Pure-Python binary AXML parser and APK certificate analyzer requiring **zero Java Virtual Machine runtime** on edge SBCs.
   - Mathematical closed-form risk formula:
     $$R_{APK} = \min\left(100, \left( \sum B_i + \sum S_j \right) \times M_{delivery} \times M_{cert} + P_{sdk} + P_{flags}\right)$$
   - Deep archive recursion, password scraping from DOM context, and APK certificate trust scoring.

---

## ⚡ Quickstart

### Prerequisites
- Linux OS (Ubuntu 22.04+ or Debian Bookworm)
- Node.js v20+ / v24+
- Python 3.10+
- Android SDK & Gradle 8.9 (for compiling Android APK)

### 1. Run the Complete Test Gauntlet
Execute all 125 tests across all 9 suites with a single command:
```bash
./test_all.sh
```

### 2. Start the Distributed Fleet
Launch the Mock Attacker Server, SBC Detonation Worker, and Central Dispatcher in background:
```bash
./run_fleet.sh
```
Check health endpoints:
- Central Dispatcher: `curl http://127.0.0.1:8000/healthz`
- Detonation Worker: `curl http://127.0.0.1:8001/healthz`
- Safe Mock Server: `curl http://127.0.0.1:9080/health`

Stop all fleet services:
```bash
./stop_fleet.sh
```

### 3. Compile the Android Client APK
Compile the Kotlin source into an installable debug APK:
```bash
cd android
./gradlew assembleDebug
```
The compiled APK will be located at:
`android/app/build/outputs/apk/debug/app-debug.apk`

Install on a connected device:
```bash
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

### 4. Deploy via Docker Compose
To run the server infrastructure in containers:
```bash
docker compose up -d
```

### 5. Provision an ARM64 SBC Edge Node
On a Raspberry Pi or Rockchip SBC:
```bash
./scripts/setup_sbc_node.sh http://<DISPATCHER_IP>:8000
```

---

## 🔒 Security Invariants & Compliance

| Rule | Invariant | Enforcement Mechanism |
|---|---|---|
| **Rule N** | **Zero User Privacy Leakage** | `TransientMemoryWiper` zeroes all CharArray/String buffers immediately post-URL regex extraction. Notification body and clipboard contents are never logged, stored, or sent to the network. |
| **Rule J** | **Zero JVM Footprint on SBCs** | SBC worker nodes run strictly Python 3 and Node.js. APK parsing uses pure-Python binary byte deserialization (`parsers/axml.py`). |
| **Rule G** | **Sub-millisecond Wire Blocking** | Gatekeeper intercepts DNS queries and forges RFC 1035 NXDOMAIN in $< 0.1\text{ms}$ on UDP port 53. |
| **Rule I** | **Private DNS (DoT) Fallback** | Forges TCP RST-ACK in $< 0.5\text{ms}$ on port 853 to prevent Android OS from falling back to encrypted DoT queries. |
| **Rule L** | **1,500ms Fail-Open Budget** | Coroutine hold queue fails open to preserve user browsing performance if sandboxing exceeds budget. |

---

## 🧪 Adversarial Test Harness Summary

Project Chille includes a comprehensive live-fire adversary gauntlet:
- **12 Synthetic Attack Scenarios:** Hosted on the dual HTTP/HTTPS Mock Server (`tests/mock-server/`).
- **Compiled Real Threat APKs:**
  - `fake_bank_overlay.apk`: Trojan with Accessibility, SMS, and Alert Window permissions (Scored **100/100 CRITICAL_MALICIOUS**).
  - `stealth_spyware.apk`: Stalkerware with Camera, Audio, and Location without launcher activity (Scored **51/100 SUSPICIOUS**).
  - `benign_calculator.apk`: Clean calculator with Vibrate only (Scored **0/100 SAFE - Zero False Positives**).
- **Chaos Fuzzing Gauntlet:** Validates resilience against truncated headers, malformed compression pointers, IDN Cyrillic homograph attacks, and concurrent load bursts.

---

## 📜 License
Internal Project - Apache 2.0 / Proprietary (DeepMind / Project Chille Team).
