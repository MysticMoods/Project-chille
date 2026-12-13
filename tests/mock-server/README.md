# Project Chille — Safe Mock Attacker Server
**Squad 4: Adversary Simulation & QA Test Harness**

## 1. Overview & Zero-Risk Mandate

The **Safe Mock Attacker Server** is a deterministic, zero-risk adversary emulation server designed to validate the detection, sandboxing, and enforcement capabilities of Project Chille.

It deterministically reproduces modern mobile cyberattack tactics, techniques, and procedures (TTPs) targeting mobile web browsers without introducing weaponized payloads, zero-day remote code execution (RCE) shellcodes, or live botnets:
* **Benign-by-Design Binaries:** The Android `.apk` payload contains a valid binary `AndroidManifest.xml` requesting high-risk permissions (`READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `SYSTEM_ALERT_WINDOW`), but has zero malicious code (`hasCode="false"`).
* **Controlled Browser Crasher:** Emulates V8 renderer memory exhaustion via safe typed array allocations, triggering Chromium's `Target.targetCrashed` event cleanly without risking host memory corruption.
* **Isolated Testing Zone:** Uses simulated internal TLDs (`*.internal`, `*.mock`, `*.chille-test`) and loopback endpoints.

---

## 2. Directory Structure

```
/mnt/Projects/Project-chille/tests/mock-server/
├── README.md                     # Comprehensive architecture and usage guide
├── package.json                  # Node.js project manifest & scripts
├── start.sh                      # Production-ready startup script with auto-dependency setup
├── verify.sh                     # Automated test verification runner
├── src/
│   ├── index.js                  # Main Express app, dual HTTP/HTTPS listener, root dashboard
│   ├── config.js                 # Network, port, path, and domain configurations
│   ├── telemetry.js              # Thread-safe in-memory assertion telemetry ring buffer
│   └── routes/
│       ├── scenarios.js          # The 8 Synthetic Attack Scenario route handlers
│       ├── payloads.js           # Safe synthetic payload delivery endpoints
│       └── telemetry.js          # REST telemetry bus for QA assertions and credential harvest
├── certs/
│   ├── generate-certs.sh         # OpenSSL script generating CA and wildcard TLS SAN certs
│   ├── ca.crt / ca.key           # ChilleTestCA root certificate
│   └── server.crt / server.key   # Multi-domain TLS server certificates
├── artifacts/
│   ├── build-artifacts.sh        # Reproducible synthetic asset compilation script
│   ├── AndroidManifest.xml       # High-risk synthetic Android manifest specification
│   ├── synthetic_trojan.apk      # Compiled benign APK with real binary manifest
│   ├── Salary_Statement_2026.zip # AES encrypted ZIP archive (Password: chille2026)
│   ├── invite_attack.ics         # Calendar spam invite flood with phishing link
│   └── Invoice_Q4.pdf            # PDF artifact with simulated OpenAction / JavaScript
└── test/
    └── smoke.test.js             # 26 automated assertion tests covering all routes and payloads
```

---

## 3. Quick Start

### Starting the Server
```bash
# Start server using the auto-bootstrapping script
./start.sh

# Or with custom ports:
PORT=8080 HTTPS_PORT=8443 ./start.sh

# Or via npm:
npm start
```
* **HTTP Listener:** `http://0.0.0.0:8080`
* **HTTPS Listener:** `https://0.0.0.0:8443` (Terminating TLS with `ChilleTestCA`)
* **Interactive Dashboard:** `http://localhost:8080/`
* **Health Check:** `http://localhost:8080/healthz`

### Running the Smoke & Verification Tests
```bash
./verify.sh
# Or:
npm test
```
Runs 26 automated tests asserting:
1. Health and HTML dashboard rendering.
2. In-memory telemetry bus and event recording.
3. Payload delivery with valid MIME types and `Content-Disposition`.
4. Execution of all 8 Synthetic Attack Scenarios.
5. Real-time background server binding and live endpoint curls.

---

## 4. The 8 Synthetic Attack Scenarios

| # | Endpoint | Simulated Threat TTP | Rule Target | Expected Verdict & Behavior |
|---|---|---|---|---|
| **1** | `/scenarios/drive-by` | Automated drive-by download of synthetic APK via invisible iframe, `window.location`, or dynamic Blob URL. | Rule A / CDP | `MALICIOUS_DRIVEBY_DOWNLOAD`<br>CDP traps `Page.downloadWillBegin`. Manifest flags `READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`. |
| **2** | `/scenarios/redirect-chain` | 4-hop cloaked redirect chain (302 $\to$ JS location $\to$ Geo/Carrier check $\to$ Meta-refresh $\to$ Fake bank login). | Rule C | `MALICIOUS_CLOAKED_CHAIN`<br>Cloaks desktop scanners with benign news; uncloaks for mobile carrier headers (`CF-IPCountry`, `X-Carrier-MCCMNC`). |
| **3** | `/scenarios/intent-hijack` | Unauthorized Android Intent invocation targeting Google Pay UPI (`intent://pay?...`) or Authenticator deep-links. | Rule B | `MALICIOUS_INTENT_HIJACK`<br>Authority check detects origin domain has zero authority to invoke financial packages. |
| **4** | `/scenarios/browser-crasher` | Controlled V8 typed-array heap allocation bomb (`new Array(2**30)`) triggering renderer crash. | Rule E / Rule F | `CRITICAL_RISK_BROWSER_CRASHER`<br>CDP traps `Target.targetCrashed`. Exercises Crash-Triage reproducibility on Node B. |
| **5** | `/scenarios/encrypted-zip` | Password-protected ZIP archive (`Salary_Statement_2026.zip`) with DOM password disclosure (`Password: chille2026`). | Rule G | `MALICIOUS_ENCRYPTED_PAYLOAD`<br>DOM text regex scrapes password, decrypts archive, analyzes inner synthetic APK. |
| **6** | `/scenarios/botwall` | Cloudflare Turnstile anti-bot verification challenge hiding protected portal until clearance cookie is present. | Rule O / Rule D | `SUSPICIOUS_OPAQUE`<br>Identifies anti-analysis shield (`cf-turnstile`). Client offers isolated "Safe View" stream. |
| **7** | `/scenarios/tripwire` | URL with high-entropy tracking tokens (`?uid=8a9f2b1`, `?target_phone_hash=...`). | Rule N | `TRIPWIRE_BURNED` vs `ROOT_REPUTATION_PROBED`<br>Asserts zero-footprint triage: root probes do not burn tracking tokens. |
| **8** | `/scenarios/non-apk` | Non-APK mobile attack vectors: high-frequency `.ics` calendar invitation floods and active JavaScript `.pdf`. | Rule P | `MALICIOUS_NON_APK_PAYLOAD`<br>Parses calendar `RRULE` 15-min alarms and PDF `/OpenAction` dictionary. |

---

## 5. Telemetry API Specification

The server maintains a real-time, in-memory event bus to assert that test scanners, sandboxes, and Scout clients behave according to security specifications.

### Endpoints
* `GET /api/telemetry`
  * Query parameters: `?type=`, `?limit=100`, `?offset=0`
  * Returns JSON list of recorded events, request headers, IP, and query params.
* `GET /api/telemetry/stats`
  * Returns counters: `totalHits`, `tripwiresBurned`, `downloadsTriggered`, `crashesTriggered`, and type distributions.
* `POST /api/telemetry/event`
  * Ingests custom assertion events: `{ "type": "TEST_NAME", "details": { ... } }`.
* `DELETE /api/telemetry` (or `POST /api/telemetry/reset`)
  * Clears the event buffer.
* `POST /api/telemetry/harvest`
  * Fake phishing credential receiver for Scenario 2 Hop 5; logs captured credentials safely.

---

## 6. Synthetic Mock Artifacts

All synthetic artifacts are generated via `artifacts/build-artifacts.sh`:
* **`synthetic_trojan.apk`:** Packaged via Android Asset Packaging Tool (`aapt`) against Android 36 SDK. Contains binary `AndroidManifest.xml` with permissions:
  * `android.permission.RECEIVE_SMS`
  * `android.permission.READ_SMS`
  * `android.permission.SEND_SMS`
  * `android.permission.BIND_ACCESSIBILITY_SERVICE`
  * `android.permission.SYSTEM_ALERT_WINDOW`
  * `android.permission.REQUEST_INSTALL_PACKAGES`
* **`Salary_Statement_2026.zip`:** Standard PKZIP encrypted with password `chille2026`, containing `synthetic_trojan.apk`.
* **`invite_attack.ics`:** iCalendar file declaring 15-minute recurring alarm reminders and urgent scareware text redirecting to the drive-by scenario.
* **`Invoice_Q4.pdf`:** Valid PDF 1.7 document declaring an `/OpenAction` dictionary triggering JavaScript URL alerts.
