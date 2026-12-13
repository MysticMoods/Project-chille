# Project Chille: Threat Intelligence & Binary Inspection Service

High-throughput, lightweight static binary analysis and threat intelligence engine engineered specifically for resource-constrained ARM64 Single Board Computers (SBCs) and micro-workers in Project Chille.

## Key Features

1. **Pure-Python Architecture (Zero JVM):**
   - Eliminates heavy OpenJDK/JVM runtime dependencies (`apktool`, `jadx`, `baksmali`).
   - Cold-start latency reduced from $>1500\text{ ms}$ to $<5\text{ ms}$ ($0.013\text{ ms}$ per manifest parse).
   - Minimal memory footprint ($<15\text{ MB}$ RSS).

2. **Lightweight AXML Parser (`parsers/axml.py`):**
   - Decodes Android Binary XML (`AndroidManifest.xml`) streaming directly from in-memory ZIP buffers.
   - Extracts `package_name`, `versionCode`, `versionName`, `minSdkVersion`, `targetSdkVersion`, `<uses-permission>` tags, and application security flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`).
   - Resilient against obfuscation techniques (junk chunk injection, non-standard attribute offsets).
   - Full support for UTF-8 and UTF-16LE string pools, and Android resource map tables.

3. **In-Memory APK & Certificate Inspector (`parsers/apk.py`):**
   - Zero-disk execution: operates strictly via `io.BytesIO` streams to protect SBC physical storage.
   - Dual-scheme cryptographic certificate extraction:
     * **Scheme v1 (JAR signing):** Parses PKCS#7 / CMS signed data from `META-INF/*.RSA` or `*.DSA` or `*.EC`.
     * **Scheme v2/v3 (APK Signing Block):** Unpacks the binary signing block preceding the Central Directory.
   - Automatic Debug Keystore classification (`CN=Android Debug, O=Android, C=US`).
   - Anti-spoofing heuristic: Detects high-value target brand names (`com.whatsapp`, `com.google.android`, `com.paypal`, etc.) signed with unrecognized or debug keys.

4. **Mathematical Risk Scoring Engine ($0–100$) (`scoring/engine.py`):**
   - Implements the exact closed-form risk equation from `RESEARCH-02-THREAT-INTEL`:
     $$R_{APK} = \min\left(100, \; \text{round}\left( \left( \sum_{i=1}^{n} w_i \cdot p_i + \sum_{k=1}^{m} \Gamma_k(C_k) \right) \times M_{delivery} \times M_{cert} + \Delta_{targetSdk} + \Delta_{flags} \right) \right)$$
   - Toxic Synergies ($\Gamma_k$):
     * **Banking Triad (+25):** `READ_SMS` / `RECEIVE_SMS` + `SYSTEM_ALERT_WINDOW` / `RECEIVE_BOOT_COMPLETED` + `INTERNET`
     * **Autonomous RAT Quad (+30):** `BIND_ACCESSIBILITY_SERVICE` + `REQUEST_INSTALL_PACKAGES` (+ `SYSTEM_ALERT_WINDOW` / `INTERNET`)
     * **Unprompted Dropper (+20):** `REQUEST_INSTALL_PACKAGES` + `WRITE_EXTERNAL_STORAGE` + `RECEIVE_BOOT_COMPLETED`
     * **SMS Worm (+15):** `READ_CONTACTS` + `SEND_SMS`
   - Multipliers:
     * $M_{delivery}$: Drive-by ($1.45$), Deceptive ($1.25$), Explicit ($1.00$)
     * $M_{cert}$: Spoofed Mismatch ($1.50$), Debug Keystore ($1.35$), Self-signed Unknown ($1.15$), Verified ($0.50$), Unsigned ($1.00$)
   - SDK Evasion Adjustments ($\Delta_{targetSdk}$):
     * $targetSdkVersion < 23$: $+20.0$ (bypasses runtime permissions)
     * $23 \le targetSdkVersion < 29$: $+12.0$ (bypasses Scoped Storage)
     * $targetSdkVersion \ge 29$: $0.0$
   - Verdicts:
     * $0 - 29$: `SAFE`
     * $30 - 59$: `SUSPICIOUS`
     * $60 - 79$: `HIGH_RISK`
     * $80 - 100$: `CRITICAL_MALICIOUS`

5. **Encrypted Archive Password Scraper & Safe Unpacker (`parsers/archive.py`):**
   - Multi-lingual DOM credential regex engine covering English, Russian, Spanish, Portuguese, German, French, Chinese, and Vietnamese.
   - Extracts passwords from DOM text, clipboard targets (`data-clipboard-text`), and HTML formatting tags (`<code>`, `<pre>`, `<kbd>`).
   - Attempts in-memory decryption using candidate passwords and attacker fallback lists.
   - Deploys strict anti-zip-bomb guardrails:
     * Max inflated size: $50\text{ MB}$
     * Max compression ratio: $100:1$
     * Max entry count: $128$
     * Max nested recursion depth: $2$
   - Automatically forwards unpacked `.apk` payloads to the static binary pipeline.

6. **Non-APK Payload Evaluators (`parsers/non_apk/`):**
   - **`.mobileconfig`:** Apple Configuration Profile inspector. Immediately assigns critical score $100$ (`CRITICAL_MALICIOUS`) for Root CA certificate injection (`com.apple.security.root`), remote VPN hijacking (`com.apple.vpn.managed`), global HTTP proxy redirection (`com.apple.proxy.http.global`), and rogue MDM enrollment (`com.apple.mdm`).
   - **`.ics`:** iCalendar threat evaluator. Detects alarm triggers (`VALARM`), event flooding recurrence (`RRULE` abuse), and embedded phishing URLs.
   - **`.pdf`:** Document evaluator screening for `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFiles`, and invoice phishing text without corporate digital signatures.

---

## Directory Structure

```
services/threat-analyzer/
├── __init__.py                 # Top-level package exports
├── analyze.py                  # CLI & Top-level analyzer entrypoint
├── models.py                   # Data models (AXMLParseResult, ThreatAnalysisResult, etc.)
├── parsers/
│   ├── __init__.py
│   ├── axml.py                 # Pure-Python AXML parser & synthetic generator
│   ├── apk.py                  # In-memory APK & signature inspector
│   ├── archive.py              # Password scraper & safe zip unpacker
│   └── non_apk/
│       ├── __init__.py
│       ├── ics.py              # iCalendar evaluator
│       ├── mobileconfig.py     # Apple profile evaluator
│       └── pdf.py              # PDF exploit evaluator
├── scoring/
│   ├── __init__.py
│   ├── engine.py               # Mathematical risk scoring engine
│   └── weights.py              # Weight tables, toxic synergies & thresholds
└── tests/
    ├── __init__.py
    ├── test_axml.py            # AXML parser unit tests & speed benchmarks
    ├── test_apk.py             # APK & signature verification tests
    ├── test_scoring.py         # Mathematical scoring & threshold tests
    ├── test_archive.py         # Archive password scraper & zip-bomb tests
    ├── test_non_apk.py         # Non-APK payload unit tests (.ics, .mobileconfig, .pdf)
    └── test_cli.py             # CLI subprocess integration tests
```

---

## CLI Usage

Inspect any file (.apk, .zip, .mobileconfig, .ics, .pdf):

```bash
# Analyze an APK downloaded via a drive-by download trigger
python3 analyze.py sample.apk --delivery drive_by

# Analyze an encrypted zip file using DOM text scraped from the landing page
python3 analyze.py payload.zip --dom-text "Password to extract files is: secret123"

# Exit with code 2 if file is HIGH_RISK or CRITICAL_MALICIOUS
python3 analyze.py suspicious.apk --fail-on-threat
```

### Sample Output (JSON)

```json
{
  "file_name": "trojan_banker.apk",
  "file_path": "/path/to/trojan_banker.apk",
  "format": "APK",
  "mime_type": "application/vnd.android.package-archive",
  "file_size_bytes": 1048576,
  "sha256": "8a3f8902d33458fa...",
  "sha1": "72f10b...",
  "md5": "4a18c...",
  "risk_score": 100.0,
  "severity": "CRITICAL_MALICIOUS",
  "verdict": "CRITICAL_MALICIOUS",
  "delivery_vector": "drive_by",
  "package_metadata": {
    "package_name": "com.fake.bank.login",
    "version_code": 101,
    "version_name": "1.0.1",
    "target_sdk_version": 22,
    "min_sdk_version": 19,
    "permissions": [
      "android.permission.INTERNET",
      "android.permission.READ_SMS",
      "android.permission.RECEIVE_BOOT_COMPLETED"
    ],
    "cert_fingerprint_sha256": "CB55BD...",
    "cert_status": "DEBUG_KEYSTORE",
    "cert_scheme": "v1"
  },
  "heuristic_breakdown": {
    "base_permission_scores": {
      "READ_SMS": 16.0,
      "RECEIVE_BOOT_COMPLETED": 8.0
    },
    "base_sum": 24.0,
    "synergies_triggered": [
      {
        "name": "Banking Triad (OTP/Credential Harvesting)",
        "bonus_points": 25.0,
        "permissions": ["INTERNET", "READ_SMS", "RECEIVE_BOOT_COMPLETED"]
      }
    ],
    "delivery_multiplier": 1.45,
    "cert_multiplier": 1.35,
    "target_sdk_penalty": 20.0,
    "raw_score": 115.86,
    "final_score": 100
  }
}
```

---

## Programmatic Python API

```python
from analyze import analyze_payload

# Analyze raw bytes in memory
result = analyze_payload(
    data=apk_bytes,
    filename="update.apk",
    delivery_vector="drive_by",
    dom_content="Password: 1234",
)

print(f"Score: {result.risk_score}")
print(f"Verdict: {result.verdict}")
print(f"Package: {result.package_metadata['package_name']}")
```

---

## Running Unit Tests

Run all 34 unit tests:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```
