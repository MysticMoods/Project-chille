# Project Chille: Dynamic URL Sandboxing & Mobile Protection System

## 1. Executive Summary & Problem Statement

### The Problem
Traditional antivirus and link scanners rely predominantly on static blacklists, domain reputation databases, and basic signature checks. Modern cyber threats easily evade these defenses:
* **Drive-by Downloads:** Malicious websites automatically trigger `.apk` or malicious payload downloads in the background via hidden scripts without explicit user consent.
* **Cloaking & Evasion:** Attackers detect automated crawlers, headless bots, and datacenter IP addresses (AWS, GCP, etc.). When detected, they present a completely benign page, reserving the malicious payload only for genuine mobile users.
* **Delayed / Zero-Day Execution:** Malicious payloads are dynamically assembled via JavaScript (`blob:` / `data:` URLs) or triggered with sleep timers after page load.

### The Solution
A proactive security system that decouples link inspection from physical devices:
1. **The Scout & Gatekeeper (Client-side):** Discovers links *before* user interaction (behind the screen) and guards network access on the device via a local loopback VPN.
2. **Ephemeral Micro-Sandbox (Server-side):** Runs a stripped-down browser runtime on authentic ARM hardware (Single Board Computers / SBCs) with physical MAC addresses to trigger and inspect pages without tipping off anti-sandbox checks.
3. **Automated Threat Detonation:** Intercepts redirects, downloads, and DOM traps, analyzes any dropped binaries (`.apk`), and caches a safety verdict before the user opens the link.

---

## 2. Core Architectural Decisions

### A. Proactive "Behind the Screen" Pre-Scanning
* **Challenge:** Sandboxing takes 1–3 seconds. Waiting after a user taps a link introduces noticeable latency.
* **Decision:** Inspect links *proactively*. In the 5–30 seconds between a notification arriving and the user actually deciding to tap the link, the backend has already detonated the URL and determined the safety status.

### B. Stripped Micro-Runtimes (No OS Bloat)
* **Challenge:** Booting a full virtualized Android OS (AVD/QEMU) takes 15–45 seconds and consumes 2–4 GB RAM per instance.
* **Decision:** Run stripped micro-runtimes consisting strictly of:
  * Minimal Linux rootfs (Alpine ARM64 / minimal Debian, < 50 MB RAM).
  * Headless Chromium/Blink engine without GUI/desktop dependencies.
  * Direct Chrome DevTools Protocol (CDP) hooks for network and download events.
  * Cold-start time drops to sub-second.

### C. Physical Hardware & SBC Worker Pools
* **Challenge:** Cloud-hosted virtual machines have obvious virtualization fingerprints (synthetic CPU models, hypervisor flags, virtual MAC vendor OUIs, SwiftShader WebGL).
* **Decision:** Utilize Single Board Computers (Raspberry Pi, Rockchip, Radxa, or decommissioned mobile boards):
  * **Genuine ARM Silicon:** Executes native ARM instructions and reports real CPU temperature and cache characteristics.
  * **Authentic MAC & Hardware Identifiers:** Real physical NICs with standard vendor OUIs.
  * **State Reset via OverlayFS:** Root filesystem stays read-only; writes happen on a temporary RAM overlay discarded after each detonation.

---

## 3. End-to-End System Architecture

```
[ USER'S DEVICE ]
  │
  ├── 1. Incoming Notification (WhatsApp, SMS, Email) ──► NotificationListenerService ──┐
  │                                                                                     │
  ├── 2. Text Copied to Clipboard ─────────────────────► ClipboardManager Listener ─────┼──► URL Extractor
  │                                                                                     │
  │                                                                                     ▼
  │                                                                            Local Whitelist Check
  │                                                                           (Skips Google, Wiki, etc.)
  │                                                                                     │
  │                                                                                     ▼
  │                                                                           Dispatch to Sandbox Queue
  │                                                                                     │
  │                                                                                     ▼
  │                                                                          [ Bare-Metal SBC Worker ]
  │                                                                          • Genuine ARM & MAC
  │                                                                          • Traps Redirects & DLs
  │                                                                          • Inspects APK Manifest
  │                                                                                     │
  │                                                                                     ▼
  │                                                                           Report: SAFE / MALICIOUS
  │                                                                                     │
  │                                                                                     ▼
  └── 3. User Taps ANY Link in ANY App ───────────────► Local Loopback VPN ◄────────────┘
         (DNS / Port 53 Interception)                   (On-Device VpnService)
                                                        ├── If SAFE: Resolve DNS instantly
                                                        ├── If MALICIOUS: Return NXDOMAIN + Alert
                                                        └── If PENDING: Hold for 1.5s then prompt
```

---

## 4. Mobile Client Specification (The Hybrid Model)

The client application integrates two complementary layers:

### Layer 1: The Scout (Discovery Engine)
* **Components:** Android `NotificationListenerService` + `ClipboardManager.OnPrimaryClipChangedListener`.
* **Flow:**
  1. Captures incoming text strings from notifications and clipboard events.
  2. Extracts URLs via RFC 3986 regex patterns.
  3. Sanitizes URLs (removes standard tracking tokens like `utm_*` while preserving redirect destinations).
  4. Checks an on-device SQLite database of top trusted domains (e.g., top 10k popular websites) to prevent unnecessary sandbox usage.
  5. Sends unverified/shortened URLs to the sandbox API.

### Layer 2: The Gatekeeper (Enforcement Engine)
* **Component:** Android native `VpnService` running strictly on-device (loopback).
* **Zero External Data Leakage:** No personal traffic is proxied through external commercial VPN tunnels. DNS queries are intercepted locally.
* **Enforcement Rules:**
  * **Domain in Safe Cache:** Pass through immediately (0ms delay).
  * **Domain in Malicious Cache:** Block DNS resolution, trigger notification:
    > *"Project Chille blocked access to [Domain]. A drive-by APK payload was detected."*
  * **Domain Status Pending:** Hold DNS packet for up to 1500ms. If detonation completes, apply verdict. If timeout occurs, show user confirmation sheet.

---

## 5. Physical Sandbox Detonation Specification

### Event Trapping & Active Multi-Stage Inspection Matrix (Blink / CDP)

The sandbox does not merely load a page passively; it actively explores and triggers interactive elements to force hidden payloads to reveal themselves:

| Vector | Detection & Exploration Method | Threat Criterion |
| :--- | :--- | :--- |
| **Active DOM Exploration** | Automated trigger of primary CTAs, download buttons, "Verify/Continue" prompts, and un-hiding obscured iframes. | Hidden actions that trigger file transfers or obfuscated redirection. |
| **Timer Acceleration** | Hooking and fast-forwarding JavaScript timers (`setTimeout`, `setInterval`) by 30–60 seconds in virtual time. | Delayed/sleeping malware droppers attempting to outwait sandbox timeouts. |
| **Redirects & Cloaking** | `Network.requestWillBeSent` | Redirect chain depth $\ge 3$, cross-TLD hopping, or destination domain mismatch. |
| **Drive-by Downloads** | `Page.setDownloadBehavior` (`allowAndName`) | Any download initiated automatically or via deceptive/hidden triggers. |
| **Contextual Intent Verification** | Protocol interception (`intent://`, `whatsapp://`, `tg://`) | Cross-checks if the origin site genuinely has authority to invoke the target app (e.g., `youtube.com` $\to$ YouTube app is legitimate; `claim-reward.xyz` $\to$ banking/authenticator app is an attack). |
| **DOM Phishing** | DOM Query + Heuristics | Input elements matching `type="password"`, `name="otp"` on domains registered $< 30$ days ago or brand-spoofing assets. |
| **C2 Communication** | Network Event Stream | Outbound requests to known malicious IP lists or anomalous WebSocket connections. |

### Binary Inspection Pipeline (For Triggered APKs)
When a download event catches an `.apk`:
1. File is saved to an isolated scratch RAM-disk on the SBC node.
2. **Static Manifest Parser:**
   * Extracts package name, version, and signing certificate.
   * Audits requested permissions:
     * High Severity: `READ_SMS`, `RECEIVE_SMS`, `SEND_SMS` (OTP interception).
     * Critical Severity: `BIND_ACCESSIBILITY_SERVICE` (screen reading / click-jacking).
     * High Severity: `SYSTEM_ALERT_WINDOW` (credential phishing overlays).
     * High Severity: `REQUEST_INSTALL_PACKAGES` (secondary malware droppers).
3. Produces a risk score ($0–100$) and itemized threat breakdown.

---

## 6. Advanced Protections & Edge-Case Safeguards

### A. Auth / Password Reset URL Classification (Preventing Token Burn)
* **The Problem:** Automated detonation of single-use URLs (e.g., password reset, email activation, 2FA magic links) could invalidate or consume the token before the user taps it.
* **Architecture Solution:**
  * Legitimate reset/activation links arrive predominantly via official email channels with specific path architectures (e.g., `/auth/verify?token=`, `/users/password/edit?reset_password_token=`).
  * Maintain a dedicated **URL Structure & Auth Pattern Classifier**:
    * Known auth provider routes and single-use token structures are classified as sensitive.
    * These links bypass automatic headless clicks/form interactions. Instead, the engine only performs passive DNS and reputation verification, or prompts the user directly to avoid token consumption.

### B. Context-Aware Intent & Deep-Link Verifier
* **The Problem:** Malicious links on the web try to execute `intent://` actions to invoke banking apps, authenticator apps, or settings menus.
* **Architecture Solution:**
  * When the sandbox detects an Android intent or custom app scheme (`intent://`, `market://`, `tg://`):
  * It evaluates **Contextual Authority**: Does the origin domain legitimately own or map to the requested package?
    * *Legitimate:* `m.youtube.com` invoking `com.google.android.youtube`.
    * *Malicious:* `free-recharge-bonus.tk` attempting to invoke `intent://...package=com.google.android.apps.authenticator` or a banking app's payment URI.
  * Suspicious or mismatched intents trigger an immediate **Exploitation Warning** on the client.

### C. Geo & Mobile Carrier Realism
* **The Problem:** Scammers frequently geo-fence attacks to specific countries or cellular carrier networks (e.g., Jio, Airtel, T-Mobile, Vodafone), serving blank or benign pages to foreign datacenter IPs.
* **Architecture Solution:**
  * Client sends coarse network metadata (country code and network operator name / MCC-MNC).
  * Worker node egress traffic is paired with matching regional residential or carrier-grade proxy egress so the attacker is forced to display the actual payload.

### D. "Safe View" Isolated Visual Stream
* **The Problem:** A user encounters an unknown link that is not an overt virus, but they need to read its content safely without risking their phone's local environment.
* **Architecture Solution:**
  * The SBC worker renders the page completely in cloud isolation.
  * It delivers an interactive, sanitized visual stream (or clean visual snapshots) directly to the client app.
  * The user can read the content and inspect the page with **zero JavaScript, zero cookies, and zero local execution** occurring on their phone.

### E. Crash-Triage & Reproducibility Heuristic (Exploit Detection)
* **The Problem:** Heavy legitimate modern websites (rich web apps, complex client-side frameworks) easily consume significant RAM. Imposing low artificial memory caps produces false positives and breaks normal pages.
* **Architecture Solution:**
  * Allow pages to utilize the SBC's natural hardware memory without artificial low throttles.
  * **Crash Triage:** If a link causes an engine crash, fatal Out-Of-Memory (OOM), or kernel panic:
    1. The URL is immediately flagged and routed to a secondary, independent clean worker for an **instant re-test**.
    2. **If the crash reproduces on Node B:** The URL is classified as `CRITICAL_RISK` (**Browser-Crasher / Memory Exploit Detected**). It protects the user's phone from browser crashes, memory freezes, and potential zero-day memory corruption exploits.
    3. **If Node B succeeds:** The first failure is treated as a transient hardware/network fluke and the normal safety score is delivered.

### F. Sandbox Self-Defense & Node Containment (Preventing Escape)
* **The Problem:** Attackers might attempt to use browser zero-days to break out of the sandbox and persist on the SBC hardware.
* **Architecture Solution:**
  * **Ephemeral RAM Overlay (OverlayFS):** The SBC base filesystem is mounted strictly read-only. All runtime writes (downloads, cache, logs) happen in a volatile `tmpfs` RAM layer.
  * **Instant Node Reset:** When detonation finishes, the RAM overlay is discarded. Even if root privileges are gained during execution, changes cannot persist across runs.
  * **Network Micro-Segmentation:** SBC workers reside on an isolated VLAN with no lateral access to sibling nodes or control servers.

### G. Encrypted Archive & DOM Password Extraction
* **The Problem:** Attackers pack `.apk` payloads into password-protected `.zip` files and display the password directly on the web page to evade automated scanners.
* **Architecture Solution:**
  * If a downloaded archive is encrypted, the engine scrapes the page DOM for common password keywords (`password:`, `pass:`, `code:`, `key:`).
  * Automatically attempts decompression using the scraped credentials.
  * If an executable or `.apk` is successfully unpacked, it is forwarded directly to the static manifest inspector.

### H. Fleet-Wide "Herd Immunity" (Distributed Threat Mesh)
* **The Problem:** Detonating identical phishing campaigns across thousands of users independently wastes compute and adds unnecessary latency.
* **Architecture Solution:**
  * When Worker A detects and verifies a malicious payload hash (`SHA-256`) or cloaked redirect destination, it broadcasts the verdict to the central threat database.
  * When any other user in the network encounters an obfuscated link leading to that same payload or domain, the local Gatekeeper VPN blocks it **instantly (0ms)** without needing a second sandbox detonation.

### I. Dynamic "Link Flipping" & Short Cache TTLs
* **The Problem:** Attackers sometimes serve a benign page initially to obtain a "Safe" verdict, then switch the server response to a malicious payload after the URL is cached.
* **Architecture Solution:**
  * Clean verdicts for unknown or low-reputation domains have a strict **Time-To-Live (TTL)** (e.g., 15–30 minutes), never permanent.
  * When a cached safe link is accessed after TTL expiration, the Gatekeeper performs a rapid lightweight HTTP `HEAD` / redirect re-validation to confirm destination headers (`Content-Type`, `Content-Disposition`) match prior safe baselines before allowing traffic.

### J. User Override & Developer Bypass (Avoiding False Deadlocks)
* **The Problem:** Power users or developers deliberately installing custom APKs (e.g., GitHub releases, F-Droid, private development builds) will be frustrated if the system completely blocks them with no recourse.
* **Architecture Solution:**
  * Provide an explicit **"I understand the risks, proceed anyway"** action button guarded by device biometric or PIN verification.
  * Allow users to permanently whitelist trusted domains or internal network hosts.

### K. QR Codes & Image-Based Link Detection ("Quishing")
* **The Problem:** Attackers bypass text regex parsers by distributing deceptive links embedded inside images or posters as QR codes.
* **Architecture Solution:**
  * The Scout module incorporates an on-device lightweight QR/barcode scanner (using Android's native ML Kit barcode API).
  * Automatically inspects image attachments in notifications or user screenshots, decodes embedded URLs, and routes them to the detonation pipeline.

### L. Network Fault Tolerance & Fail-Safe Defaults (Offline Mode)
* **The Problem:** If a user clicks a link in poor network conditions (e.g., subway, elevator) and the cloud sandbox cannot be reached, internet access should not freeze.
* **Architecture Solution:**
  * Configurable fault policy (Default: **Fail-Safe with User Notification**).
  * If the sandbox times out after 2000ms due to network unavailability, the Gatekeeper allows navigation while displaying a warning toast: *"Sandbox unreachable due to network conditions. Proceeding with caution."*

### M. Android Private DNS (DoT / Port 853) Interception
* **The Problem:** Android 9+ enables DNS-over-TLS (DoT) by default, encrypting queries to third-party resolvers over port 853 and bypassing standard UDP port 53 DNS interceptors.
* **Architecture Solution:**
  * In `VpnService.Builder`, explicitly bind `addDnsServer("127.0.0.1")`.
  * Trap and block outbound TCP/UDP traffic to port 853, forcing the Android OS resolver to cleanly fall back to the local VPN's on-device DNS engine.

### N. The "Tripwire / Read Receipt" Prevention (Zero-Footprint Triage)
* **The Problem:** Scammers embed unique tracking tokens in SMS links (e.g., `?phone_hash=8a9f2b1`). If the Scout automatically loads the full URL in the background, the attacker's server logs a "click" and confirms the phone number is active.
* **Architecture Solution:**
  * Perform **Zero-Footprint Triage** on the root domain first (checking WHOIS domain age, SSL certificate issuer, and ASN reputation) *without* sending the full unique query string.
  * If the domain is newly registered (< 14 days) or hosted on known bulletproof bullet hosts, flag it as malicious immediately without triggering the victim's tracking token.

### O. Botwall & CAPTCHA Cloaking Classification (The Opaque Site Rule)
* **The Problem:** Malware distributors hide payloads behind Cloudflare Turnstile, hCaptcha, or bot verification screens to block security sandboxes from inspecting the page.
* **Architecture Solution:**
  * When the sandbox encounters a persistent CAPTCHA or botwall on an unverified/new domain, it flags the verdict as:
    `SUSPICIOUS_OPAQUE` (**Shielded Content / Anti-Analysis Wall**).
  * The user is warned: *"This site is actively hiding its content from security verification."*
  * The app offers to launch it strictly in **Safe View** (isolated remote stream) so the user does not solve the challenge on their local hardware.

### P. Multi-Vector Non-APK Mobile Payloads
* **The Problem:** Mobile attack vectors extend beyond `.apk` packages (e.g., calendar spam floods, malicious iOS configuration profiles, and deceptive PDFs).
* **Architecture Solution:**
  * Extend payload inspection beyond APKs:
    * **`.ics` (Calendar Files):** Evaluated for event spam floods, alarm triggers, and embedded phishing URLs.
    * **`.mobileconfig`:** Flagged for MDM/proxy profile takeover attempts.
    * **`.pdf`:** Inspected for embedded executable JavaScript, auto-download actions, and credential phishing links.

---

## 7. Implementation Roadmap

### Phase 1: Sandbox Engine & Detonation Worker (Backend)
- [ ] Build minimal container/SBC execution script using headless Chromium and CDP.
- [ ] Implement download event trapping and network log recorder.
- [ ] Build the static `.apk` inspector (manifest parsing and permission audits).
- [ ] Expose an API endpoint: `POST /inspect` $\to$ returns full verdict JSON.

### Phase 2: Ingestion & Caching Layer
- [ ] Build the central dispatcher to route URLs across available SBC worker nodes.
- [ ] Implement Redis-backed verdict caching (URL hash $\to$ Verdict) with configurable TTL.
- [ ] Implement the domain pre-filter (whitelisting top Alexa/Tranco top domains).

### Phase 3: Android Client - The Scout
- [ ] Create Android application with `NotificationListenerService`.
- [ ] Implement clipboard change listener.
- [ ] Build URL extraction and normalization utility.
- [ ] Connect client to backend `/inspect` endpoint.

### Phase 4: Android Client - The Gatekeeper
- [ ] Implement on-device `VpnService` intercepting Port 53 (DNS).
- [ ] Integrate local SQLite verdict cache.
- [ ] Implement user alert dialog showing blocked threats, screenshots, and evidence.

---

## 8. Security, Privacy, and OS Policy Compliance

1. **User Privacy:**
   * The notification listener strictly reads URL patterns; message text and sender identity are discarded immediately in memory.
2. **Battery Management:**
   * The `VpnService` maintains an active network interface, preventing Android from killing the background service while keeping battery consumption negligible compared to traditional VPNs.
3. **App Store Readiness:**
   * Full transparency disclosures required during onboarding explaining why Notification and VPN permissions are requested.
