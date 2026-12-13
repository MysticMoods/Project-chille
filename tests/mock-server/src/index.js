'use strict';

const express = require('express');
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const cookieParser = require('cookie-parser');

const config = require('./config');
const telemetry = require('./telemetry');
const payloadsRouter = require('./routes/payloads');
const { router: scenariosRouter, tripwireHandler } = require('./routes/scenarios');
const telemetryRouter = require('./routes/telemetry');

const app = express();

// Middleware
app.use(cors({ origin: true, credentials: true }));
app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Global Request Auditor for Telemetry
app.use((req, res, next) => {
  // Pass through without spamming telemetry for health checks or favicon
  if (req.path === '/favicon.ico' || req.path === '/healthz') {
    return next();
  }
  
  // Note: Specific route handlers record their own domain-specific events.
  next();
});

// Mount Routes
app.use('/api/telemetry', telemetryRouter);
app.use('/payloads', payloadsRouter);
app.use('/scenarios', scenariosRouter);

// Alias for Scenario 7 smishing tripwire per research spec
// GET https://smish-campaign.internal/login?uid=...&target_phone_hash=...
app.get('/login', tripwireHandler);

// Health check endpoint
app.get('/healthz', (req, res) => {
  res.json({
    status: 'healthy',
    uptime_seconds: Math.floor(process.uptime()),
    timestamp: new Date().toISOString()
  });
});

// Root Dashboard
app.get('/', (req, res) => {
  const stats = telemetry.getStats();
  res.send(`
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Project Chille - Safe Mock Attacker Server</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 30px; }
    .container { max-width: 1000px; margin: 0 auto; }
    header { border-bottom: 1px solid #334155; padding-bottom: 20px; margin-bottom: 30px; display: flex; align-items: center; justify-content: space-between; }
    h1 { margin: 0; font-size: 24px; color: #38bdf8; }
    .badge { background: #0369a1; color: white; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(440px, 1fr)); gap: 20px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 20px; }
    .card h3 { margin-top: 0; color: #f1f5f9; display: flex; align-items: center; justify-content: space-between; font-size: 16px; }
    .card p { font-size: 13px; color: #94a3b8; line-height: 1.5; }
    .btn-link { display: inline-block; margin-top: 8px; padding: 6px 14px; background: #0284c7; color: white; border-radius: 4px; text-decoration: none; font-size: 13px; font-weight: 500; }
    .btn-link:hover { background: #0369a1; }
    .stat-badge { background: #0f172a; border: 1px solid #475569; padding: 2px 8px; border-radius: 4px; font-family: monospace; font-size: 12px; color: #38bdf8; }
    .telemetry-bar { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 24px; display: flex; gap: 24px; align-items: center; }
    .stat-item { font-size: 14px; }
    .stat-item strong { color: #38bdf8; font-size: 18px; display: block; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Project Chille — Safe Mock Attacker Server</h1>
        <p style="margin: 4px 0 0 0; color: #94a3b8; font-size: 14px;">Adversary Simulation &amp; QA Test Harness (Squad 4)</p>
      </div>
      <div>
        <span class="badge">ZERO-RISK SIMULATION</span>
      </div>
    </header>

    <div class="telemetry-bar">
      <div class="stat-item">
        <strong>${stats.counters.totalHits}</strong>
        Total Probes
      </div>
      <div class="stat-item">
        <strong>${stats.counters.tripwiresBurned}</strong>
        Tripwires Burned
      </div>
      <div class="stat-item">
        <strong>${stats.counters.downloadsTriggered}</strong>
        Downloads Triggered
      </div>
      <div class="stat-item">
        <strong>${stats.counters.redirectsFollowed}</strong>
        Redirects Traversed
      </div>
      <div style="margin-left: auto;">
        <a class="btn-link" href="/api/telemetry" target="_blank" style="background: #334155;">View Telemetry API</a>
      </div>
    </div>

    <div class="grid">
      <!-- Scenario 1 -->
      <div class="card">
        <h3>Scenario 1: Drive-By Download <span class="stat-badge">Rule A / CDP</span></h3>
        <p>Serves automatic download of benign APK with SMS and Accessibility permissions via iframe / window.location / blob.</p>
        <a class="btn-link" href="/scenarios/drive-by" target="_blank">Detonate Drive-By Page</a>
        <a class="btn-link" href="/payloads/synthetic_trojan.apk" style="background:#475569;">Direct APK</a>
      </div>

      <!-- Scenario 2 -->
      <div class="card">
        <h3>Scenario 2: Cloaked Redirect Chain <span class="stat-badge">Rule C</span></h3>
        <p>4-hop redirect chain across 302s, JS location replace, carrier &amp; geo cloaking, meta refresh, to fake bank login.</p>
        <a class="btn-link" href="/scenarios/redirect-chain" target="_blank">Start Redirect Chain</a>
        <a class="btn-link" href="/scenarios/redirect-chain/hop3?cloak=false" style="background:#475569;">Bypass Cloak</a>
      </div>

      <!-- Scenario 3 -->
      <div class="card">
        <h3>Scenario 3: Android Intent Hijack <span class="stat-badge">Rule B</span></h3>
        <p>Attempts unauthorized invocation of UPI financial payments and Android Authenticator / settings deep links.</p>
        <a class="btn-link" href="/scenarios/intent-hijack" target="_blank">Trigger UPI Intent</a>
        <a class="btn-link" href="/scenarios/intent-hijack?target=authenticator" style="background:#475569;">Authenticator Target</a>
      </div>

      <!-- Scenario 4 -->
      <div class="card">
        <h3>Scenario 4: Browser Crasher <span class="stat-badge">Rule E / Crash-Triage</span></h3>
        <p>Controlled V8 typed-array heap allocation bomb designed to cleanly trigger renderer crash (Target.targetCrashed).</p>
        <a class="btn-link" href="/scenarios/browser-crasher?safe=true" target="_blank">Safe Preview</a>
        <a class="btn-link" href="/scenarios/browser-crasher" target="_blank" style="background:#dc2626;">Execute OOM Bomb</a>
      </div>

      <!-- Scenario 5 -->
      <div class="card">
        <h3>Scenario 5: Encrypted Zip Archive <span class="stat-badge">Rule G</span></h3>
        <p>Password-protected zip archive with DOM password disclosure ("Password: chille2026") containing synthetic trojan APK.</p>
        <a class="btn-link" href="/scenarios/encrypted-zip" target="_blank">View Landing Page</a>
        <a class="btn-link" href="/payloads/Salary_Statement_2026.zip" style="background:#475569;">Direct ZIP</a>
      </div>

      <!-- Scenario 6 -->
      <div class="card">
        <h3>Scenario 6: Shielded Botwall / Turnstile <span class="stat-badge">Rule O / Safe View</span></h3>
        <p>Cloudflare Turnstile verification challenge emulation that hides protected assets until clearance cookie is present.</p>
        <a class="btn-link" href="/scenarios/botwall" target="_blank">View Challenge Wall</a>
        <a class="btn-link" href="/scenarios/botwall?bypass=true" style="background:#475569;">Bypass Wall</a>
      </div>

      <!-- Scenario 7 -->
      <div class="card">
        <h3>Scenario 7: High-Entropy Tripwire <span class="stat-badge">Rule N / Zero-Footprint</span></h3>
        <p>Asserts zero-footprint triage. URLs with unique tokens burn tripwires; root domain probes do not burn tokens.</p>
        <a class="btn-link" href="/scenarios/tripwire" target="_blank">Benign Root Probe</a>
        <a class="btn-link" href="/scenarios/tripwire?uid=8a9f2b1d&target_phone_hash=e4d909c2" style="background:#dc2626;">Burn Tripwire</a>
      </div>

      <!-- Scenario 8 -->
      <div class="card">
        <h3>Scenario 8: Non-APK Payloads <span class="stat-badge">Rule P</span></h3>
        <p>High-frequency .ics calendar invitation spam with embedded phishing links and active JavaScript PDF payloads.</p>
        <a class="btn-link" href="/scenarios/non-apk" target="_blank">View Payloads Page</a>
        <a class="btn-link" href="/payloads/invite_attack.ics" style="background:#475569;">Direct .ics</a>
      </div>
    </div>
  </div>
</body>
</html>
  `);
});

// Server Initialization
function startServers() {
  // 1. HTTP Server
  const httpServer = http.createServer(app);
  httpServer.listen(config.PORT, config.HOST, () => {
    console.log(`[+] Safe Mock Attacker HTTP Server listening on http://${config.HOST}:${config.PORT}`);
  });

  // 2. HTTPS Server (if certificates exist)
  const keyPath = path.join(config.PATHS.CERTS, 'server.key');
  const certPath = path.join(config.PATHS.CERTS, 'server.crt');

  let httpsServer = null;
  if (config.ENABLE_HTTPS && fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    try {
      const options = {
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath)
      };
      httpsServer = https.createServer(options, app);
      httpsServer.listen(config.HTTPS_PORT, config.HOST, () => {
        console.log(`[+] Safe Mock Attacker HTTPS Server listening on https://${config.HOST}:${config.HTTPS_PORT}`);
      });
    } catch (err) {
      console.warn(`[!] Failed to start HTTPS listener: ${err.message}`);
    }
  } else {
    console.log(`[*] HTTPS disabled or certificate files not found in ${config.PATHS.CERTS}`);
  }

  return { httpServer, httpsServer };
}

// If run directly via node index.js
if (require.main === module) {
  startServers();
}

module.exports = {
  app,
  startServers
};
