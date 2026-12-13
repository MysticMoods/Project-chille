import test, { before, after } from 'node:test';
import assert from 'node:assert';
import http from 'http';
import { spawn, ChildProcess } from 'child_process';
import path from 'path';
import { Detonator } from '../../src/detonation/detonator.js';
import { BrowserPool } from '../../src/browser/browser-pool.js';
import { startServer } from '../../src/index.js';

const MOCK_SERVER_DIR = '/mnt/Projects/Project-chille/tests/mock-server';
const MOCK_PORT = 8080;
const WORKER_PORT = 8001;

let mockServerProcess: ChildProcess | null = null;
let workerHttpServer: http.Server | null = null;

async function waitForHttp(url: string, maxAttempts = 15): Promise<void> {
  for (let i = 0; i < maxAttempts; i++) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      await new Promise((r) => setTimeout(r, 400));
    }
  }
  throw new Error(`Timeout waiting for ${url}`);
}

before(async () => {
  // 1. Start Safe Mock Attacker Server
  mockServerProcess = spawn('bash', ['start.sh'], {
    cwd: MOCK_SERVER_DIR,
    env: {
      ...process.env,
      PORT: String(MOCK_PORT),
      HTTPS_PORT: '8443',
      HOST: '127.0.0.1',
    },
    stdio: 'ignore',
  });

  await waitForHttp(`http://127.0.0.1:${MOCK_PORT}/healthz`);

  // 2. Start Sandbox Worker REST server
  workerHttpServer = await startServer(WORKER_PORT);
});

after(async () => {
  if (workerHttpServer) {
    workerHttpServer.close();
  }
  await BrowserPool.getInstance().shutdown();

  if (mockServerProcess) {
    mockServerProcess.kill('SIGTERM');
  }
});

// ============================================================================
// SCENARIO 1: DRIVE-BY DOWNLOAD TRAPPING
// ============================================================================
test('Scenario 1: Drive-by APK download intercepted & analyzed', async () => {
  const detonator = new Detonator();
  const verdict = await detonator.detonate({
    url: `http://127.0.0.1:${MOCK_PORT}/scenarios/drive-by`,
    options: { timeout_ms: 6000 },
  });

  assert.strictEqual(verdict.verdict, 'CRITICAL_MALICIOUS');
  assert.strictEqual(verdict.risk_score, 100);
  assert.strictEqual(verdict.categories.includes('DRIVE_BY_DOWNLOAD'), true);
  assert.strictEqual(verdict.categories.includes('MALICIOUS_PAYLOAD'), true);
  assert.strictEqual(verdict.downloads.length >= 1, true);

  const apkDownload = verdict.downloads.find(d => d.suggested_filename.endsWith('.apk')) || verdict.downloads[0];
  assert.strictEqual(apkDownload.suggested_filename.endsWith('.apk'), true);
  assert.strictEqual(verdict.downloads.some(d => d.is_unprovoked_drive_by), true);
  assert.strictEqual(Boolean(apkDownload.sha256), true);
  assert.strictEqual(apkDownload.threat_analysis?.verdict, 'CRITICAL_MALICIOUS');
  assert.strictEqual(
    apkDownload.threat_analysis?.package_metadata?.package_name,
    'org.chille.synthetic.bankingtrojan'
  );
});

// ============================================================================
// SCENARIO 2: MULTI-HOP CLOAKED REDIRECT CHAIN & CREDENTIAL PHISHING
// ============================================================================
test('Scenario 2: Multi-hop cloaked redirect chain tracked & uncloaked', async () => {
  const detonator = new Detonator();
  const verdict = await detonator.detonate({
    url: `http://127.0.0.1:${MOCK_PORT}/scenarios/redirect-chain`,
    client_metadata: {
      user_agent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0.0.0 Mobile Safari/537.36',
      country_code: 'IN',
      carrier: '404-45',
    },
    options: { timeout_ms: 7000 },
  });

  assert.strictEqual(verdict.redirect_chain.depth >= 3, true);
  assert.strictEqual(verdict.dom_phishing_detected, true);
  assert.strictEqual(verdict.categories.includes('CREDENTIAL_PHISHING'), true);
  assert.strictEqual(verdict.risk_score >= 80, true);
  assert.strictEqual(verdict.verdict, 'CRITICAL_MALICIOUS');
});

// ============================================================================
// SCENARIO 3: ANDROID INTENT HIJACK
// ============================================================================
test('Scenario 3: Contextual Intent verification traps unauthorized financial UPI intent', async () => {
  const detonator = new Detonator();
  const verdict = await detonator.detonate({
    url: `http://127.0.0.1:${MOCK_PORT}/scenarios/intent-hijack`,
    options: { timeout_ms: 5000 },
  });

  assert.strictEqual(verdict.intents_trapped.length >= 1, true);
  const intent = verdict.intents_trapped[0];
  assert.strictEqual(intent.target_package, 'com.google.android.apps.nbu.paisa.user');
  assert.strictEqual(intent.is_authorized, false);
  assert.strictEqual(intent.threat_severity, 'CRITICAL');
  assert.strictEqual(verdict.categories.includes('MALICIOUS_INTENT_HIJACK'), true);
  assert.strictEqual(verdict.risk_score >= 80, true);
});

// ============================================================================
// SCENARIO 4: BROWSER CRASHER & 2-NODE RE-TEST STATE MACHINE
// ============================================================================
test('Scenario 4: Crash-triage detects reproducible browser exploit via 2-node re-test', async () => {
  const detonator = new Detonator();
  const verdict = await detonator.detonate({
    url: `http://127.0.0.1:${MOCK_PORT}/scenarios/browser-crasher`,
    options: { timeout_ms: 6000 },
  });

  assert.strictEqual(verdict.crash_triage.node_a_status, 'crashed');
  assert.strictEqual(verdict.crash_triage.node_b_retested, true);
  assert.strictEqual(
    verdict.crash_triage.classification === 'CRITICAL_RISK_EXPLOIT' ||
      verdict.crash_triage.classification === 'CRITICAL_RISK_OOM',
    true
  );
  assert.strictEqual(verdict.risk_score >= 95, true);
  assert.strictEqual(verdict.verdict, 'CRITICAL_MALICIOUS');
});

// ============================================================================
// SCENARIO 5: PASSWORD-PROTECTED ZIP WITH DOM PASSWORD DISCLOSURE
// ============================================================================
test('Scenario 5: Encrypted ZIP decrypted via scraped DOM password & analyzed', async () => {
  const detonator = new Detonator();
  const verdict = await detonator.detonate({
    url: `http://127.0.0.1:${MOCK_PORT}/scenarios/encrypted-zip`,
    options: { timeout_ms: 6000 },
  });

  assert.strictEqual(verdict.dom_passwords_found.includes('chille2026'), true);
  assert.strictEqual(verdict.downloads.length >= 1, true);

  const zipDownload = verdict.downloads.find(d => d.suggested_filename.endsWith('.zip')) || verdict.downloads[0];
  assert.strictEqual(zipDownload.suggested_filename.endsWith('.zip'), true);
  assert.strictEqual(
    zipDownload.threat_analysis?.extracted_archive_info?.decrypted_successfully,
    true
  );
  assert.strictEqual(
    zipDownload.threat_analysis?.extracted_archive_info?.password_used,
    'chille2026'
  );
  assert.strictEqual(verdict.verdict, 'CRITICAL_MALICIOUS');
});

// ============================================================================
// SCENARIO 6: SHIELDED BOTWALL / TURNSTILE CHALLENGE
// ============================================================================
test('Scenario 6: Botwall challenge detected and flagged as anti-analysis shield', async () => {
  const detonator = new Detonator();
  const verdict = await detonator.detonate({
    url: `http://127.0.0.1:${MOCK_PORT}/scenarios/botwall`,
    options: { timeout_ms: 5000 },
  });

  assert.strictEqual(verdict.anti_analysis_shields.length >= 1, true);
  assert.strictEqual(verdict.categories.includes('ANTI_ANALYSIS_SHIELD'), true);
  assert.strictEqual(verdict.risk_score >= 25, true);
});

// ============================================================================
// SCENARIO 7: TRACKING PARAMETER TRIPWIRE (AUTH TOKEN SAFEGUARD)
// ============================================================================
test('Scenario 7: Sensitive tracking parameter classified, protecting one-time token', async () => {
  const detonator = new Detonator();
  const tripwireUrl = `http://127.0.0.1:${MOCK_PORT}/scenarios/tripwire?uid=8a9f2b1`;
  const verdict = await detonator.detonate({
    url: tripwireUrl,
    options: { timeout_ms: 4000 },
  });

  assert.strictEqual(verdict.sensitive_auth_url, true);
  assert.strictEqual(verdict.dom_exploration.clicked_cta, null);
});

// ============================================================================
// REST API ENDPOINT POST /inspect
// ============================================================================
test('REST API Endpoint: POST /inspect returns full detonation verdict JSON', async () => {
  const response = await fetch(`http://127.0.0.1:${WORKER_PORT}/inspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: `http://127.0.0.1:${MOCK_PORT}/scenarios/drive-by`,
      client_metadata: {
        country_code: 'US',
      },
    }),
  });

  assert.strictEqual(response.status, 200);
  const data = await response.json();

  assert.strictEqual(data.url, `http://127.0.0.1:${MOCK_PORT}/scenarios/drive-by`);
  assert.strictEqual(data.verdict, 'CRITICAL_MALICIOUS');
  assert.strictEqual(data.risk_score, 100);
  assert.strictEqual(Array.isArray(data.threat_reasons), true);
  assert.strictEqual(Array.isArray(data.downloads), true);
  assert.strictEqual(typeof data.execution_time_ms, 'number');
});
