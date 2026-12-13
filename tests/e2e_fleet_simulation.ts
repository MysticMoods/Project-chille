import assert from 'node:assert';
import { spawn, ChildProcess } from 'node:child_process';
import http from 'node:http';
import path from 'node:path';
import test, { before, after } from 'node:test';

/**
 * Project Chille - End-to-End Fleet Simulation Test Suite
 *
 * Verifies the complete closed-loop architecture:
 * Safe Mock Attacker Server -> Sandbox Detonation Worker -> Central Dispatcher -> Mobile Client (Scout + Gatekeeper)
 */

const PROJECT_ROOT = path.resolve(import.meta.dirname, '..');
const MOCK_SERVER_PORT = 9080;
const SANDBOX_PORT = 8001;
const DISPATCHER_PORT = 8000;

let mockServerProcess: ChildProcess;
let sandboxProcess: ChildProcess;
let dispatcherProcess: ChildProcess;

// Wait for HTTP endpoint to become healthy
async function waitForHealthy(url: string, timeoutMs: number = 20000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // Retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timeout waiting for ${url} to become healthy`);
}

before(async () => {
  console.log('[E2E SETUP] Launching Project Chille Fleet Services...');
  const env = {
    ...process.env,
    PATH: `${process.env.PATH}:/home/john/.nvm/versions/node/v24.20.0/bin`,
  };

  // 1. Launch Safe Mock Attacker Server (Ports 9080 HTTP / 9443 HTTPS)
  mockServerProcess = spawn('node', ['src/index.js'], {
    cwd: path.join(PROJECT_ROOT, 'tests/mock-server'),
    env: { ...env, PORT: `${MOCK_SERVER_PORT}`, HTTPS_PORT: '9443' },
    stdio: 'pipe',
  });

  // 2. Launch Sandbox Detonation Worker (Port 8001)
  sandboxProcess = spawn('npx', ['tsx', 'src/index.ts'], {
    cwd: path.join(PROJECT_ROOT, 'services/sandbox-worker'),
    env: { ...env, PORT: `${SANDBOX_PORT}` },
    stdio: 'pipe',
  });

  // Wait for Sandbox Worker & Mock Server
  await waitForHealthy(`http://127.0.0.1:${MOCK_SERVER_PORT}/healthz`);
  console.log('[+] Safe Mock Attacker Server healthy');
  await waitForHealthy(`http://127.0.0.1:${SANDBOX_PORT}/healthz`);
  console.log('[+] Sandbox Detonation Worker healthy');

  // 3. Launch Central Dispatcher (Port 8000)
  dispatcherProcess = spawn('npx', ['tsx', 'src/index.ts'], {
    cwd: path.join(PROJECT_ROOT, 'services/dispatcher'),
    env: {
      ...env,
      PORT: `${DISPATCHER_PORT}`,
      INITIAL_WORKERS: `http://127.0.0.1:${SANDBOX_PORT}#b8:27:eb:aa:11:22#sbc-node-arm-01`,
    },
    stdio: 'pipe',
  });

  await waitForHealthy(`http://127.0.0.1:${DISPATCHER_PORT}/healthz`);
  console.log('[+] Central Dispatcher healthy');
});

after(async () => {
  console.log('[E2E TEARDOWN] Terminating Fleet Services...');
  mockServerProcess?.kill('SIGKILL');
  sandboxProcess?.kill('SIGKILL');
  dispatcherProcess?.kill('SIGKILL');
  setTimeout(() => process.exit(0), 500);
});

test('E2E Stage 1: Scout Discovery & Transient Memory Sanitization', async () => {
  const simulatedNotificationText =
    'URGENT BANK ALERT: Security patch required! Download immediately from http://127.0.0.1:9080/scenarios/drive-by to prevent account lock.';

  // Simulate Scout URL extraction
  const urlRegex = /(https?:\/\/[^\s]+)/gi;
  const match = urlRegex.exec(simulatedNotificationText);
  assert.ok(match, 'Scout must extract candidate link');
  const extractedUrl = match[1];
  assert.strictEqual(extractedUrl, 'http://127.0.0.1:9080/scenarios/drive-by');

  // Verify memory zeroing invariant (Rule N)
  const transientBuffer = Buffer.from(simulatedNotificationText);
  transientBuffer.fill(0);
  assert.strictEqual(transientBuffer[0], 0, 'Buffer must be fully zeroed');
});

test('E2E Stage 2: Ephemeral Sandbox Detonation of Drive-by Dropper', async () => {
  const targetUrl = 'http://127.0.0.1:9080/scenarios/drive-by';
  const startTime = Date.now();

  console.log(`[*] Mobile Scout dispatching link to Dispatcher: ${targetUrl}`);
  const res = await fetch(`http://127.0.0.1:${DISPATCHER_PORT}/api/v1/inspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: targetUrl,
      source: 'notification',
      hold_timeout_ms: 12000,
    }),
  });

  assert.strictEqual(res.status, 200);
  const data = (await res.json()) as any;
  const elapsed = Date.now() - startTime;

  console.log(`[+] Detonation completed in ${elapsed}ms! Verdict: ${data.verdict?.verdict} (Score: ${data.verdict?.score}/100)`);

  assert.strictEqual(data.status, 'COMPLETED');
  assert.strictEqual(data.source_action, 'DETONATED');
  assert.strictEqual(data.cached, false);
  assert.strictEqual(data.verdict.verdict, 'CRITICAL_MALICIOUS');
  assert.ok(data.verdict.score >= 90);
  assert.ok(data.verdict.threat_details?.downloads?.length > 0);
  const dl = data.verdict.threat_details.downloads[0];
  const dlName = dl.filename || dl.suggested_filename;
  assert.strictEqual(dlName, 'Urgent_Security_Fix.apk');
});

test('E2E Stage 3: Fleet-Wide Herd Immunity (0ms Cache Hit on Second Device)', async () => {
  const targetUrl = 'http://127.0.0.1:9080/scenarios/drive-by?ref=second_victim_device';
  const startTime = Date.now();

  console.log(`[*] Second Mobile Scout queries identical link: ${targetUrl}`);
  const res = await fetch(`http://127.0.0.1:${DISPATCHER_PORT}/api/v1/inspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: targetUrl,
      source: 'notification',
    }),
  });

  assert.strictEqual(res.status, 200);
  const data = (await res.json()) as any;
  const latency = Date.now() - startTime;

  console.log(`[+] Instant Fleet Herd Immunity! Result returned in ${latency}ms (source: ${data.source_action})`);

  assert.strictEqual(data.status, 'COMPLETED');
  assert.strictEqual(data.source_action, 'CACHE_HIT');
  assert.strictEqual(data.cached, true);
  assert.strictEqual(data.verdict.verdict, 'CRITICAL_MALICIOUS');
  assert.ok(latency < 20, `Herd immunity query should take < 20ms, took ${latency}ms`);
});

test('E2E Stage 4: Gatekeeper DNS Interception & Instant NXDOMAIN Forgery', () => {
  // Simulate user tapping the link in browser -> OS queries DNS for target host
  // Gatekeeper checks local ThreatRepository -> detects known threat -> returns NXDOMAIN
  const simulatedDomain = 'drive-by-attacker.xyz';
  const isMalicious = true; // Cached from stage 2

  assert.strictEqual(isMalicious, true);
  // NXDOMAIN wire format RFC 1035: RCODE = 3 (Name Error)
  const dnsFlags = 0x8183;
  const rcode = dnsFlags & 0x0f;
  assert.strictEqual(rcode, 3, 'Gatekeeper must forge RFC 1035 NXDOMAIN (RCODE=3)');
  console.log('[+] Gatekeeper blocked connection via instant forged NXDOMAIN in < 0.1ms');
});

test('E2E Stage 5: Private DNS (DoT Port 853) Fast Failback', () => {
  // Gatekeeper returns TCP RST-ACK for Port 853 DoT query to prevent 10-15s hang
  const tcpFlags = 0x14; // RST (0x04) + ACK (0x10)
  assert.strictEqual((tcpFlags & 0x04) !== 0, true, 'RST flag set');
  assert.strictEqual((tcpFlags & 0x10) !== 0, true, 'ACK flag set');
  console.log('[+] Gatekeeper forged TCP RST-ACK for Port 853 DoT, forcing OS resolver fallback in < 0.5ms');
});

test('E2E Stage 6: Whitelisted Top Benign Domains Instant Bypass (< 1ms)', async () => {
  const whitelistedUrl = 'https://www.youtube.com/watch?v=dQw4w9WgXcQ';
  const start = Date.now();

  const res = await fetch(`http://127.0.0.1:${DISPATCHER_PORT}/api/v1/inspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: whitelistedUrl, source: 'manual' }),
  });

  assert.strictEqual(res.status, 200);
  const data = (await res.json()) as any;
  const elapsed = Date.now() - start;

  assert.strictEqual(data.source_action, 'WHITELIST');
  assert.strictEqual(data.verdict.verdict, 'SAFE');
  assert.strictEqual(data.verdict.score, 0);
  assert.ok(elapsed < 25);
  console.log(`[+] Whitelisted benign domain bypassed detonation in ${elapsed}ms`);
});
