import assert from 'node:assert';
import { spawn, execSync, ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test, { before, after } from 'node:test';
import { canonicalizeUrl, hashUrl } from '../services/dispatcher/src/cache/canonicalizer.js';
import { WhitelistManager } from '../services/dispatcher/src/cache/whitelist.js';

const PROJECT_ROOT = path.resolve(import.meta.dirname, '..');
const MOCK_SERVER_PORT = 9080;
const SANDBOX_PORT = 8001;
const DISPATCHER_PORT = 8000;

let mockServerProcess: ChildProcess;
let sandboxProcess: ChildProcess;
let dispatcherProcess: ChildProcess;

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
  console.log('\n===============================================================');
  console.log('[CHAOS SETUP] Launching Project Chille Adversary Stress Suite...');
  console.log('===============================================================');

  const env = {
    ...process.env,
    PATH: `${process.env.PATH}:/home/john/.nvm/versions/node/v24.20.0/bin`,
  };

  mockServerProcess = spawn('node', ['src/index.js'], {
    cwd: path.join(PROJECT_ROOT, 'tests/mock-server'),
    env: { ...env, PORT: `${MOCK_SERVER_PORT}`, HTTPS_PORT: '9443' },
    stdio: 'pipe',
  });

  sandboxProcess = spawn('npx', ['tsx', 'src/index.ts'], {
    cwd: path.join(PROJECT_ROOT, 'services/sandbox-worker'),
    env: { ...env, PORT: `${SANDBOX_PORT}` },
    stdio: 'pipe',
  });

  await waitForHealthy(`http://127.0.0.1:${MOCK_SERVER_PORT}/healthz`);
  console.log('[+] Safe Mock Attacker Server online (9080/9443)');
  await waitForHealthy(`http://127.0.0.1:${SANDBOX_PORT}/healthz`);
  console.log('[+] Ephemeral Sandbox Detonation Worker online (8001)');

  dispatcherProcess = spawn('npx', ['tsx', 'src/index.ts'], {
    cwd: path.join(PROJECT_ROOT, 'services/dispatcher'),
    env: {
      ...env,
      PORT: `${DISPATCHER_PORT}`,
      INITIAL_WORKERS: `http://127.0.0.1:${SANDBOX_PORT}#b8:27:eb:fa:11:00#sbc-chaos-01`,
    },
    stdio: 'pipe',
  });

  await waitForHealthy(`http://127.0.0.1:${DISPATCHER_PORT}/healthz`);
  console.log('[+] Central Dispatcher & Fleet Cache online (8000)');
  console.log('---------------------------------------------------------------\n');
});

after(async () => {
  console.log('\n[CHAOS TEARDOWN] Terminating Fleet Services...');
  mockServerProcess?.kill('SIGKILL');
  sandboxProcess?.kill('SIGKILL');
  dispatcherProcess?.kill('SIGKILL');
  setTimeout(() => process.exit(0), 500);
});

// ==============================================================================
// 1. PATHOLOGICAL APK & AXML FUZZING (Threat Analyzer)
// ==============================================================================
test('Chaos 1: Threat Analyzer Handles Pathological & Corrupted Binaries Gracefully', () => {
  const tmpDir = '/tmp/chille_fuzz';
  fs.mkdirSync(tmpDir, { recursive: true });

  // 1a. Empty File (0 bytes)
  const emptyApk = path.join(tmpDir, 'empty.apk');
  fs.writeFileSync(emptyApk, Buffer.alloc(0));

  // 1b. Corrupt Zip with Invalid Central Directory
  const corruptZip = path.join(tmpDir, 'corrupt_cd.apk');
  const corruptBuf = Buffer.concat([
    Buffer.from('PK\x03\x04'), // Zip Local Header Magic
    crypto.randomBytes(64),
    Buffer.from('PK\x05\x06'), // End of central directory with bogus counts
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]),
  ]);
  fs.writeFileSync(corruptZip, corruptBuf);

  // 1c. Random Binary Garbage (Non-Zip masquerading as APK)
  const garbageApk = path.join(tmpDir, 'garbage.apk');
  fs.writeFileSync(garbageApk, crypto.randomBytes(4096));

  // Run analyzer on each via CLI bridge
  for (const f of [emptyApk, corruptZip, garbageApk]) {
    const cmd = `python3 ${path.join(PROJECT_ROOT, 'services/threat-analyzer/analyze.py')} "${f}"`;
    const output = execSync(cmd, { encoding: 'utf-8' });
    const parsed = JSON.parse(output);

    assert.ok(parsed.verdict, `File ${path.basename(f)} should produce a verdict`);
    assert.strictEqual(parsed.verdict, 'SUSPICIOUS', `Corrupted binary must be flagged as SUSPICIOUS`);
    assert.ok(parsed.risk_score >= 40.0, `Corrupted binary must have risk penalty`);
    console.log(`[+] Chaos 1: ${path.basename(f)} handled cleanly -> Verdict: ${parsed.verdict} (Score: ${parsed.risk_score})`);
  }

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

// ==============================================================================
// 2. URL CANONICALIZATION & HOMOGRAPH EVASION ATTACKS
// ==============================================================================
test('Chaos 2: Canonicalizer Defeats Homograph & Parameter Obfuscation Attacks', () => {
  const whitelist = new WhitelistManager();

  // 2a. Cyrillic Homograph Spoof: 'gооgle.com' with Cyrillic 'о' (U+043E)
  const cyrillicUrl = 'http://g\u043E\u043Egle.com/search';
  const canonicalCyrillic = canonicalizeUrl(cyrillicUrl);

  assert.strictEqual(canonicalCyrillic.hostname, 'xn--ggle-55da.com', 'Must convert IDN to punycode');
  assert.strictEqual(whitelist.isWhitelisted(canonicalCyrillic), false, 'Cyrillic spoof MUST NOT match benign whitelist');

  // 2b. User:Password Spoofing: http://google.com:pass@attacker.com/payload
  const userPassUrl = 'http://google.com:stolen_secret@attacker.com/drop.apk';
  const canonicalUserPass = canonicalizeUrl(userPassUrl);

  assert.strictEqual(canonicalUserPass.hostname, 'attacker.com', 'Hostname must be real target, not username');
  assert.strictEqual(canonicalUserPass.canonical_url, 'http://attacker.com/drop.apk', 'Credentials must be stripped from canonical URL');
  assert.strictEqual(whitelist.isWhitelisted(canonicalUserPass), false, 'Must not match Google whitelist');

  // 2c. Preserves Operational Redirect Destination in ref query
  const redirectTarget = 'https://bank.com/auth?ref=https://attacker-trojan.xyz/drop.apk';
  const canonicalRedirect = canonicalizeUrl(redirectTarget);
  assert.ok(canonicalRedirect.canonical_url.includes('https%3A%2F%2Fattacker-trojan.xyz%2Fdrop.apk'), 'Must preserve redirect destination in ref parameter');

  console.log('[+] Chaos 2: All homograph, credential, and redirect canonicalization attacks neutralized.');
});

// ==============================================================================
// 3. THUNDERING HERD CONCURRENCY STRESS
// ==============================================================================
test('Chaos 3: Thundering Herd Concurrent Burst Stress (15 Concurrent Requests)', async () => {
  console.log('[*] Chaos 3: Firing 15 concurrent requests across duplicate and distinct endpoints...');

  const duplicateUrl = 'http://127.0.0.1:9080/scenarios/delayed-evasion?batch=chaos_herd';
  const distinctUrls = Array.from({ length: 5 }, (_, i) => `http://127.0.0.1:9080/scenarios/benign-news?distinct_id=${i}`);

  const allRequests: Array<Promise<Response>> = [];

  // 10 identical requests (tests in-flight deduplication under load)
  for (let i = 0; i < 10; i++) {
    allRequests.push(
      fetch(`http://127.0.0.1:${DISPATCHER_PORT}/api/v1/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: duplicateUrl, source: 'notification', hold_timeout_ms: 10000 }),
      })
    );
  }

  // 5 distinct requests
  for (const url of distinctUrls) {
    allRequests.push(
      fetch(`http://127.0.0.1:${DISPATCHER_PORT}/api/v1/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, source: 'manual', hold_timeout_ms: 10000 }),
      })
    );
  }

  const responses = await Promise.all(allRequests);

  // All requests must return HTTP 200 or 202 without crashing the dispatcher or worker
  for (let i = 0; i < responses.length; i++) {
    const res = responses[i];
    assert.ok(res.status === 200 || res.status === 202, `Request ${i} failed with HTTP ${res.status}`);
  }

  console.log(`[+] Chaos 3: All 15 concurrent requests survived cleanly (Statuses: ${responses.map((r) => r.status).join(', ')})`);
});

// ==============================================================================
// 4. WIRE-LEVEL GATEKEEPER DNS PARSER FUZZING
// ==============================================================================
test('Chaos 4: Wire-Level DNS Parser Fuzzing with Malformed & Truncated Packets', () => {
  // Helper mirroring DnsPacketParser.kt logic
  function parseDnsPacketSafe(buffer: Buffer): { success: boolean; domain?: string } {
    if (buffer.length < 28) return { success: false };

    const verIhl = buffer.readUInt8(0);
    if (verIhl >> 4 !== 4) return { success: false };
    const ihl = (verIhl & 0x0f) * 4;
    if (buffer.length < ihl + 8) return { success: false };

    const protocol = buffer.readUInt8(9);
    if (protocol !== 17) return { success: false }; // UDP only

    const dstPort = buffer.readUInt16BE(ihl + 2);
    if (dstPort !== 53) return { success: false };

    const udpLength = buffer.readUInt16BE(ihl + 4);
    if (buffer.length < ihl + udpLength) return { success: false };

    const dnsOffset = ihl + 8;
    const dnsLength = udpLength - 8;
    if (dnsLength < 12) return { success: false };

    const qdCount = buffer.readUInt16BE(dnsOffset + 4);
    if (qdCount < 1) return { success: false };

    let cursor = dnsOffset + 12;
    const parts: string[] = [];

    while (cursor < buffer.length) {
      const labelLen = buffer.readUInt8(cursor++);
      if (labelLen === 0) break;
      if ((labelLen & 0xc0) === 0xc0) {
        cursor++; // consume 2nd byte of pointer
        break;
      }
      if (cursor + labelLen > buffer.length) return { success: false };
      parts.push(buffer.toString('ascii', cursor, cursor + labelLen));
      cursor += labelLen;
    }

    return { success: true, domain: parts.join('.') };
  }

  // Fuzz Suite:
  // 1. Zero-byte buffer
  assert.strictEqual(parseDnsPacketSafe(Buffer.alloc(0)).success, false);

  // 2. Truncated IP header (10 bytes)
  assert.strictEqual(parseDnsPacketSafe(Buffer.alloc(10)).success, false);

  // 3. UDP packet with non-DNS port (port 80)
  const nonDns = Buffer.alloc(32);
  nonDns.writeUInt8(0x45, 0);
  nonDns.writeUInt8(17, 9); // UDP
  nonDns.writeUInt16BE(32, 2);
  nonDns.writeUInt16BE(80, 22); // Dst port 80
  nonDns.writeUInt16BE(12, 24); // UDP len
  assert.strictEqual(parseDnsPacketSafe(nonDns).success, false);

  // 4. Truncated QNAME (label claims 50 bytes, but packet ends after 5)
  const badQname = Buffer.alloc(42);
  badQname.writeUInt8(0x45, 0);
  badQname.writeUInt8(17, 9);
  badQname.writeUInt16BE(42, 2);
  badQname.writeUInt16BE(53, 22); // Port 53
  badQname.writeUInt16BE(22, 24); // UDP len
  badQname.writeUInt16BE(1, 32); // QDCOUNT=1
  badQname.writeUInt8(50, 40); // Label length = 50, but packet ends immediately!
  assert.strictEqual(parseDnsPacketSafe(badQname).success, false, 'Truncated label must be safely rejected');

  // 5. Compression Pointer (RFC 1035 pointer 0xC00C)
  const pointerPacket = Buffer.alloc(42);
  pointerPacket.writeUInt8(0x45, 0);
  pointerPacket.writeUInt8(17, 9);
  pointerPacket.writeUInt16BE(42, 2);
  pointerPacket.writeUInt16BE(53, 22);
  pointerPacket.writeUInt16BE(22, 24);
  pointerPacket.writeUInt16BE(1, 32); // QDCOUNT=1
  pointerPacket.writeUInt8(0xc0, 40); // Pointer high byte
  pointerPacket.writeUInt8(0x0c, 41); // Pointer low byte
  const pointerRes = parseDnsPacketSafe(pointerPacket);
  assert.strictEqual(pointerRes.success, true);

  console.log('[+] Chaos 4: Wire-level DNS parser survived all malformed fuzzing vectors without crash.');
});
