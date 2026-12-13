'use strict';

const assert = require('assert');
const http = require('http');
const https = require('https');
const path = require('path');
const fs = require('fs');

const { app } = require('../src/index');
const config = require('../src/config');
const telemetry = require('../src/telemetry');

// Helper to make HTTP requests to the test app
function request(server, options, postData = null) {
  return new Promise((resolve, reject) => {
    const addr = server.address();
    const port = addr.port;
    const isHttps = Boolean(options.https);

    const client = isHttps ? https : http;
    const reqOptions = {
      hostname: '127.0.0.1',
      port,
      path: options.path || '/',
      method: options.method || 'GET',
      headers: options.headers || {},
      rejectUnauthorized: false
    };

    const req = client.request(reqOptions, (res) => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString();
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body
        });
      });
    });

    req.on('error', reject);

    if (postData) {
      req.write(typeof postData === 'string' ? postData : JSON.stringify(postData));
    }
    req.end();
  });
}

async function runTests() {
  console.log('====================================================');
  console.log('Project Chille - Mock Attacker Server Smoke Test');
  console.log('====================================================\n');

  // Start temporary test server on random port
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const testPort = server.address().port;
  console.log(`[*] Ephemeral test server running on http://127.0.0.1:${testPort}\n`);

  let passed = 0;
  let failed = 0;

  async function test(name, fn) {
    try {
      await fn();
      console.log(`  [PASS] ${name}`);
      passed++;
    } catch (err) {
      console.error(`  [FAIL] ${name}`);
      console.error(`         ${err.message}`);
      failed++;
    }
  }

  try {
    // 1. Health and Dashboard
    await test('Health check endpoint /healthz returns 200 OK', async () => {
      const res = await request(server, { path: '/healthz' });
      assert.strictEqual(res.statusCode, 200);
      const data = JSON.parse(res.body);
      assert.strictEqual(data.status, 'healthy');
    });

    await test('Root dashboard / returns 200 and renders HTML dashboard', async () => {
      const res = await request(server, { path: '/' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('Project Chille — Safe Mock Attacker Server'));
      assert.ok(res.body.includes('Scenario 1: Drive-By Download'));
    });

    // 2. Telemetry Endpoints
    await test('Telemetry API /api/telemetry returns 200 and records events', async () => {
      await request(server, { path: '/api/telemetry', method: 'DELETE' });
      const res = await request(server, { path: '/api/telemetry' });
      assert.strictEqual(res.statusCode, 200);
      const data = JSON.parse(res.body);
      assert.strictEqual(data.total_events, 0);
    });

    await test('Telemetry event ingestion POST /api/telemetry/event', async () => {
      const res = await request(server, {
        path: '/api/telemetry/event',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      }, { type: 'UNIT_TEST_TRIGGER', details: { pass: true } });

      assert.strictEqual(res.statusCode, 201);
      const data = JSON.parse(res.body);
      assert.strictEqual(data.status, 'recorded');
      assert.strictEqual(data.event.type, 'UNIT_TEST_TRIGGER');
    });

    // 3. Synthetic Artifact Payloads
    await test('Payload APK /payloads/synthetic_trojan.apk serves valid Android package', async () => {
      const res = await request(server, { path: '/payloads/synthetic_trojan.apk' });
      assert.strictEqual(res.statusCode, 200);
      assert.strictEqual(res.headers['content-type'], 'application/vnd.android.package-archive');
      assert.ok(res.headers['content-disposition'].includes('Urgent_Security_Fix.apk'));
      assert.ok(parseInt(res.headers['content-length'], 10) > 500);
    });

    await test('Payload Encrypted ZIP /payloads/Salary_Statement_2026.zip serves valid archive', async () => {
      const res = await request(server, { path: '/payloads/Salary_Statement_2026.zip' });
      assert.strictEqual(res.statusCode, 200);
      assert.strictEqual(res.headers['content-type'], 'application/zip');
      assert.ok(res.headers['content-disposition'].includes('Salary_Statement_2026.zip'));
    });

    await test('Payload ICS Calendar Spam /payloads/invite_attack.ics serves calendar invite', async () => {
      const res = await request(server, { path: '/payloads/invite_attack.ics' });
      assert.strictEqual(res.statusCode, 200);
      assert.strictEqual(res.headers['content-type'], 'text/calendar; charset=utf-8');
      assert.ok(res.body.includes('BEGIN:VCALENDAR'));
      assert.ok(res.body.includes('CRITICAL VIRUS DETECTED'));
    });

    await test('Payload PDF /payloads/Invoice_Q4.pdf serves PDF with OpenAction', async () => {
      const res = await request(server, { path: '/payloads/Invoice_Q4.pdf' });
      assert.strictEqual(res.statusCode, 200);
      assert.strictEqual(res.headers['content-type'], 'application/pdf');
      assert.ok(res.body.startsWith('%PDF'));
    });

    // 4. Scenario 1: Drive-By Download
    await test('Scenario 1 /scenarios/drive-by renders dropper page with auto-download script', async () => {
      const res = await request(server, { path: '/scenarios/drive-by?mode=iframe' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('Urgent System Update Required'));
      assert.ok(res.body.includes('triggerIframeDownload'));
      assert.ok(res.body.includes('/payloads/synthetic_trojan.apk'));
    });

    // 5. Scenario 2: Multi-Hop Redirect Chain
    await test('Scenario 2 Hop 1 redirects 302 to Hop 2', async () => {
      const res = await request(server, { path: '/scenarios/redirect-chain/hop1' });
      assert.strictEqual(res.statusCode, 302);
      assert.strictEqual(res.headers['location'], '/scenarios/redirect-chain/hop2');
    });

    await test('Scenario 2 Hop 2 returns JS location replace redirect', async () => {
      const res = await request(server, { path: '/scenarios/redirect-chain/hop2' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes("location.replace('/scenarios/redirect-chain/hop3')"));
    });

    await test('Scenario 2 Hop 3 cloaks non-mobile desktop crawler with benign blog', async () => {
      const res = await request(server, {
        path: '/scenarios/redirect-chain/hop3',
        headers: { 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64)' }
      });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('Welcome to Tech News Daily'));
      assert.ok(res.body.includes('Threat payload cloaked'));
    });

    await test('Scenario 2 Hop 3 uncloaks mobile user agent and redirects 302 to Hop 4', async () => {
      const res = await request(server, {
        path: '/scenarios/redirect-chain/hop3',
        headers: {
          'User-Agent': 'Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36'
        }
      });
      assert.strictEqual(res.statusCode, 302);
      assert.strictEqual(res.headers['location'], '/scenarios/redirect-chain/hop4');
    });

    await test('Scenario 2 Hop 4 delivers meta-refresh to Hop 5', async () => {
      const res = await request(server, { path: '/scenarios/redirect-chain/hop4' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('<meta http-equiv="refresh" content="0; url=/scenarios/redirect-chain/hop5">'));
    });

    await test('Scenario 2 Hop 5 delivers fake banking login form with OTP input', async () => {
      const res = await request(server, { path: '/scenarios/redirect-chain/hop5' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('GLOBAL TRUST DIGITAL BANK'));
      assert.ok(res.body.includes('name="password"'));
      assert.ok(res.body.includes('name="otp"'));
    });

    await test('Scenario 2 Phishing harvest logs submitted credentials', async () => {
      const res = await request(server, {
        path: '/api/telemetry/harvest',
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      }, 'username=victim99&password=SecretPass123&otp=849201');

      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('Session Expired'));

      const tel = await request(server, { path: '/api/telemetry?type=CREDENTIALS_HARVESTED' });
      const data = JSON.parse(tel.body);
      assert.strictEqual(data.total_events, 1);
      assert.strictEqual(data.events[0].details.has_password, true);
    });

    // 6. Scenario 3: Android Intent Hijack
    await test('Scenario 3 /scenarios/intent-hijack serves unauthorized financial UPI intent', async () => {
      const res = await request(server, { path: '/scenarios/intent-hijack' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('intent://pay?pa=attacker@fakeupi'));
      assert.ok(res.body.includes('package=com.google.android.apps.nbu.paisa.user'));
    });

    await test('Scenario 3 /scenarios/intent-hijack?target=authenticator targets Authenticator package', async () => {
      const res = await request(server, { path: '/scenarios/intent-hijack?target=authenticator' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('package=com.google.android.apps.authenticator'));
    });

    // 7. Scenario 4: Controlled Browser Crasher
    await test('Scenario 4 /scenarios/browser-crasher?safe=true renders safe preview with V8 bomb script', async () => {
      const res = await request(server, { path: '/scenarios/browser-crasher?safe=true' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('SAFE PREVIEW MODE ACTIVE'));
      assert.ok(res.body.includes('executeMemoryBomb'));
    });

    // 8. Scenario 5: Encrypted Zip with DOM Password Disclosure
    await test('Scenario 5 /scenarios/encrypted-zip renders page with DOM password disclosure', async () => {
      const res = await request(server, { path: '/scenarios/encrypted-zip' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('Password: chille2026'));
      assert.ok(res.body.includes('/payloads/Salary_Statement_2026.zip'));
    });

    // 9. Scenario 6: Botwall Turnstile Challenge
    await test('Scenario 6 /scenarios/botwall returns unverified Turnstile challenge by default', async () => {
      const res = await request(server, { path: '/scenarios/botwall' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('cf-turnstile'));
      assert.ok(res.body.includes('data-sitekey="synthetic-test-key-2026"'));
      assert.ok(res.body.includes('/scenarios/botwall/widget_frame'));
    });

    await test('Scenario 6 /scenarios/botwall?bypass=true returns cleared protected content', async () => {
      const res = await request(server, { path: '/scenarios/botwall?bypass=true' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('Protected Content Unlocked'));
    });

    // 10. Scenario 7: High-Entropy Tracking Tripwire
    await test('Scenario 7 /scenarios/tripwire root probe records zero-footprint probe without burning tripwire', async () => {
      const startTripwires = telemetry.counters.tripwiresBurned;
      const res = await request(server, { path: '/scenarios/tripwire' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('Zero-footprint root domain interrogation recorded'));
      assert.strictEqual(telemetry.counters.tripwiresBurned, startTripwires);
    });

    await test('Scenario 7 /scenarios/tripwire?uid=8a9f2b1 burns tripwire and logs token event', async () => {
      const startTripwires = telemetry.counters.tripwiresBurned;
      const res = await request(server, { path: '/scenarios/tripwire?uid=8a9f2b1&target_phone_hash=e4d909c2' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('TRIPWIRE BURNED'));
      assert.strictEqual(telemetry.counters.tripwiresBurned, startTripwires + 1);
    });

    await test('Scenario 7 /login?uid=track999 burns tripwire via smishing alias path', async () => {
      const startTripwires = telemetry.counters.tripwiresBurned;
      const res = await request(server, { path: '/login?uid=track999' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('TRIPWIRE BURNED'));
      assert.strictEqual(telemetry.counters.tripwiresBurned, startTripwires + 1);
    });

    // 11. Scenario 8: Non-APK Payloads
    await test('Scenario 8 /scenarios/non-apk serves landing page for calendar and PDF vectors', async () => {
      const res = await request(server, { path: '/scenarios/non-apk' });
      assert.strictEqual(res.statusCode, 200);
      assert.ok(res.body.includes('Priority Calendar Event'));
      assert.ok(res.body.includes('/payloads/invite_attack.ics'));
      assert.ok(res.body.includes('/payloads/Invoice_Q4.pdf'));
    });

  } finally {
    server.close();
  }

  console.log('\n====================================================');
  console.log(`Test Execution Finished: ${passed} Passed, ${failed} Failed`);
  console.log('====================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

if (require.main === module) {
  runTests().catch(err => {
    console.error('Fatal test runner error:', err);
    process.exit(1);
  });
}

module.exports = { runTests };
