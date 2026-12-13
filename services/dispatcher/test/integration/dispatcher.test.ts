import assert from 'node:assert';
import http from 'node:http';
import test, { after, before } from 'node:test';
import { createDispatcherServer } from '../../src/server.js';
import { InspectionResponse } from '../../src/types/index.js';

let dispatcherServer: http.Server;
let mockWorkerServer: http.Server;
let dispatcherUrl: string;
let mockWorkerUrl: string;

let workerCallCount = 0;

before(async () => {
  // 1. Start an ephemeral mock SBC worker server
  mockWorkerServer = http.createServer((req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ status: 'OK' }));
    }

    if (req.url === '/inspect' && req.method === 'POST') {
      workerCallCount++;
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}');

        // Simulate artificial delay for slow testing
        if (parsed.url?.includes('slow-timeout-test')) {
          setTimeout(() => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                verdict: 'MALICIOUS',
                risk_score: 90,
                threat_reasons: ['Slow attacker scenario'],
              })
            );
          }, 300);
          return;
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            verdict: 'CRITICAL_MALICIOUS',
            risk_score: 95,
            threat_reasons: ['Drive-by APK download dropped silently: trojan.apk'],
            downloads: [
              {
                filename: 'trojan.apk',
                risk_score: 95,
                category: 'CRITICAL_MALICIOUS',
                package_name: 'com.attacker.fakebank',
              },
            ],
          })
        );
      });
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => {
    mockWorkerServer.listen(0, '127.0.0.1', () => resolve());
  });
  const workerAddr = mockWorkerServer.address() as any;
  mockWorkerUrl = `http://127.0.0.1:${workerAddr.port}`;

  // 2. Start Dispatcher Server
  const { app, context } = createDispatcherServer();
  // Register the mock worker
  context.workerPool.registerWorker({
    id: 'sbc-mock-1',
    url: mockWorkerUrl,
    mac_address: 'b8:27:eb:12:34:56',
    max_concurrency: 4,
  });

  dispatcherServer = http.createServer(app);
  await new Promise<void>((resolve) => {
    dispatcherServer.listen(0, '127.0.0.1', () => resolve());
  });
  const dispAddr = dispatcherServer.address() as any;
  dispatcherUrl = `http://127.0.0.1:${dispAddr.port}`;
});

after(async () => {
  await new Promise((r) => mockWorkerServer.close(r));
  await new Promise((r) => dispatcherServer.close(r));
});

test('Dispatcher - /healthz returns 200 and healthy worker count', async () => {
  const res = await fetch(`${dispatcherUrl}/healthz`);
  assert.strictEqual(res.status, 200);
  const data = (await res.json()) as any;
  assert.strictEqual(data.status, 'OK');
  assert.strictEqual(data.healthy_workers, 1);
});

test('Dispatcher - POST /api/v1/inspect returns instant 0ms SAFE for whitelisted URL', async () => {
  const res = await fetch(`${dispatcherUrl}/api/v1/inspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: 'https://www.google.com/search?q=project+chille&utm_source=test',
      source: 'notification',
    }),
  });

  assert.strictEqual(res.status, 200);
  const data = (await res.json()) as InspectionResponse;

  assert.strictEqual(data.status, 'COMPLETED');
  assert.strictEqual(data.source_action, 'WHITELIST');
  assert.strictEqual(data.cached, true);
  assert.ok(data.verdict);
  assert.strictEqual(data.verdict?.verdict, 'SAFE');
  assert.strictEqual(data.verdict?.score, 0);
  assert.ok(data.latency_ms < 50, `Latency was ${data.latency_ms}ms, expected < 50ms`);
  assert.strictEqual(workerCallCount, 0, 'Worker should not be called for whitelisted URL');
});

test('Dispatcher - POST /api/v1/inspect detonate uncached URL and confers 0ms herd immunity on subsequent check', async () => {
  const targetUrl = 'http://dangerous-malware-drop.xyz/login.php?param=1&utm_medium=spam';

  // 1st call: Miss, requires sandbox worker detonation
  const res1 = await fetch(`${dispatcherUrl}/api/v1/inspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: targetUrl,
      source: 'clipboard',
      hold_timeout_ms: 5000,
    }),
  });

  assert.strictEqual(res1.status, 200);
  const data1 = (await res1.json()) as InspectionResponse;
  assert.strictEqual(data1.status, 'COMPLETED');
  assert.strictEqual(data1.source_action, 'DETONATED');
  assert.strictEqual(data1.cached, false);
  assert.strictEqual(data1.verdict?.verdict, 'CRITICAL_MALICIOUS');
  assert.strictEqual(data1.verdict?.score, 95);
  assert.strictEqual(workerCallCount, 1, 'Worker should have been called once');

  // 2nd call: Exact same or sanitized variant -> Instant CACHE_HIT (0ms fleet-wide herd immunity)
  const res2 = await fetch(`${dispatcherUrl}/api/v1/inspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: 'http://dangerous-malware-drop.xyz/login.php?param=1&utm_source=different_referrer',
      source: 'notification',
    }),
  });

  assert.strictEqual(res2.status, 200);
  const data2 = (await res2.json()) as InspectionResponse;
  assert.strictEqual(data2.status, 'COMPLETED');
  assert.strictEqual(data2.source_action, 'CACHE_HIT');
  assert.strictEqual(data2.cached, true);
  assert.strictEqual(data2.url_hash, data1.url_hash);
  assert.strictEqual(data2.verdict?.verdict, 'CRITICAL_MALICIOUS');
  assert.strictEqual(workerCallCount, 1, 'Worker must NOT be called again; served from herd immunity cache');

  // Query by hash directly
  const hashRes = await fetch(`${dispatcherUrl}/api/v1/verdict/${data1.url_hash}`);
  assert.strictEqual(hashRes.status, 200);
  const hashData = (await hashRes.json()) as any;
  assert.strictEqual(hashData.status, 'CACHED');
  assert.strictEqual(hashData.verdict.verdict, 'CRITICAL_MALICIOUS');
});

test('Dispatcher - POST /api/v1/inspect returns 202 PENDING when hold window elapses', async () => {
  const targetUrl = 'http://attacker-slow-service.biz/slow-timeout-test';

  const res = await fetch(`${dispatcherUrl}/api/v1/inspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: targetUrl,
      source: 'notification',
      hold_timeout_ms: 100, // Short 100ms hold window while worker takes 300ms
    }),
  });

  assert.strictEqual(res.status, 202);
  const data = (await res.json()) as InspectionResponse;
  assert.strictEqual(data.status, 'PENDING');
  assert.strictEqual(data.source_action, 'TIMEOUT_PENDING');
  assert.strictEqual(data.verdict, null);
  assert.ok(data.job_id);
});

test('Dispatcher - GET /api/v1/stats returns operational metrics', async () => {
  const res = await fetch(`${dispatcherUrl}/api/v1/stats`);
  assert.strictEqual(res.status, 200);
  const data = (await res.json()) as any;

  assert.ok(data.dispatcher.total_inspections >= 3);
  assert.strictEqual(data.dispatcher.whitelist_hits, 1);
  assert.strictEqual(data.dispatcher.cache_hits, 1);
  assert.strictEqual(data.dispatcher.healthy_workers, 1);
  assert.ok(data.cache.bloom_filter_items >= 1);
});
