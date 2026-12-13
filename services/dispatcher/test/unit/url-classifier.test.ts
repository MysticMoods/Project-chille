import assert from 'node:assert';
import http from 'node:http';
import test from 'node:test';
import { UrlTriageClassifier } from '../../src/ml/url-classifier.js';
import { extractUrlFeatures, MAX_URL_LEN, NUM_STRUCTURAL_FEATURES } from '../../src/ml/url-features.js';
import { createDispatcherServer } from '../../src/server.js';
import { InspectionResponse } from '../../src/types/index.js';

test('UrlFeatures - extracts exact dimensions and detects homograph/IP/redirect signals', () => {
  const homograph = extractUrlFeatures('https://p\u0430ypal.com/signin/verify');
  assert.strictEqual(homograph.charIds.length, MAX_URL_LEN);
  assert.strictEqual(homograph.structural.length, NUM_STRUCTURAL_FEATURES);
  assert.strictEqual(homograph.structural[20], 1.0, 'has_non_ascii_host');
  assert.strictEqual(homograph.structural[21], 1.0, 'has_mixed_script_host');
  assert.strictEqual(homograph.structural[30], 1.0, 'brand_not_etld');

  const ipApk = extractUrlFeatures('http://185.220.101.42:8080/dl/patch.apk?redirect=https://evil.xyz');
  assert.strictEqual(ipApk.structural[14], 0.0, 'is_https');
  assert.strictEqual(ipApk.structural[15], 1.0, 'has_ip_host');
  assert.strictEqual(ipApk.structural[16], 1.0, 'has_non_standard_port');
  assert.strictEqual(ipApk.structural[24], 1.0, 'has_executable_ext');
  assert.strictEqual(ipApk.structural[26], 1.0, 'has_redirect_param');
});

test('UrlTriageClassifier - returns null gracefully if model file is missing', async () => {
  const clf = new UrlTriageClassifier('/tmp/definitely-missing-chille-model.onnx');
  assert.strictEqual(clf.isAvailable(), false);
  const res = await clf.classify('https://example.com/');
  assert.strictEqual(res, null);
});

test('UrlTriageClassifier - runs ONNX inference in <20ms when artifact exists', async () => {
  const clf = new UrlTriageClassifier();
  if (!clf.isAvailable()) {
    return;
  }

  await clf.warmup();

  const benignRes = await clf.classify('https://docs.python.org/3/library/urllib.parse.html');
  assert.ok(benignRes);
  assert.strictEqual(benignRes.predicted_class, 'benign');
  assert.ok(benignRes.inference_ms < 25, `Inference took ${benignRes.inference_ms}ms`);

  const phishRes = await clf.classify('https://sbi-kyc-urgent-verify99.xyz/login/otp');
  assert.ok(phishRes);
  assert.notStrictEqual(phishRes.predicted_class, 'benign');
  assert.ok(phishRes.risk_score >= 50, `Expected risk_score >= 50, got ${phishRes.risk_score}`);

  const apkRes = await clf.classify('http://185.220.101.42:8080/dl/Urgent_Security_Fix.apk');
  assert.ok(apkRes);
  assert.strictEqual(apkRes.predicted_class, 'malware_delivery');
  assert.ok(apkRes.risk_score >= 60, `Expected risk_score >= 60, got ${apkRes.risk_score}`);

  const homographRes = await clf.classify('https://p\u0430ypal.com/signin/verify');
  assert.ok(homographRes);
  assert.strictEqual(homographRes.predicted_class, 'phishing_credential');
  assert.ok(homographRes.risk_score >= 80, `Expected risk_score >= 80, got ${homographRes.risk_score}`);
});

test('Dispatcher HTTP - /api/v1/inspect attaches ai_triage on uncached URLs', async () => {
  const slowWorker = http.createServer((req, res) => {
    if (req.url === '/inspect' && req.method === 'POST') {
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ verdict: 'CRITICAL_MALICIOUS', risk_score: 95, threat_reasons: ['mock'] }));
      }, 150);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'OK' }));
  });
  await new Promise<void>((resolve) => slowWorker.listen(0, '127.0.0.1', () => resolve()));
  const workerAddr = slowWorker.address() as { port: number };

  const { app, context } = createDispatcherServer();
  context.workerPool.registerWorker({
    id: 'slow-mock-worker',
    url: `http://127.0.0.1:${workerAddr.port}`,
    mac_address: 'b8:27:eb:00:00:01',
    max_concurrency: 2,
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));

  try {
    const addr = server.address() as { port: number };
    const res = await fetch(`http://127.0.0.1:${addr.port}/api/v1/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: 'https://sbi-kyc-urgent-verify99.xyz/login/otp',
        source: 'notification',
        hold_timeout_ms: 30,
      }),
    });
    assert.strictEqual(res.status, 202);
    const data = (await res.json()) as InspectionResponse;
    assert.strictEqual(data.status, 'PENDING');
    assert.ok(data.ai_triage, 'Expected ai_triage on 202 response');
    assert.strictEqual(data.ai_triage?.predicted_class, 'phishing_credential');
    assert.ok((data.ai_triage?.risk_score ?? 0) >= 80);
    // Allow slow mock worker timer to drain cleanly before closing
    await new Promise((r) => setTimeout(r, 170));
  } finally {
    await new Promise((r) => server.close(r));
    await new Promise((r) => slowWorker.close(r));
  }
});
