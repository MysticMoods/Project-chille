import test from 'node:test';
import assert from 'node:assert';
import { analyzeEtld, isCrossEtldHop } from '../../src/utils/etld.js';

test('analyzeEtld - Standard domains', () => {
  const res1 = analyzeEtld('https://www.google.com/search?q=test');
  assert.strictEqual(res1.domain, 'google.com');
  assert.strictEqual(res1.isHighRiskTld, false);

  const res2 = analyzeEtld('https://sub.portal.example.co.uk/path');
  assert.strictEqual(res2.domain, 'example.co.uk');
  assert.strictEqual(res2.isHighRiskTld, false);
});

test('analyzeEtld - High-risk TLDs', () => {
  const res1 = analyzeEtld('https://malicious-payload.tk/drop.apk');
  assert.strictEqual(res1.domain, 'malicious-payload.tk');
  assert.strictEqual(res1.isHighRiskTld, true);

  const res2 = analyzeEtld('http://scam-network.xyz/login');
  assert.strictEqual(res2.isHighRiskTld, true);
});

test('analyzeEtld - Simulated internal / mock TLDs', () => {
  const res1 = analyzeEtld('http://traffic-router.cdn-edge.internal/hop1');
  assert.strictEqual(res1.domain, 'cdn-edge.internal');

  const res2 = analyzeEtld('http://localhost:8080/scenarios/drive-by');
  assert.strictEqual(res2.hostname, 'localhost');
});

test('isCrossEtldHop - Detection logic', () => {
  assert.strictEqual(
    isCrossEtldHop('https://bit.ly/xyz', 'https://malicious-cdn.com/page'),
    true
  );

  assert.strictEqual(
    isCrossEtldHop('https://sub1.example.com/one', 'https://sub2.example.com/two'),
    false
  );
});
