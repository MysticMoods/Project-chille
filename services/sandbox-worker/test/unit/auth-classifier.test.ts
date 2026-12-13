import test from 'node:test';
import assert from 'node:assert';
import { classifySensitiveAuthUrl } from '../../src/utils/auth-classifier.js';

test('classifySensitiveAuthUrl - Sensitive routes', () => {
  const resetUrl = 'https://bank.com/reset-password?user=123';
  const res1 = classifySensitiveAuthUrl(resetUrl);
  assert.strictEqual(res1.isSensitive, true);

  const tripwireUrl = 'http://localhost:8080/scenarios/tripwire?uid=8a9f2b1';
  const res2 = classifySensitiveAuthUrl(tripwireUrl);
  assert.strictEqual(res2.isSensitive, true);
  assert.strictEqual(res2.matchedParams.includes('uid'), true);
});

test('classifySensitiveAuthUrl - High-entropy token parameters', () => {
  const tokenUrl = 'https://portal.com/login?token=a8f92bd81c9842f1';
  const res = classifySensitiveAuthUrl(tokenUrl);
  assert.strictEqual(res.isSensitive, true);
  assert.strictEqual(res.matchedParams.includes('token'), true);
});

test('classifySensitiveAuthUrl - Benign public URLs', () => {
  const benignUrl = 'https://news.ycombinator.com/item?id=381920';
  const res = classifySensitiveAuthUrl(benignUrl);
  assert.strictEqual(res.isSensitive, false);
});
