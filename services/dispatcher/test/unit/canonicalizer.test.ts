import assert from 'node:assert';
import test from 'node:test';
import { canonicalizeUrl, hashUrl } from '../../src/cache/canonicalizer.js';

test('canonicalizeUrl - Strips standard tracking parameters', () => {
  const raw = 'https://Example.COM/landing?utm_source=twitter&utm_medium=cpc&session_id=12345&fbclid=IwAR234';
  const result = canonicalizeUrl(raw);

  assert.strictEqual(result.hostname, 'example.com');
  assert.strictEqual(result.canonical_url, 'https://example.com/landing?session_id=12345');
  assert.ok(result.url_hash.length === 64);
  assert.strictEqual(result.domain, 'example.com');
});

test('canonicalizeUrl - Strips marketing ref but preserves operational open-redirect ref', () => {
  const marketingUrl = 'https://site.com/article?ref=twitter_ad&utm_source=feed';
  const redirectUrl = 'https://site.com/login?ref=https://evil-trojan.com/drop.apk';

  const resMarketing = canonicalizeUrl(marketingUrl);
  assert.strictEqual(resMarketing.canonical_url, 'https://site.com/article');

  const resRedirect = canonicalizeUrl(redirectUrl);
  assert.strictEqual(resRedirect.canonical_url, 'https://site.com/login?ref=https%3A%2F%2Fevil-trojan.com%2Fdrop.apk');
});

test('canonicalizeUrl - Strips default ports and trailing slashes', () => {
  const raw1 = 'http://test-bank.com:80/';
  const result1 = canonicalizeUrl(raw1);
  assert.strictEqual(result1.canonical_url, 'http://test-bank.com/');

  const raw2 = 'https://test-bank.com:443/login/';
  const result2 = canonicalizeUrl(raw2);
  assert.strictEqual(result2.canonical_url, 'https://test-bank.com/login');
});

test('canonicalizeUrl - Deterministic SHA-256 hashing across parameter permutations', () => {
  const urlA = 'https://threat.xyz/attack?param2=beta&param1=alpha';
  const urlB = 'https://threat.xyz/attack?param1=alpha&param2=beta&utm_source=spam';

  const hashA = hashUrl(urlA);
  const hashB = hashUrl(urlB);

  assert.strictEqual(hashA, hashB, 'Hashes should match after sorting query keys and stripping utm_source');
});

test('canonicalizeUrl - Preserves custom non-default ports', () => {
  const raw = 'http://127.0.0.1:8080/scenarios/drive-by';
  const result = canonicalizeUrl(raw);
  assert.strictEqual(result.canonical_url, 'http://127.0.0.1:8080/scenarios/drive-by');
});

test('canonicalizeUrl - Rejects unsupported protocols', () => {
  assert.throws(() => {
    canonicalizeUrl('ftp://insecure-server.com/file.zip');
  }, /Unsupported URL protocol/);

  assert.throws(() => {
    canonicalizeUrl('javascript:alert(1)');
  }, /Unsupported URL protocol/);
});
