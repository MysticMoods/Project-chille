import assert from 'node:assert';
import test from 'node:test';
import { canonicalizeUrl } from '../../src/cache/canonicalizer.js';
import { WhitelistManager } from '../../src/cache/whitelist.js';

test('WhitelistManager - Matches root benign domains and subdomains', () => {
  const manager = new WhitelistManager();

  assert.strictEqual(manager.isWhitelisted('google.com'), true);
  assert.strictEqual(manager.isWhitelisted('mail.google.com'), true);
  assert.strictEqual(manager.isWhitelisted('drive.google.com'), true);
  assert.strictEqual(manager.isWhitelisted('github.com'), true);
  assert.strictEqual(manager.isWhitelisted('raw.githubusercontent.com'), true);
  assert.strictEqual(manager.isWhitelisted('wikipedia.org'), true);
  assert.strictEqual(manager.isWhitelisted('en.m.wikipedia.org'), true);
});

test('WhitelistManager - Rejects untrusted attacker domains', () => {
  const manager = new WhitelistManager();

  assert.strictEqual(manager.isWhitelisted('fake-bank-login.xyz'), false);
  assert.strictEqual(manager.isWhitelisted('malicious-apk-drop.top'), false);
  assert.strictEqual(manager.isWhitelisted('google.com.attacker.biz'), false);
  assert.strictEqual(manager.isWhitelisted('192.168.1.100'), false);
});

test('WhitelistManager - Dynamic custom domain additions', () => {
  const manager = new WhitelistManager();
  assert.strictEqual(manager.isWhitelisted('corp.internal-bank.com'), false);

  manager.addDomain('internal-bank.com');
  assert.strictEqual(manager.isWhitelisted('internal-bank.com'), true);
  assert.strictEqual(manager.isWhitelisted('corp.internal-bank.com'), true);
});

test('WhitelistManager - Generates 0ms synthetic SAFE verdict', () => {
  const manager = new WhitelistManager();
  const canonical = canonicalizeUrl('https://docs.google.com/document/d/123');

  assert.strictEqual(manager.isWhitelisted(canonical), true);
  const verdict = manager.createWhitelistedVerdict(canonical);

  assert.strictEqual(verdict.verdict, 'SAFE');
  assert.strictEqual(verdict.score, 0);
  assert.strictEqual(verdict.scan_duration_ms, 0);
  assert.strictEqual(verdict.cached, true);
  assert.strictEqual(verdict.url_hash, canonical.url_hash);
});
