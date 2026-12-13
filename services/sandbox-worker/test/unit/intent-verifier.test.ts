import test from 'node:test';
import assert from 'node:assert';
import { IntentVerifier, parseIntentUri } from '../../src/detonation/intent-verifier.js';

test('parseIntentUri - UPI intent syntax', () => {
  const uri = 'intent://pay?pa=attacker@fakeupi&pn=RewardVendor#Intent;scheme=upi;package=com.google.android.apps.nbu.paisa.user;action=android.intent.action.VIEW;end;';
  const parsed = parseIntentUri(uri);
  assert.strictEqual(parsed.scheme, 'upi');
  assert.strictEqual(parsed.targetPackage, 'com.google.android.apps.nbu.paisa.user');
  assert.strictEqual(parsed.targetAction, 'android.intent.action.VIEW');
});

test('parseIntentUri - Direct custom scheme', () => {
  const uri = 'upi://pay?pa=test@upi&pn=Test';
  const parsed = parseIntentUri(uri);
  assert.strictEqual(parsed.scheme, 'upi');
});

test('IntentVerifier - Authorized YouTube intent', () => {
  const verifier = new IntentVerifier('test-job');
  const uri = 'intent://watch?v=dQw4w9WgXcQ#Intent;package=com.google.android.youtube;scheme=https;end;';
  const res = verifier.evaluate(uri, 'https://m.youtube.com/watch?v=dQw4w9WgXcQ');
  assert.strictEqual(res.is_authorized, true);
  assert.strictEqual(res.threat_severity, 'SAFE');
});

test('IntentVerifier - Unauthorized Financial UPI intent from untrusted domain', () => {
  const verifier = new IntentVerifier('test-job');
  const uri = 'intent://pay?pa=scam@upi#Intent;scheme=upi;package=com.google.android.apps.nbu.paisa.user;end;';
  const res = verifier.evaluate(uri, 'http://claim-free-cashback.xyz/reward');
  assert.strictEqual(res.is_authorized, false);
  assert.strictEqual(res.threat_severity, 'CRITICAL');
});
