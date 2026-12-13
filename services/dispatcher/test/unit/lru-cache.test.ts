import assert from 'node:assert';
import test from 'node:test';
import { LruCache } from '../../src/cache/lru-cache.js';
import { DetonationVerdict } from '../../src/types/index.js';

function createDummyVerdict(hash: string, verdict: 'SAFE' | 'MALICIOUS' = 'MALICIOUS'): DetonationVerdict {
  return {
    url: `http://target.com/${hash}`,
    canonical_url: `http://target.com/${hash}`,
    url_hash: hash,
    verdict,
    score: verdict === 'MALICIOUS' ? 95 : 0,
    reasons: ['Unit test dummy'],
    scanned_at: new Date().toISOString(),
    scan_duration_ms: 120,
    cached: false,
  };
}

test('LruCache - Enforces capacity with LRU eviction of oldest', () => {
  const cache = new LruCache(3);

  cache.set('hash-1', createDummyVerdict('hash-1'));
  cache.set('hash-2', createDummyVerdict('hash-2'));
  cache.set('hash-3', createDummyVerdict('hash-3'));

  assert.strictEqual(cache.size, 3);

  // Access hash-1 to refresh its LRU recency
  const accessed = cache.get('hash-1');
  assert.ok(accessed);
  assert.strictEqual(accessed.cached, true);

  // Add hash-4: should evict hash-2 (since hash-1 was accessed more recently)
  cache.set('hash-4', createDummyVerdict('hash-4'));

  assert.strictEqual(cache.size, 3);
  assert.strictEqual(cache.evictions, 1);
  assert.strictEqual(cache.has('hash-2'), false, 'hash-2 should have been evicted');
  assert.strictEqual(cache.has('hash-1'), true, 'hash-1 should still exist');
  assert.strictEqual(cache.has('hash-3'), true, 'hash-3 should still exist');
  assert.strictEqual(cache.has('hash-4'), true, 'hash-4 should exist');
});

test('LruCache - TTL expiration removes expired entries', async () => {
  const cache = new LruCache(10, 50); // 50ms TTL

  cache.set('quick-expire', createDummyVerdict('quick-expire'), 50);
  assert.strictEqual(cache.has('quick-expire'), true);

  await new Promise((r) => setTimeout(r, 60));

  assert.strictEqual(cache.get('quick-expire'), null);
  assert.strictEqual(cache.has('quick-expire'), false);
});
