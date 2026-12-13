import assert from 'node:assert';
import test from 'node:test';
import { BloomFilter } from '../../src/cache/bloom-filter.js';

test('BloomFilter - Basic insertion and set membership without false negatives', () => {
  const filter = new BloomFilter(1000, 0.01);
  const items = [
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    '879983de61a60ab761f80d91746f2fc0d3034111ce76cf73978993b68ded69f5',
    '3f786850e387550fdab836ed7e6dc881de23001b7033fa65239e2467d1309f41',
  ];

  for (const item of items) {
    assert.strictEqual(filter.has(item), false, `Item ${item} should not exist before insertion`);
    filter.add(item);
    assert.strictEqual(filter.has(item), true, `Item ${item} must exist after insertion (zero false negatives)`);
  }

  assert.strictEqual(filter.count, items.length);
});

test('BloomFilter - Mathematical bounds and low false positive rate', () => {
  const filter = new BloomFilter(500, 0.01);
  const inserted: string[] = [];

  for (let i = 0; i < 200; i++) {
    const item = `hash-item-${i}-${Math.random().toString(36)}`;
    inserted.push(item);
    filter.add(item);
  }

  // Verify all inserted items are found (0% false negatives)
  for (const item of inserted) {
    assert.strictEqual(filter.has(item), true);
  }

  // Test unseen items
  let falsePositives = 0;
  const testCount = 1000;
  for (let i = 0; i < testCount; i++) {
    const unseen = `unseen-target-${i}-${Math.random().toString(36)}`;
    if (filter.has(unseen)) {
      falsePositives++;
    }
  }

  const observedFpRate = falsePositives / testCount;
  // Should comfortably satisfy false positive target (e.g. <= 2% on 1% target)
  assert.ok(observedFpRate < 0.05, `Observed FP rate was too high: ${observedFpRate}`);
});

test('BloomFilter - Clear resets filter state', () => {
  const filter = new BloomFilter(100, 0.01);
  filter.add('threat-hash-alpha');
  assert.strictEqual(filter.has('threat-hash-alpha'), true);

  filter.clear();
  assert.strictEqual(filter.count, 0);
  assert.strictEqual(filter.has('threat-hash-alpha'), false);
});
