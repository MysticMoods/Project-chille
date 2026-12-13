import assert from 'node:assert';
import test from 'node:test';
import { WorkerPool } from '../../src/pool/worker-pool.js';

test('WorkerPool - Registers workers and selects by least active jobs', () => {
  const pool = new WorkerPool();

  const w1 = pool.registerWorker({
    id: 'sbc-node-1',
    url: 'http://192.168.1.101:8001',
    mac_address: 'b8:27:eb:11:22:33',
    max_concurrency: 4,
  });

  const w2 = pool.registerWorker({
    id: 'sbc-node-2',
    url: 'http://192.168.1.102:8001',
    mac_address: 'b8:27:eb:44:55:66',
    max_concurrency: 4,
  });

  assert.strictEqual(pool.allWorkers.length, 2);
  assert.strictEqual(pool.healthyWorkers.length, 2);

  // Initial selection: both have 0 active jobs
  const chosen1 = pool.selectWorker();
  assert.ok(chosen1);

  // Simulate job started on chosen1
  chosen1.markJobStarted();
  assert.strictEqual(chosen1.active_jobs, 1);

  // Next selection must choose the other worker with 0 active jobs
  const chosen2 = pool.selectWorker();
  assert.ok(chosen2);
  assert.notStrictEqual(chosen1.id, chosen2.id);
  assert.strictEqual(chosen2.active_jobs, 0);

  // Complete job on chosen1
  chosen1.markJobFinished(150, true);
  assert.strictEqual(chosen1.active_jobs, 0);
  assert.strictEqual(chosen1.avg_latency_ms, 150);
});

test('WorkerPool - Degrades unhealthy workers upon consecutive failures', () => {
  const pool = new WorkerPool();
  const w1 = pool.registerWorker({
    id: 'failing-node',
    url: 'http://192.168.1.200:8001',
    mac_address: 'b8:27:eb:99:99:99',
  });

  assert.strictEqual(w1.healthy, true);

  // 3 consecutive failures trigger unhealthy status
  w1.markJobStarted();
  w1.markJobFinished(500, false);
  w1.markJobStarted();
  w1.markJobFinished(500, false);
  assert.strictEqual(w1.healthy, true);

  w1.markJobStarted();
  w1.markJobFinished(500, false);
  assert.strictEqual(w1.healthy, false);

  // Unhealthy worker is excluded from selection if another healthy worker exists
  const w2 = pool.registerWorker({
    id: 'healthy-node',
    url: 'http://192.168.1.201:8001',
    mac_address: 'b8:27:eb:88:88:88',
  });

  const selected = pool.selectWorker();
  assert.strictEqual(selected?.id, 'healthy-node');
});
