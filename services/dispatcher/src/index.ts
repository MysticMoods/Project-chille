import { createDispatcherServer } from './server.js';
import { WorkerRegistration } from './types/index.js';

const PORT = parseInt(process.env.DISPATCHER_PORT || process.env.PORT || '8000', 10);
const HOST = process.env.HOST || '0.0.0.0';

// Optional initial workers passed via env, e.g. "http://127.0.0.1:8001;b8:27:eb:11:22:33"
const initialWorkersEnv = process.env.INITIAL_WORKERS || 'http://127.0.0.1:8001#b8:27:eb:12:34:56#worker-sbc-01';

const initialRegistrations: WorkerRegistration[] = [];
if (initialWorkersEnv) {
  const entries = initialWorkersEnv.split(',');
  for (const entry of entries) {
    const [url, mac, id] = entry.split('#');
    if (url) {
      initialRegistrations.push({
        id: id || `worker-${initialRegistrations.length + 1}`,
        url: url.trim(),
        mac_address: mac ? mac.trim() : 'b8:27:eb:aa:bb:cc',
        arch: 'aarch64',
      });
    }
  }
}

const { app, context } = createDispatcherServer();

for (const reg of initialRegistrations) {
  context.workerPool.registerWorker(reg);
  console.log(`[DISPATCHER] Pre-registered SBC Worker: ${reg.id} (${reg.url}, MAC: ${reg.mac_address})`);
}

// Start periodic worker health checks
context.workerPool.startHeartbeat(15000);

const server = app.listen(PORT, HOST, () => {
  console.log(`=======================================================`);
  console.log(`[*] Project Chille Central Dispatcher running`);
  console.log(`[*] Listening on http://${HOST}:${PORT}`);
  console.log(`[*] Whitelisted Benign Domains: ${context.cacheManager.getWhitelistManager().count}`);
  console.log(`[*] SBC Workers Registered: ${context.workerPool.allWorkers.length}`);
  console.log(`=======================================================`);
});

const shutdown = () => {
  console.log('\n[DISPATCHER] Shutting down gracefully...');
  context.workerPool.stopHeartbeat();
  server.close(() => {
    console.log('[DISPATCHER] Server terminated cleanly.');
    process.exit(0);
  });
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
