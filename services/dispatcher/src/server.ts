import cors from 'cors';
import express, { Express } from 'express';
import { ThreatCacheManager } from './cache/threat-cache.js';
import { UrlTriageClassifier } from './ml/url-classifier.js';
import { WorkerPool } from './pool/worker-pool.js';
import { createInspectRouter } from './routes/inspect.js';
import { createStatsRouter } from './routes/stats.js';
import { createVerdictRouter } from './routes/verdict.js';
import { createWorkersRouter } from './routes/workers.js';

export interface DispatcherServerContext {
  cacheManager: ThreatCacheManager;
  workerPool: WorkerPool;
  statsCollector: {
    total_inspections: number;
    whitelist_hits: number;
    cache_hits: number;
    sandbox_detonations: number;
    timeout_pendings: number;
  };
  startTime: number;
}

export function createDispatcherServer(options?: {
  cacheManager?: ThreatCacheManager;
  workerPool?: WorkerPool;
}): { app: Express; context: DispatcherServerContext } {
  const app = express();
  app.use(cors());
  app.use(express.json({ limit: '1mb' }));

  const cacheManager = options?.cacheManager || new ThreatCacheManager();
  const workerPool = options?.workerPool || new WorkerPool();
  const statsCollector = {
    total_inspections: 0,
    whitelist_hits: 0,
    cache_hits: 0,
    sandbox_detonations: 0,
    timeout_pendings: 0,
  };
  const startTime = Date.now();

  const context: DispatcherServerContext = {
    cacheManager,
    workerPool,
    statsCollector,
    startTime,
  };

  // Mount API routers
  const urlClassifier = new UrlTriageClassifier();
  void urlClassifier.warmup().catch(() => {});
  const inspectRouter = createInspectRouter(cacheManager, workerPool, statsCollector, urlClassifier);
  const verdictRouter = createVerdictRouter(cacheManager);
  const workersRouter = createWorkersRouter(workerPool);
  const statsRouter = createStatsRouter(cacheManager, workerPool, statsCollector, startTime);

  app.use('/api/v1', inspectRouter);
  app.use('/api/v1', verdictRouter);
  app.use('/api/v1', workersRouter);
  app.use('/api/v1', statsRouter);

  // Top-level aliases
  app.use('/', statsRouter);

  return { app, context };
}
