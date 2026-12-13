import { Request, Response, Router } from 'express';
import { ThreatCacheManager } from '../cache/threat-cache.js';
import { WorkerPool } from '../pool/worker-pool.js';
import { DispatcherStats } from '../types/index.js';

export function createStatsRouter(
  cacheManager: ThreatCacheManager,
  workerPool: WorkerPool,
  statsCollector: {
    total_inspections: number;
    whitelist_hits: number;
    cache_hits: number;
    sandbox_detonations: number;
    timeout_pendings: number;
  },
  startTime: number
): Router {
  const router = Router();

  router.get('/stats', (_req: Request, res: Response) => {
    const cacheStats = cacheManager.stats;
    const uptime = Math.floor((Date.now() - startTime) / 1000);

    const stats: DispatcherStats = {
      total_inspections: statsCollector.total_inspections,
      whitelist_hits: statsCollector.whitelist_hits,
      cache_hits: statsCollector.cache_hits,
      sandbox_detonations: statsCollector.sandbox_detonations,
      timeout_pendings: statsCollector.timeout_pendings,
      bloom_filter_size: cacheStats.bloom_filter_items,
      cache_entries: cacheStats.cache_size,
      healthy_workers: workerPool.healthyWorkers.length,
      uptime_seconds: uptime,
    };

    return res.json({
      dispatcher: stats,
      cache: cacheStats,
      workers: workerPool.getStatusList(),
    });
  });

  router.get('/healthz', (_req: Request, res: Response) => {
    return res.json({
      status: 'OK',
      timestamp: new Date().toISOString(),
      healthy_workers: workerPool.healthyWorkers.length,
    });
  });

  return router;
}
