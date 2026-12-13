import express, { Request, Response } from 'express';
import cors from 'cors';
import { CONFIG } from './config.js';
import { logger } from './utils/logger.js';
import { BrowserPool } from './browser/browser-pool.js';
import { Detonator } from './detonation/detonator.js';
import { InspectionRequest } from './types/index.js';
import { findChromeExecutable } from './browser/chrome-finder.js';

const app = express();

app.use(cors());
app.use(express.json({ limit: '10mb' }));

// Cumulative stats tracking
const STATS = {
  totalInspections: 0,
  criticalMalicious: 0,
  highRisk: 0,
  suspicious: 0,
  safe: 0,
  totalExecutionTimeMs: 0,
  startTime: Date.now(),
};

/**
 * Health Check Endpoint
 */
app.get('/healthz', (_req: Request, res: Response) => {
  let chromePath = 'unknown';
  try {
    chromePath = findChromeExecutable();
  } catch (err: unknown) {
    chromePath = `Error: ${String(err)}`;
  }

  const pool = BrowserPool.getInstance();
  const poolStats = pool.getStats();

  res.status(200).json({
    status: 'ok',
    service: 'sandbox-worker',
    uptime_seconds: Math.round((Date.now() - STATS.startTime) / 1000),
    chrome_path: chromePath,
    pool: poolStats,
    timestamp: new Date().toISOString(),
  });
});

/**
 * Telemetry and Stats Endpoint
 */
app.get('/stats', (_req: Request, res: Response) => {
  const avgTime = STATS.totalInspections > 0
    ? Math.round(STATS.totalExecutionTimeMs / STATS.totalInspections)
    : 0;

  res.status(200).json({
    ...STATS,
    averageExecutionTimeMs: avgTime,
    uptime_seconds: Math.round((Date.now() - STATS.startTime) / 1000),
  });
});

/**
 * Browser Pool Reset Endpoint
 */
app.post('/reset', async (_req: Request, res: Response) => {
  try {
    const pool = BrowserPool.getInstance();
    await pool.recyclePrimaryBrowser();
    res.status(200).json({ status: 'ok', message: 'Primary browser recycled' });
  } catch (err: unknown) {
    res.status(500).json({ status: 'error', error: String(err) });
  }
});

/**
 * Main Detonation Endpoint: POST /inspect
 */
app.post('/inspect', async (req: Request, res: Response) => {
  const body = req.body as InspectionRequest;

  if (!body || !body.url) {
    return res.status(400).json({
      error: 'Missing required "url" parameter in request body.',
    });
  }

  logger.info(`Received inspection request for: ${body.url}`);

  try {
    const detonator = new Detonator();
    const verdict = await detonator.detonate(body);

    // Update stats
    STATS.totalInspections++;
    STATS.totalExecutionTimeMs += verdict.execution_time_ms;
    if (verdict.verdict === 'CRITICAL_MALICIOUS') STATS.criticalMalicious++;
    else if (verdict.verdict === 'HIGH_RISK') STATS.highRisk++;
    else if (verdict.verdict === 'SUSPICIOUS') STATS.suspicious++;
    else STATS.safe++;

    return res.status(200).json(verdict);
  } catch (err: unknown) {
    logger.error(`Unhandled error during inspection of ${body.url}:`, err);
    return res.status(500).json({
      error: 'Internal detonation engine failure',
      details: String(err),
      url: body.url,
      verdict: 'SUSPICIOUS',
      risk_score: 50,
    });
  }
});

// Root informational endpoint
app.get('/', (_req: Request, res: Response) => {
  res.status(200).json({
    service: 'Project Chille Sandbox Detonation Worker',
    version: '1.0.0',
    specification: 'CHILLE-RES-01-ENGINE',
    documentation: '/README.md',
    endpoints: {
      inspect: 'POST /inspect',
      health: 'GET /healthz',
      stats: 'GET /stats',
      reset: 'POST /reset',
    },
  });
});

export async function startServer(port: number = CONFIG.port): Promise<import('http').Server> {
  const pool = BrowserPool.getInstance();
  await pool.initialize();

  return new Promise((resolve) => {
    const server = app.listen(port, CONFIG.host, () => {
      logger.info(`Project Chille Sandbox Worker listening on http://${CONFIG.host}:${port}`);
      resolve(server);
    });
  });
}

// Auto-start if invoked directly as CLI / script
const isMainModule = process.argv[1]?.endsWith('index.ts') || process.argv[1]?.endsWith('index.js');
if (isMainModule) {
  startServer().catch((err) => {
    logger.error('Failed to start sandbox worker server:', err);
    process.exit(1);
  });
}

// Graceful shutdown
process.on('SIGINT', async () => {
  logger.info('Received SIGINT, closing browser pool...');
  await BrowserPool.getInstance().shutdown();
  process.exit(0);
});

process.on('SIGTERM', async () => {
  logger.info('Received SIGTERM, closing browser pool...');
  await BrowserPool.getInstance().shutdown();
  process.exit(0);
});

export { app };
