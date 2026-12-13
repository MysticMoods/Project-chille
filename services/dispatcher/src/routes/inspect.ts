import crypto from 'node:crypto';
import { Request, Response, Router } from 'express';
import { CanonicalResult } from '../cache/canonicalizer.js';
import { ThreatCacheManager } from '../cache/threat-cache.js';
import { AiUrlTriage, UrlTriageClassifier } from '../ml/url-classifier.js';
import { WorkerPool } from '../pool/worker-pool.js';
import { DetonationVerdict, InspectionRequest, InspectionResponse } from '../types/index.js';

export function createInspectRouter(
  cacheManager: ThreatCacheManager,
  workerPool: WorkerPool,
  statsCollector: {
    total_inspections: number;
    whitelist_hits: number;
    cache_hits: number;
    sandbox_detonations: number;
    timeout_pendings: number;
  },
  urlClassifier?: UrlTriageClassifier
): Router {
  const router = Router();

  // In-flight detonation promises map to prevent duplicate detonations for identical URLs
  const inFlightJobs = new Map<string, Promise<DetonationVerdict>>();

  router.post('/inspect', async (req: Request, res: Response) => {
    const startTime = Date.now();
    const body = req.body as InspectionRequest;

    if (!body || !body.url) {
      return res.status(400).json({
        error: 'BAD_REQUEST',
        message: 'Missing required field: "url"',
      });
    }

    statsCollector.total_inspections++;
    const jobId = crypto.randomUUID();

    // 1. Fast Cache & Whitelist Query
    let queryResult;
    try {
      queryResult = cacheManager.query(body.url);
    } catch (err: any) {
      return res.status(400).json({
        error: 'INVALID_URL',
        message: err.message,
      });
    }

    const { canonical, verdict, source } = queryResult;

    // Check if Whitelist or Cache Hit (0ms return)
    if (queryResult.hit && verdict && !body.bypass_cache) {
      if (source === 'WHITELIST') {
        statsCollector.whitelist_hits++;
      } else {
        statsCollector.cache_hits++;
      }

      const response: InspectionResponse = {
        job_id: jobId,
        status: 'COMPLETED',
        url: body.url,
        canonical_url: canonical.canonical_url,
        url_hash: canonical.url_hash,
        source_action: source || 'CACHE_HIT',
        cached: true,
        verdict,
        latency_ms: Date.now() - startTime,
      };
      return res.json(response);
    }

    // 2. Uncached target: Run fast AI URL triage (<5ms) + Micro-Sandbox Detonation
    const aiTriagePromise: Promise<AiUrlTriage | null> = urlClassifier
      ? urlClassifier.classify(body.url).catch(() => null)
      : Promise.resolve(null);

    const holdBudgetMs = typeof body.hold_timeout_ms === 'number' ? body.hold_timeout_ms : 8000;

    // Deduplicate in-flight detonation for identical canonical URL hash
    let detonationPromise = inFlightJobs.get(canonical.url_hash);
    if (!detonationPromise) {
      detonationPromise = (async () => {
        try {
          const detVerdict = await workerPool.dispatchInspection(canonical.canonical_url, 15000);
          detVerdict.canonical_url = canonical.canonical_url;
          detVerdict.url_hash = canonical.url_hash;
          cacheManager.recordVerdict(detVerdict);
          return detVerdict;
        } finally {
          inFlightJobs.delete(canonical.url_hash);
        }
      })();
      inFlightJobs.set(canonical.url_hash, detonationPromise);
    }

    // Handle Hold Window Race (e.g. 1500ms DNS hold timeout vs full detonation)
    let timedOut = false;
    const timeoutPromise = new Promise<'TIMEOUT'>((resolve) => {
      setTimeout(() => {
        timedOut = true;
        resolve('TIMEOUT');
      }, holdBudgetMs);
    });

    try {
      const winner = await Promise.race([detonationPromise, timeoutPromise]);

      const aiTriage = await aiTriagePromise;

      if (winner === 'TIMEOUT') {
        statsCollector.timeout_pendings++;
        const response: InspectionResponse = {
          job_id: jobId,
          status: 'PENDING',
          url: body.url,
          canonical_url: canonical.canonical_url,
          url_hash: canonical.url_hash,
          source_action: 'TIMEOUT_PENDING',
          cached: false,
          verdict: null,
          ai_triage: aiTriage,
          latency_ms: Date.now() - startTime,
          message: `Detonation running asynchronously on SBC worker pool (exceeded ${holdBudgetMs}ms hold window)`,
        };
        return res.status(202).json(response);
      }

      // Detonation completed within the hold budget
      statsCollector.sandbox_detonations++;
      const detVerdict = winner as DetonationVerdict;
      const response: InspectionResponse = {
        job_id: jobId,
        status: 'COMPLETED',
        url: body.url,
        canonical_url: canonical.canonical_url,
        url_hash: canonical.url_hash,
        source_action: 'DETONATED',
        cached: false,
        verdict: detVerdict,
        ai_triage: aiTriage,
        latency_ms: Date.now() - startTime,
      };
      return res.json(response);
    } catch (err: any) {
      return res.status(502).json({
        job_id: jobId,
        status: 'ERROR',
        url: body.url,
        canonical_url: canonical.canonical_url,
        url_hash: canonical.url_hash,
        source_action: 'ERROR',
        cached: false,
        verdict: null,
        latency_ms: Date.now() - startTime,
        message: err.message || 'Worker detonation failed',
      });
    }
  });

  return router;
}
