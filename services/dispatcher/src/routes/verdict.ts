import { Request, Response, Router } from 'express';
import { ThreatCacheManager } from '../cache/threat-cache.js';

export function createVerdictRouter(cacheManager: ThreatCacheManager): Router {
  const router = Router();

  /**
   * Query verdict by SHA-256 URL hash
   */
  router.get('/verdict/:hash', (req: Request, res: Response) => {
    const hash = req.params.hash?.toLowerCase();
    if (!hash || hash.length !== 64) {
      return res.status(400).json({
        error: 'INVALID_HASH',
        message: 'A 64-character SHA-256 hexadecimal hash is required',
      });
    }

    const verdict = cacheManager.getByHash(hash);
    if (!verdict) {
      return res.status(404).json({
        status: 'NOT_CACHED',
        url_hash: hash,
        message: 'No cached verdict found for the provided hash',
      });
    }

    return res.json({
      status: 'CACHED',
      verdict,
    });
  });

  /**
   * Query verdict by raw URL
   */
  router.get('/verdict', (req: Request, res: Response) => {
    const rawUrl = req.query.url as string;
    if (!rawUrl) {
      return res.status(400).json({
        error: 'MISSING_PARAM',
        message: 'Query parameter "url" is required',
      });
    }

    try {
      const query = cacheManager.query(rawUrl);
      if (query.hit && query.verdict) {
        return res.json({
          status: 'CACHED',
          source: query.source,
          url_hash: query.canonical.url_hash,
          verdict: query.verdict,
        });
      }

      return res.status(404).json({
        status: 'NOT_CACHED',
        url_hash: query.canonical.url_hash,
        canonical_url: query.canonical.canonical_url,
        message: 'URL is neither whitelisted nor cached in fleet threat database',
      });
    } catch (err: any) {
      return res.status(400).json({
        error: 'INVALID_URL',
        message: err.message,
      });
    }
  });

  return router;
}
