import { Request, Response, Router } from 'express';
import { WorkerPool } from '../pool/worker-pool.js';
import { WorkerRegistration } from '../types/index.js';

export function createWorkersRouter(workerPool: WorkerPool): Router {
  const router = Router();

  /**
   * List all registered SBC sandbox workers and their health metrics
   */
  router.get('/workers', (_req: Request, res: Response) => {
    return res.json({
      count: workerPool.allWorkers.length,
      healthy_count: workerPool.healthyWorkers.length,
      workers: workerPool.getStatusList(),
    });
  });

  /**
   * Register a new SBC sandbox worker
   */
  router.post('/workers/register', (req: Request, res: Response) => {
    const body = req.body as WorkerRegistration;

    if (!body || !body.id || !body.url || !body.mac_address) {
      return res.status(400).json({
        error: 'BAD_REQUEST',
        message: 'Fields "id", "url", and "mac_address" are required for SBC worker registration',
      });
    }

    const node = workerPool.registerWorker(body);
    return res.status(201).json({
      message: 'Worker registered successfully',
      worker: node.getStatus(),
    });
  });

  /**
   * Trigger manual health check for all workers
   */
  router.post('/workers/probe', async (_req: Request, res: Response) => {
    await workerPool.probeAllWorkers();
    return res.json({
      message: 'Probe completed',
      workers: workerPool.getStatusList(),
    });
  });

  /**
   * De-register a worker node
   */
  router.delete('/workers/:id', (req: Request, res: Response) => {
    const success = workerPool.removeWorker(req.params.id);
    if (!success) {
      return res.status(404).json({ error: 'NOT_FOUND', message: 'Worker not found' });
    }
    return res.json({ message: 'Worker unregistered' });
  });

  return router;
}
