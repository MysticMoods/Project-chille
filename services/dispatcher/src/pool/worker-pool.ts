import { DetonationVerdict, WorkerNodeStatus, WorkerRegistration } from '../types/index.js';
import { WorkerNode } from './worker-node.js';

export class WorkerPool {
  private workers: Map<string, WorkerNode> = new Map();
  private roundRobinIdx: number = 0;
  private heartbeatTimer: NodeJS.Timeout | null = null;

  constructor(initialWorkers: WorkerRegistration[] = []) {
    for (const reg of initialWorkers) {
      this.registerWorker(reg);
    }
  }

  /**
   * Registers or updates an SBC sandbox worker node.
   */
  public registerWorker(reg: WorkerRegistration): WorkerNode {
    const existing = this.workers.get(reg.id);
    if (existing) {
      existing.url = reg.url.replace(/\/+$/, '');
      existing.mac_address = reg.mac_address;
      existing.healthy = true;
      existing.consecutive_failures = 0;
      return existing;
    }
    const node = new WorkerNode(reg);
    this.workers.set(reg.id, node);
    return node;
  }

  public removeWorker(id: string): boolean {
    return this.workers.delete(id);
  }

  public getWorker(id: string): WorkerNode | undefined {
    return this.workers.get(id);
  }

  public get healthyWorkers(): WorkerNode[] {
    return Array.from(this.workers.values()).filter((w) => w.healthy);
  }

  public get allWorkers(): WorkerNode[] {
    return Array.from(this.workers.values());
  }

  /**
   * Selects an available worker using least-connections strategy with round-robin tie-breaker.
   */
  public selectWorker(): WorkerNode | null {
    const available = this.healthyWorkers.filter((w) => w.active_jobs < w.max_concurrency);
    if (available.length === 0) {
      // If all are saturated, fallback to healthy worker with fewest active jobs
      const healthy = this.healthyWorkers;
      if (healthy.length === 0) return null;
      return healthy.reduce((min, w) => (w.active_jobs < min.active_jobs ? w : min), healthy[0]);
    }

    // Sort by active jobs ascending, then round-robin
    available.sort((a, b) => a.active_jobs - b.active_jobs);
    const minActive = available[0].active_jobs;
    const candidates = available.filter((w) => w.active_jobs === minActive);

    const chosen = candidates[this.roundRobinIdx % candidates.length];
    this.roundRobinIdx = (this.roundRobinIdx + 1) % candidates.length;
    return chosen;
  }

  /**
   * Dispatches an inspection job to an available worker.
   */
  public async dispatchInspection(
    targetUrl: string,
    timeoutMs: number = 8000
  ): Promise<DetonationVerdict> {
    const worker = this.selectWorker();
    if (!worker) {
      throw new Error('NO_HEALTHY_WORKERS: No available SBC sandbox workers in the pool');
    }

    const startTime = Date.now();
    worker.markJobStarted();

    const controller = new AbortController();
    const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(`${worker.url}/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: targetUrl }),
        signal: controller.signal,
      });

      clearTimeout(timeoutHandle);
      const elapsed = Date.now() - startTime;

      if (!response.ok) {
        const errText = await response.text();
        worker.markJobFinished(elapsed, false);
        throw new Error(`Worker ${worker.id} HTTP ${response.status}: ${errText}`);
      }

      const verdictData = (await response.json()) as any;
      worker.markJobFinished(elapsed, true);

      // Normalize into DetonationVerdict
      const verdict: DetonationVerdict = {
        url: targetUrl,
        canonical_url: verdictData.canonical_url || targetUrl,
        url_hash: verdictData.url_hash || '',
        final_url: verdictData.final_url || targetUrl,
        verdict: verdictData.verdict || 'UNKNOWN',
        score: typeof verdictData.risk_score === 'number' ? verdictData.risk_score : (verdictData.score || 0),
        reasons: verdictData.reasons || verdictData.threat_reasons || [],
        scanned_at: verdictData.scanned_at || new Date().toISOString(),
        scan_duration_ms: elapsed,
        cached: false,
        worker_id: worker.id,
        threat_details: verdictData.threat_details || {
          redirect_chain: verdictData.redirect_chain,
          downloads: (verdictData.downloads || []).map((dl: any) => ({
            filename: dl.suggested_filename || dl.filename || 'unknown_payload',
            suggested_filename: dl.suggested_filename || dl.filename,
            risk_score: dl.threat_analysis?.risk_score || dl.risk_score || 0,
            category: dl.threat_analysis?.verdict || dl.category || 'UNKNOWN',
            package_name: dl.threat_analysis?.package_name || dl.package_name,
            is_unprovoked_drive_by: dl.is_unprovoked_drive_by,
          })),
          intent_hijacks: verdictData.intents_trapped || verdictData.intent_hijacks,
          auth_tripwire_detected: verdictData.sensitive_auth_url,
          botwall_detected: (verdictData.anti_analysis_shields && verdictData.anti_analysis_shields.length > 0),
          crashed_renderer: verdictData.crash_triage?.classification?.includes('CRITICAL'),
        },
        ai_page_intent: verdictData.ai_page_intent ?? null,
      };

      return verdict;
    } catch (err: any) {
      clearTimeout(timeoutHandle);
      const elapsed = Date.now() - startTime;
      worker.markJobFinished(elapsed, false);

      if (err.name === 'AbortError') {
        throw new Error(`INSPECTION_TIMEOUT: Worker ${worker.id} exceeded timeout of ${timeoutMs}ms`);
      }
      throw err;
    }
  }

  /**
   * Health-checks all registered workers.
   */
  public async probeAllWorkers(): Promise<void> {
    await Promise.all(
      Array.from(this.workers.values()).map(async (worker) => {
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 2000);
          const res = await fetch(`${worker.url}/healthz`, { signal: controller.signal });
          clearTimeout(timeout);
          worker.recordHeartbeat(res.ok);
        } catch {
          worker.recordHeartbeat(false);
        }
      })
    );
  }

  /**
   * Starts periodic background heartbeat checks.
   */
  public startHeartbeat(intervalMs: number = 10000): void {
    if (this.heartbeatTimer) return;
    this.heartbeatTimer = setInterval(() => {
      this.probeAllWorkers().catch((e) => console.error('[WORKER-POOL] Heartbeat error:', e));
    }, intervalMs);
  }

  public stopHeartbeat(): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  public getStatusList(): WorkerNodeStatus[] {
    return Array.from(this.workers.values()).map((w) => w.getStatus());
  }
}
