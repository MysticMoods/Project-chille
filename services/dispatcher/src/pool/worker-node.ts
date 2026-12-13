import { WorkerNodeStatus, WorkerRegistration } from '../types/index.js';

export class WorkerNode {
  public id: string;
  public url: string;
  public mac_address: string;
  public arch: string;
  public max_concurrency: number;

  public healthy: boolean = true;
  public active_jobs: number = 0;
  public total_jobs: number = 0;
  public consecutive_failures: number = 0;
  public last_heartbeat: string = new Date().toISOString();
  public total_latency_ms: number = 0;

  constructor(reg: WorkerRegistration) {
    this.id = reg.id;
    this.url = reg.url.replace(/\/+$/, '');
    this.mac_address = reg.mac_address;
    this.arch = reg.arch || 'aarch64';
    this.max_concurrency = reg.max_concurrency || 4;
  }

  public get avg_latency_ms(): number {
    return this.total_jobs > 0 ? Math.round(this.total_latency_ms / this.total_jobs) : 0;
  }

  public markJobStarted(): void {
    this.active_jobs++;
    this.total_jobs++;
  }

  public markJobFinished(latencyMs: number, success: boolean): void {
    if (this.active_jobs > 0) {
      this.active_jobs--;
    }
    if (success) {
      this.total_latency_ms += latencyMs;
      this.consecutive_failures = 0;
      this.healthy = true;
    } else {
      this.consecutive_failures++;
      if (this.consecutive_failures >= 3) {
        this.healthy = false;
      }
    }
  }

  public recordHeartbeat(success: boolean): void {
    this.last_heartbeat = new Date().toISOString();
    if (success) {
      this.consecutive_failures = 0;
      this.healthy = true;
    } else {
      this.consecutive_failures++;
      if (this.consecutive_failures >= 2) {
        this.healthy = false;
      }
    }
  }

  public getStatus(): WorkerNodeStatus {
    return {
      id: this.id,
      url: this.url,
      mac_address: this.mac_address,
      arch: this.arch,
      healthy: this.healthy,
      active_jobs: this.active_jobs,
      total_jobs: this.total_jobs,
      last_heartbeat: this.last_heartbeat,
      avg_latency_ms: this.avg_latency_ms,
      max_concurrency: this.max_concurrency,
    };
  }
}
