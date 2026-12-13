export type ThreatVerdict =
  | 'SAFE'
  | 'SUSPICIOUS'
  | 'MALICIOUS'
  | 'CRITICAL_MALICIOUS'
  | 'ANALYSIS_ERROR'
  | 'UNKNOWN';

export interface DetonationVerdict {
  url: string;
  canonical_url: string;
  url_hash: string;
  final_url?: string;
  verdict: ThreatVerdict;
  score: number;
  reasons: string[];
  scanned_at: string;
  scan_duration_ms: number;
  cached: boolean;
  worker_id?: string;
  threat_details?: {
    redirect_chain?: string[];
    downloads?: Array<{
      filename: string;
      risk_score: number;
      category: string;
      package_name?: string;
    }>;
    intent_hijacks?: Array<{
      target_scheme: string;
      package_name?: string;
      action?: string;
    }>;
    auth_tripwire_detected?: boolean;
    botwall_detected?: boolean;
    crashed_renderer?: boolean;
  };
  ai_page_intent?: {
    model_version: string;
    predicted_class: string;
    threat_probability: number;
    risk_score: number;
    probabilities?: Record<string, number>;
    inference_ms?: number;
  } | null;
}

export interface InspectionRequest {
  url: string;
  source: 'notification' | 'clipboard' | 'manual';
  device_id?: string;
  hold_timeout_ms?: number;
  bypass_cache?: boolean;
}

export type InspectionStatus = 'COMPLETED' | 'PENDING' | 'ERROR';
export type SourceAction = 'WHITELIST' | 'CACHE_HIT' | 'DETONATED' | 'TIMEOUT_PENDING' | 'ERROR';

export interface AiTriageSummary {
  model_version: string;
  predicted_class: 'benign' | 'phishing_credential' | 'malware_delivery' | 'suspicious_redirect';
  threat_probability: number;
  risk_score: number;
  verdict: ThreatVerdict;
  probabilities: Record<
    'benign' | 'phishing_credential' | 'malware_delivery' | 'suspicious_redirect',
    number
  >;
  signals: string[];
  inference_ms: number;
}

export interface InspectionResponse {
  job_id: string;
  status: InspectionStatus;
  url: string;
  canonical_url: string;
  url_hash: string;
  source_action: SourceAction;
  cached: boolean;
  verdict: DetonationVerdict | null;
  ai_triage?: AiTriageSummary | null;
  latency_ms: number;
  message?: string;
}

export interface WorkerRegistration {
  id: string;
  url: string;
  mac_address: string;
  arch?: string;
  max_concurrency?: number;
}

export interface WorkerNodeStatus {
  id: string;
  url: string;
  mac_address: string;
  arch: string;
  healthy: boolean;
  active_jobs: number;
  total_jobs: number;
  last_heartbeat: string;
  avg_latency_ms: number;
  max_concurrency: number;
}

export interface DispatcherStats {
  total_inspections: number;
  whitelist_hits: number;
  cache_hits: number;
  sandbox_detonations: number;
  timeout_pendings: number;
  bloom_filter_size: number;
  cache_entries: number;
  healthy_workers: number;
  uptime_seconds: number;
}
