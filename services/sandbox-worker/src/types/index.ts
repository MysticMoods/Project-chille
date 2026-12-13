/**
 * Project Chille: Sandbox Detonation Worker Type Definitions
 */

export type ThreatSeverity = 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
import type { AiPageIntent } from '../ml/page-classifier.js';

export type ThreatVerdict = 'SAFE' | 'SUSPICIOUS' | 'HIGH_RISK' | 'CRITICAL_MALICIOUS';

export interface ClientMetadata {
  user_agent?: string;
  country_code?: string;
  carrier?: string;
  ip?: string;
  mcc_mnc?: string;
  viewport?: {
    width?: number;
    height?: number;
  };
}

export interface InspectionOptions {
  timeout_ms?: number;
  disable_active_exploration?: boolean;
  disable_time_warp?: boolean;
  force_mobile?: boolean;
  retest_node_b?: boolean;
}

export interface InspectionRequest {
  url: string;
  client_metadata?: ClientMetadata;
  options?: InspectionOptions;
}

export type RedirectType = 'http_3xx' | 'js_location' | 'meta_refresh';

export interface RedirectHop {
  hop_number: number;
  from_url: string;
  to_url: string;
  status_code?: number;
  redirect_type: RedirectType;
  timestamp: number;
  headers?: Record<string, string>;
  from_etld_plus_one?: string;
  to_etld_plus_one?: string;
  is_cross_etld: boolean;
}

export interface RedirectChain {
  hops: RedirectHop[];
  depth: number;
  cross_tld_hops: number;
  is_cloaked: boolean;
  high_risk_tld_detected: boolean;
  details?: string[];
}

export interface ThreatAnalyzerResult {
  file_name?: string;
  file_path?: string;
  format?: string;
  mime_type?: string;
  file_size_bytes?: number;
  sha256?: string;
  sha1?: string;
  md5?: string;
  risk_score?: number;
  severity?: string;
  verdict?: string;
  delivery_vector?: string;
  package_metadata?: {
    package_name?: string;
    version_code?: number;
    version_name?: string;
    target_sdk_version?: number | null;
    min_sdk_version?: number | null;
    permissions?: string[];
    components?: {
      activities?: string[];
      services?: string[];
      receivers?: string[];
      providers?: string[];
    };
    cert_status?: string;
    cert_fingerprint_sha256?: string | null;
  };
  heuristic_breakdown?: {
    base_permission_scores?: Record<string, number>;
    synergies_triggered?: Array<{
      name: string;
      bonus_points: number;
      permissions: string[];
      description: string;
    }>;
    delivery_multiplier?: number;
    final_score?: number;
    verdict?: string;
    shielded_in_encrypted_archive?: boolean;
    password_used?: string;
  };
  extracted_archive_info?: {
    is_encrypted?: boolean;
    decrypted_successfully?: boolean;
    password_used?: string;
    entry_names?: string[];
    has_apk?: boolean;
    extracted_apk_name?: string;
  };
  non_apk_details?: Record<string, unknown> | null;
}

export interface InterceptedDownload {
  guid: string;
  file_path: string;
  suggested_filename: string;
  source_url: string;
  mime_type?: string;
  total_bytes: number;
  sha256?: string;
  has_user_gesture: boolean;
  is_unprovoked_drive_by: boolean;
  threat_analysis?: ThreatAnalyzerResult | null;
  error?: string;
}

export interface CtaCandidate {
  selector?: string;
  tag_name: string;
  text: string;
  href?: string;
  download_attr?: string;
  coordinates: {
    x: number;
    y: number;
    width: number;
    height: number;
  };
  salience_score: number;
  matched_keywords: string[];
  is_sensitive_auth: boolean;
}

export interface UnhiddenIframe {
  frame_id?: string;
  src: string;
  original_style?: string;
  is_foreign_origin: boolean;
  payload_candidate: boolean;
}

export interface TrappedIntent {
  raw_uri: string;
  scheme: string;
  target_package?: string;
  target_action?: string;
  origin_url: string;
  origin_domain: string;
  is_authorized: boolean;
  threat_severity: ThreatSeverity;
  reason: string;
}

export type CrashClassification =
  | 'NO_CRASH'
  | 'CRITICAL_RISK_EXPLOIT'
  | 'CRITICAL_RISK_OOM'
  | 'TRANSIENT_INFRA_FAULT'
  | 'SUSPICIOUS_UNSTABLE';

export interface CrashTriageReport {
  node_a_status: 'clean' | 'crashed' | 'timeout';
  node_a_error_code?: number;
  node_a_exit_status?: string;
  node_b_retested: boolean;
  node_b_status?: 'clean' | 'crashed' | 'timeout';
  node_b_error_code?: number;
  node_b_exit_status?: string;
  crash_signatures_match: boolean;
  classification: CrashClassification;
  score_bonus: number;
  details?: string;
}

export interface DetonationVerdict {
  url: string;
  final_url: string;
  verdict: ThreatVerdict;
  risk_score: number;
  severity: ThreatSeverity;
  confidence: number;
  execution_time_ms: number;
  threat_reasons: string[];
  categories: string[];
  redirect_chain: RedirectChain;
  downloads: InterceptedDownload[];
  dom_exploration: {
    scanned_ctas: CtaCandidate[];
    clicked_cta?: CtaCandidate | null;
    unhidden_iframes: UnhiddenIframe[];
  };
  intents_trapped: TrappedIntent[];
  crash_triage: CrashTriageReport;
  dom_passwords_found: string[];
  virtual_time_warp: {
    phase1_grace_ms: number;
    phase2_warp_ms: number;
    timers_drained: number;
    enabled: boolean;
  };
  dom_phishing_detected: boolean;
  sensitive_auth_url: boolean;
  anti_analysis_shields: string[];
  ai_page_intent?: AiPageIntent | null;
}
