import { CONFIG } from '../config.js';
import { TrappedIntent, ThreatSeverity } from '../types/index.js';
import { analyzeEtld } from '../utils/etld.js';
import { logger } from '../utils/logger.js';

export interface ParsedIntent {
  rawUri: string;
  scheme: string;
  targetPackage?: string;
  targetAction?: string;
}

export function parseIntentUri(uri: string): ParsedIntent {
  let scheme = 'unknown';
  let targetPackage: string | undefined;
  let targetAction: string | undefined;

  const colonIdx = uri.indexOf(':');
  if (colonIdx > 0) {
    scheme = uri.slice(0, colonIdx).toLowerCase();
  }

  // Parse Android Intent syntax: #Intent;package=...;action=...;scheme=...;end;
  const hashIdx = uri.indexOf('#Intent;');
  if (hashIdx !== -1) {
    const fragment = uri.slice(hashIdx + 8);
    const parts = fragment.split(';');
    for (const part of parts) {
      const [k, v] = part.split('=');
      if (k === 'package') targetPackage = v;
      if (k === 'action') targetAction = v;
      if (k === 'scheme' && (!scheme || scheme === 'intent')) scheme = v;
    }
  }

  // UPI direct scheme fallback
  if ((scheme === 'upi' || uri.startsWith('intent://pay')) && !targetPackage) {
    targetPackage = 'com.google.android.apps.nbu.paisa.user';
    scheme = 'upi';
  }

  // Fallback: extract targetPackage from intent://<package-or-host>/ if stripped by network layer
  if (!targetPackage && uri.startsWith('intent://')) {
    const afterScheme = uri.slice(9);
    const slashIdx = afterScheme.indexOf('/');
    const hostCandidate = (slashIdx !== -1 ? afterScheme.slice(0, slashIdx) : afterScheme).split('?')[0].split('#')[0];
    if (hostCandidate && hostCandidate.includes('.')) {
      targetPackage = hostCandidate;
    }
  }

  // Fallback: extract targetAction from query or fragment parameters
  if (!targetAction && uri.includes('action=')) {
    const actionMatch = /action=([^&#;]+)/.exec(uri);
    if (actionMatch) {
      targetAction = actionMatch[1];
    }
  }

  return {
    rawUri: uri,
    scheme,
    targetPackage,
    targetAction,
  };
}

export class IntentVerifier {
  private trappedIntents: TrappedIntent[] = [];

  constructor(private jobId: string) {}

  /**
   * Evaluates an intercepted intent URI originating from the given page URL.
   */
  public evaluate(rawUri: string, originUrl: string): TrappedIntent {
    const parsed = parseIntentUri(rawUri);
    const originAnalysis = analyzeEtld(originUrl);
    const originDomain = originAnalysis.domain || originAnalysis.hostname;

    let isAuthorized = false;
    let threatSeverity: ThreatSeverity = 'SAFE';
    let reason = 'Intent invocation is standard';

    // 1. Check if target package matches any authorized mapping
    for (const mapping of CONFIG.authorizedIntentMappings) {
      if (originDomain.endsWith(mapping.origin) || originAnalysis.hostname.endsWith(mapping.origin)) {
        if (parsed.targetPackage && mapping.packages.some(pkg => parsed.targetPackage?.startsWith(pkg))) {
          isAuthorized = true;
          break;
        }
      }
    }

    // 2. Check if the intent attempts to invoke high-risk or sensitive apps
    const isSensitiveTarget = parsed.targetPackage && CONFIG.sensitiveIntentPackages.some(pkg =>
      parsed.targetPackage === pkg || parsed.targetPackage?.startsWith(pkg)
    );

    const isFinancialScheme = parsed.scheme === 'upi' || rawUri.includes('intent://pay?');

    if (!isAuthorized && (isSensitiveTarget || isFinancialScheme)) {
      threatSeverity = 'CRITICAL';
      reason = `Unauthorized invocation of sensitive target package/financial scheme (${parsed.targetPackage || parsed.scheme}) from origin ${originDomain}`;
      logger.detonate(
        this.jobId,
        `[CRITICAL INTENT HIJACK] Origin: ${originDomain} tried to launch ${parsed.targetPackage || parsed.scheme}`
      );
    } else if (!isAuthorized && parsed.scheme !== 'http' && parsed.scheme !== 'https') {
      threatSeverity = 'MEDIUM';
      reason = `Non-HTTP custom protocol (${parsed.scheme}) invoked from untrusted origin ${originDomain}`;
    }

    const trapped: TrappedIntent = {
      raw_uri: rawUri,
      scheme: parsed.scheme,
      target_package: parsed.targetPackage,
      target_action: parsed.targetAction,
      origin_url: originUrl,
      origin_domain: originDomain,
      is_authorized: isAuthorized,
      threat_severity: threatSeverity,
      reason,
    };

    this.trappedIntents.push(trapped);
    return trapped;
  }

  public getTrappedIntents(): TrappedIntent[] {
    return this.trappedIntents;
  }
}
