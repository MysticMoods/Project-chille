import { getDomain, getPublicSuffix, parse } from 'tldts';
import { CONFIG } from '../config.js';

export interface EtldAnalysis {
  hostname: string;
  domain: string | null;      // eTLD+1 (e.g. example.com, test.co.uk)
  publicSuffix: string | null;// (e.g. com, co.uk)
  isIp: boolean;
  isHighRiskTld: boolean;
}

/**
 * Extracts and analyzes eTLD+1 and PSL components from a URL or hostname.
 */
export function analyzeEtld(rawUrlOrHost: string): EtldAnalysis {
  let hostname = rawUrlOrHost;

  try {
    if (rawUrlOrHost.startsWith('http://') || rawUrlOrHost.startsWith('https://')) {
      const u = new URL(rawUrlOrHost);
      hostname = u.hostname;
    } else if (rawUrlOrHost.includes('/')) {
      const u = new URL('http://' + rawUrlOrHost);
      hostname = u.hostname;
    }
  } catch {
    // Keep raw string if URL parsing fails
  }

  // Remove trailing dots or ports
  hostname = hostname.replace(/:\d+$/, '').toLowerCase();

  const parsed = parse(hostname);
  let domain = parsed.domain;
  const publicSuffix = parsed.publicSuffix;
  const isIp = parsed.isIp ?? false;

  // Fallback for internal or mock TLDs like .internal, .mock, .chille-test
  if (!domain && !isIp && hostname) {
    const parts = hostname.split('.');
    if (parts.length >= 2) {
      domain = parts.slice(-2).join('.');
    } else {
      domain = hostname;
    }
  }

  // Check if TLD or domain suffix is in high-risk list
  const isHighRiskTld = CONFIG.highRiskTlds.some(tld =>
    hostname.endsWith(tld) || (domain && domain.endsWith(tld))
  );

  return {
    hostname,
    domain: domain || hostname,
    publicSuffix,
    isIp,
    isHighRiskTld,
  };
}

/**
 * Check if two URLs represent a cross-eTLD+1 hop.
 */
export function isCrossEtldHop(urlA: string, urlB: string): boolean {
  const analysisA = analyzeEtld(urlA);
  const analysisB = analyzeEtld(urlB);

  if (!analysisA.domain || !analysisB.domain) {
    return analysisA.hostname !== analysisB.hostname;
  }

  return analysisA.domain !== analysisB.domain;
}
