import { parse } from 'tldts';
import { DetonationVerdict } from '../types/index.js';
import { CanonicalResult } from './canonicalizer.js';

// Top verified global benign domains that bypass micro-sandbox detonation
const DEFAULT_WHITELIST = [
  // Search & Global Infrastructure
  'google.com',
  'google.co.in',
  'google.co.uk',
  'google.com.br',
  'gstatic.com',
  'googleapis.com',
  'googleusercontent.com',
  'youtube.com',
  'youtu.be',
  'ytimg.com',
  'cloudflare.com',
  'cloudflare-dns.com',
  'akamai.com',
  'akamaitechnologies.com',
  'fastly.net',
  'aws.amazon.com',
  'amazon.com',
  'amazon.in',
  'amazon.co.uk',
  'media-amazon.com',
  'apple.com',
  'icloud.com',
  'microsoft.com',
  'live.com',
  'office.com',
  'bing.com',
  'msn.com',
  'azure.com',
  'github.com',
  'github.io',
  'githubusercontent.com',
  'gitlab.com',
  'wikipedia.org',
  'wikimedia.org',
  'mozilla.org',
  'firefox.com',

  // Major News & References
  'bbc.com',
  'bbc.co.uk',
  'cnn.com',
  'reuters.com',
  'bloomberg.com',
  'nytimes.com',
  'theguardian.com',
  'stackoverflow.com',
  'stackexchange.com',
  'reddit.com',
  'redd.it',
  'linkedin.com',
  'twitter.com',
  'x.com',
  'instagram.com',
  'whatsapp.com',
  'telegram.org',
];

export class WhitelistManager {
  private domains: Set<string> = new Set();
  private wildcardSuffixes: string[] = [];

  constructor(initialDomains: string[] = DEFAULT_WHITELIST) {
    for (const domain of initialDomains) {
      this.addDomain(domain);
    }
  }

  /**
   * Adds a domain or wildcard domain to the whitelist.
   */
  public addDomain(domain: string): void {
    const normalized = domain.trim().toLowerCase();
    if (normalized.startsWith('*.')) {
      this.wildcardSuffixes.push(normalized.slice(1)); // e.g. .google.com
    } else {
      this.domains.add(normalized);
      // Auto-whitelist all subdomains of root domains
      this.wildcardSuffixes.push(`.${normalized}`);
    }
  }

  /**
   * Checks if a given hostname or canonical result matches the whitelist.
   */
  public isWhitelisted(hostnameOrCanonical: string | CanonicalResult): boolean {
    let hostname: string;
    if (typeof hostnameOrCanonical === 'string') {
      hostname = hostnameOrCanonical.toLowerCase().trim();
    } else {
      hostname = hostnameOrCanonical.hostname.toLowerCase().trim();
    }

    // Direct exact match
    if (this.domains.has(hostname)) {
      return true;
    }

    // Check eTLD+1
    const tld = parse(hostname);
    if (tld.domain && this.domains.has(tld.domain.toLowerCase())) {
      return true;
    }

    // Check subdomain wildcard suffixes
    for (const suffix of this.wildcardSuffixes) {
      if (hostname.endsWith(suffix)) {
        return true;
      }
    }

    return false;
  }

  /**
   * Creates a synthetic 0ms SAFE DetonationVerdict for whitelisted targets.
   */
  public createWhitelistedVerdict(canonical: CanonicalResult): DetonationVerdict {
    return {
      url: canonical.raw_url,
      canonical_url: canonical.canonical_url,
      url_hash: canonical.url_hash,
      final_url: canonical.canonical_url,
      verdict: 'SAFE',
      score: 0,
      reasons: [`Domain ${canonical.hostname} is in verified benign whitelist`],
      scanned_at: new Date().toISOString(),
      scan_duration_ms: 0,
      cached: true,
      worker_id: 'whitelist-tier-1',
    };
  }

  public get count(): number {
    return this.domains.size;
  }
}
