import crypto from 'node:crypto';
import { parse } from 'tldts';

// Standard advertising and click tracking parameters to strip for canonicalization
const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'utm_name',
  'fbclid',
  'gclid',
  'gclsrc',
  'dclid',
  'msclkid',
  'zanpid',
  'mc_cid',
  'mc_eid',
  'igshid',
  'yclid',
  '_hsenc',
  '_hsmi',
  'ref',
  'ref_src',
  'source',
]);

export interface CanonicalResult {
  raw_url: string;
  canonical_url: string;
  url_hash: string;
  domain: string;
  hostname: string;
  etld_plus_one: string;
  is_valid: boolean;
}

/**
 * Normalizes and canonicalizes a URL for deterministic caching and hashing.
 */
export function canonicalizeUrl(rawUrl: string): CanonicalResult {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw new Error('Invalid URL: empty or non-string input');
  }

  const trimmed = rawUrl.trim();
  let parsed: URL;

  try {
    parsed = new URL(trimmed);
  } catch {
    // If scheme is missing, attempt prepending http://
    try {
      parsed = new URL(`http://${trimmed}`);
    } catch (err) {
      throw new Error(`Malformed URL: ${trimmed} (${(err as Error).message})`);
    }
  }

  // Scheme must be http or https for web threat inspection
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }

  // Lowercase hostname
  let hostname = parsed.hostname.toLowerCase();
  // Strip trailing dot from FQDN
  if (hostname.endsWith('.')) {
    hostname = hostname.slice(0, -1);
  }

  // Filter out marketing tracking query parameters while preserving operational query params
  const cleanParams = new URLSearchParams();
  const sortedKeys = Array.from(parsed.searchParams.keys()).sort();

  for (const key of sortedKeys) {
    const keyLower = key.toLowerCase();
    if (!TRACKING_PARAMS.has(keyLower)) {
      const vals = parsed.searchParams.getAll(key);
      for (const val of vals) {
        cleanParams.append(key, val);
      }
    } else if (keyLower === 'ref' || keyLower === 'source') {
      // Preserve ref/source if it contains an operational redirect destination (URL or path)
      const vals = parsed.searchParams.getAll(key);
      for (const val of vals) {
        if (/^(https?:|\/\/|\/)/i.test(val)) {
          cleanParams.append(key, val);
        }
      }
    }
  }

  // Normalize path: ensure root slash, remove redundant slashes
  let pathname = parsed.pathname || '/';
  pathname = pathname.replace(/\/+/g, '/');
  if (pathname.length > 1 && pathname.endsWith('/')) {
    pathname = pathname.slice(0, -1);
  }

  // Port normalization: omit standard default ports
  let port = parsed.port;
  if ((parsed.protocol === 'http:' && port === '80') || (parsed.protocol === 'https:' && port === '443')) {
    port = '';
  }

  const hostWithPort = port ? `${hostname}:${port}` : hostname;
  const queryString = cleanParams.toString() ? `?${cleanParams.toString()}` : '';

  // Canonical URL excludes fragment (#)
  const canonical_url = `${parsed.protocol}//${hostWithPort}${pathname}${queryString}`;

  // SHA-256 Hash
  const url_hash = crypto.createHash('sha256').update(canonical_url).digest('hex');

  // Parse eTLD+1
  const tldInfo = parse(hostname);
  const etld_plus_one = tldInfo.domain || hostname;

  return {
    raw_url: rawUrl,
    canonical_url,
    url_hash,
    domain: etld_plus_one,
    hostname,
    etld_plus_one,
    is_valid: true,
  };
}

/**
 * Quick hash helper
 */
export function hashUrl(url: string): string {
  return canonicalizeUrl(url).url_hash;
}
