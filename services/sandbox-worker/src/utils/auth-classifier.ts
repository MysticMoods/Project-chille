/**
 * Auth & Password Reset URL Classifier
 * Prevents automated detonation from burning one-time tokens or triggering irreversible account actions.
 */

const SENSITIVE_PATH_PATTERNS = [
  /\/auth\/verify/i,
  /\/reset-password/i,
  /\/password\/edit/i,
  /\/confirm-email/i,
  /\/magic-link/i,
  /\/unsubscribe/i,
  /\/delete-account/i,
  /\/login\/otp/i,
  /\/account\/activation/i,
  /\/verify-email/i,
  /\/scenarios\/tripwire/i, // Simulated tripwire test route
];

const SENSITIVE_QUERY_KEYS = [
  'token',
  'token_id',
  'reset_token',
  'auth_token',
  'secret',
  'ticket',
  'verification_code',
  'uid',
  'target_phone_hash',
  'phone_hash',
  'passcode',
  'otp',
];

export interface AuthClassification {
  isSensitive: boolean;
  reason?: string;
  matchedParams: string[];
}

export function classifySensitiveAuthUrl(targetUrl: string): AuthClassification {
  let urlObj: URL;
  try {
    urlObj = new URL(targetUrl);
  } catch {
    return { isSensitive: false, matchedParams: [] };
  }

  // 1. Check pathname against sensitive routes
  for (const pattern of SENSITIVE_PATH_PATTERNS) {
    if (pattern.test(urlObj.pathname)) {
      // If path matches and has query parameters
      const matchedKeys: string[] = [];
      for (const key of SENSITIVE_QUERY_KEYS) {
        if (urlObj.searchParams.has(key)) {
          matchedKeys.push(key);
        }
      }
      return {
        isSensitive: true,
        reason: `Matched sensitive path pattern (${pattern.source})`,
        matchedParams: matchedKeys,
      };
    }
  }

  // 2. Check query parameters for high-entropy tokens
  const matchedKeys: string[] = [];
  for (const key of SENSITIVE_QUERY_KEYS) {
    if (urlObj.searchParams.has(key)) {
      const val = urlObj.searchParams.get(key) || '';
      // High-entropy token or identifier check (length >= 6)
      if (val.length >= 6) {
        matchedKeys.push(key);
      }
    }
  }

  if (matchedKeys.length > 0) {
    return {
      isSensitive: true,
      reason: `URL contains sensitive high-entropy tracking/auth parameters: ${matchedKeys.join(', ')}`,
      matchedParams: matchedKeys,
    };
  }

  return {
    isSensitive: false,
    matchedParams: [],
  };
}
