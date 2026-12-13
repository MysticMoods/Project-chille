import { parse as parseTld } from 'tldts';

export const MAX_URL_LEN = 256;
export const PAD_ID = 0;
export const UNK_ID = 1;
export const NON_ASCII_ID = 97;
export const NUM_STRUCTURAL_FEATURES = 32;

export const URL_CLASSES = [
  'benign',
  'phishing_credential',
  'malware_delivery',
  'suspicious_redirect',
] as const;

export type UrlClass = (typeof URL_CLASSES)[number];

const HIGH_RISK_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'buzz', 'click', 'link',
  'work', 'club', 'icu', 'vip', 'shop', 'cfd', 'sbs', 'cyou', 'rest',
  'monster', 'loan', 'win', 'bid', 'xin',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 'tiny.cc', 'lnkd.in',
  's.id', 'v.gd',
]);

const EXECUTABLE_EXTS = [
  '.apk', '.apks', '.xapk', '.exe', '.msi', '.bat', '.cmd', '.ps1',
  '.sh', '.elf', '.dmg', '.pkg', '.scr', '.jar', '.vbs', '.hta',
];

const ARCHIVE_EXTS = ['.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.iso', '.img'];

const REDIRECT_PARAM_KEYS = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'next', 'url', 'target',
  'dest', 'destination', 'redir', 'return', 'return_to', 'returnto',
  'continue', 'goto', 'out', 'link', 'forward', 'u',
]);

const AUTH_TOKEN_PARAM_KEYS = new Set([
  'token', 'access_token', 'id_token', 'auth', 'code', 'otp', 'uid',
  'session', 'session_id', 'sig', 'signature', 'state', 'nonce', 'verify_token',
]);

const BRAND_KEYWORDS = [
  'paypal', 'google', 'apple', 'microsoft', 'amazon', 'netflix', 'whatsapp',
  'instagram', 'facebook', 'telegram', 'binance', 'coinbase', 'metamask',
  'sbi', 'hdfc', 'icici', 'axisbank', 'paytm', 'phonepe', 'gpay', 'chase',
  'wellsfargo', 'bankofamerica', 'citibank', 'fedex', 'dhl', 'usps', 'ups',
];

const LURE_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'kyc', 'update', 'secure',
  'security', 'account', 'suspend', 'suspended', 'urgent', 'confirm',
  'wallet', 'reward', 'cashback', 'bonus', 'claim', 'prize', 'password',
  'otp', 'invoice', 'billing', 'unlock',
];

export interface EncodedUrlFeatures {
  charIds: BigInt64Array;
  structural: Float32Array;
  signals: string[];
  etldPlusOne: string;
  normalizedUrl: string;
}

export function shannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  const len = Array.from(text).length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function encodeUrlChars(url: string): BigInt64Array {
  const ids = new BigInt64Array(MAX_URL_LEN); // zero-filled (PAD_ID = 0)
  const chars = Array.from(url);
  const limit = Math.min(chars.length, MAX_URL_LEN);
  for (let i = 0; i < limit; i++) {
    const code = chars[i].codePointAt(0) ?? 0;
    if (code >= 32 && code <= 126) {
      ids[i] = BigInt(code - 30);
    } else if (code > 126) {
      ids[i] = BigInt(NON_ASCII_ID);
    } else {
      ids[i] = BigInt(UNK_ID);
    }
  }
  return ids;
}

function detectMixedScript(host: string): boolean {
  const scripts = new Set<string>();
  for (const ch of host) {
    const cp = ch.codePointAt(0) ?? 0;
    if (!/\p{L}/u.test(ch)) continue;
    if (cp >= 0x0400 && cp <= 0x04ff) {
      scripts.add('CYRILLIC');
    } else if (cp >= 0x0370 && cp <= 0x03ff) {
      scripts.add('GREEK');
    } else if ((cp >= 0x0041 && cp <= 0x007a) || (cp >= 0x00c0 && cp <= 0x024f)) {
      scripts.add('LATIN');
    } else if (cp > 127) {
      scripts.add('OTHER');
    }
  }
  return scripts.size > 1 || scripts.has('CYRILLIC') || scripts.has('GREEK');
}

function isIpLiteral(host: string): boolean {
  if (!host) return false;
  const clean = host.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) {
    return clean.split('.').every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
  }
  return clean.includes(':');
}

function extractRawAuthorityParts(normUrl: string): {
  scheme: string;
  rawHost: string;
  port: number | null;
  hasUserinfo: boolean;
  path: string;
  query: string;
} {
  const schemeMatch = normUrl.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/);
  const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : 'http';
  const rest = schemeMatch ? schemeMatch[2] : normUrl;

  const cutIdx = rest.search(/[/?#]/);
  const authority = cutIdx === -1 ? rest : rest.slice(0, cutIdx);
  const tail = cutIdx === -1 ? '/' : rest.slice(cutIdx);

  const hashIdx = tail.indexOf('#');
  const withoutFrag = hashIdx === -1 ? tail : tail.slice(0, hashIdx);
  const qIdx = withoutFrag.indexOf('?');
  const path = qIdx === -1 ? (withoutFrag || '/') : (withoutFrag.slice(0, qIdx) || '/');
  const query = qIdx === -1 ? '' : withoutFrag.slice(qIdx + 1);

  const atIdx = authority.lastIndexOf('@');
  const hasUserinfo = atIdx !== -1;
  const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);

  let rawHost = hostPort;
  let port: number | null = null;
  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    if (closeIdx !== -1) {
      rawHost = hostPort.slice(0, closeIdx + 1);
      const portPart = hostPort.slice(closeIdx + 1);
      if (portPart.startsWith(':') && /^\d+$/.test(portPart.slice(1))) {
        port = Number(portPart.slice(1));
      }
    }
  } else {
    const colonIdx = hostPort.lastIndexOf(':');
    if (colonIdx !== -1 && /^\d+$/.test(hostPort.slice(colonIdx + 1))) {
      rawHost = hostPort.slice(0, colonIdx);
      port = Number(hostPort.slice(colonIdx + 1));
    }
  }

  rawHost = rawHost.toLowerCase().replace(/\.+$/, '');
  return { scheme, rawHost, port, hasUserinfo, path, query };
}

export function extractUrlFeatures(rawUrl: string): EncodedUrlFeatures {
  const trimmed = rawUrl.trim();
  const normUrl = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
  const { scheme, rawHost: host, port, hasUserinfo, path, query } = extractRawAuthorityParts(normUrl);

  const ipHost = isIpLiteral(host);
  const tldInfo = host && !ipHost ? parseTld(host, { allowPrivateDomains: false }) : null;
  const etldPlusOne = tldInfo?.domain || host;
  const suffix = (tldInfo?.publicSuffix || '').toLowerCase();
  const tld = suffix ? suffix.split('.').pop() || '' : '';
  const subdomainCount = tldInfo?.subdomain
    ? tldInfo.subdomain.split('.').filter(Boolean).length
    : 0;

  const urlChars = Array.from(normUrl);
  const hostChars = Array.from(host);
  const urlLen = urlChars.length;
  const hostLen = hostChars.length;
  const pathLen = Array.from(path).length;
  const queryLen = Array.from(query).length;

  const pathSegments = path.split('/').filter(Boolean);
  const queryPairs: Array<[string, string]> = [];
  if (query) {
    for (const part of query.split('&')) {
      if (!part) continue;
      const eqIdx = part.indexOf('=');
      if (eqIdx === -1) {
        queryPairs.push([part, '']);
      } else {
        queryPairs.push([part.slice(0, eqIdx), part.slice(eqIdx + 1)]);
      }
    }
  }

  let digits = 0;
  let alphas = 0;
  let specials = 0;
  for (const ch of urlChars) {
    if (/^\d$/.test(ch)) digits++;
    if (/^\p{L}$/u.test(ch)) alphas++;
    if (!/^[\p{L}\d]$/u.test(ch)) specials++;
  }

  let hostDigits = 0;
  let hostHyphens = 0;
  for (const ch of hostChars) {
    if (/^\d$/.test(ch)) hostDigits++;
    if (ch === '-') hostHyphens++;
  }

  const denomUrl = Math.max(urlLen, 1);
  const denomHost = Math.max(hostLen, 1);

  const isHttps = scheme === 'https' ? 1.0 : 0.0;
  const hasIpHost = ipHost ? 1.0 : 0.0;
  const hasNonStdPort =
    port !== null && !((scheme === 'http' && port === 80) || (scheme === 'https' && port === 443))
      ? 1.0
      : 0.0;
  const hasAtSymbol = normUrl.includes('@') ? 1.0 : 0.0;
  const hasUserinfoF = hasUserinfo ? 1.0 : 0.0;
  const hasPunycode = host.includes('xn--') ? 1.0 : 0.0;
  const hasNonAsciiHost = hostChars.some((c) => (c.codePointAt(0) ?? 0) > 127) ? 1.0 : 0.0;
  const hasMixedScript = detectMixedScript(host) ? 1.0 : 0.0;
  const isHighRiskTld = HIGH_RISK_TLDS.has(tld) ? 1.0 : 0.0;
  const isShortener = URL_SHORTENERS.has(etldPlusOne) ? 1.0 : 0.0;

  const lowerPath = path.toLowerCase();
  const lowerUrl = normUrl.toLowerCase();
  const hasExecExt = EXECUTABLE_EXTS.some((e) => lowerPath.endsWith(e) || lowerUrl.includes(`${e}?`))
    ? 1.0
    : 0.0;
  const hasArchExt = ARCHIVE_EXTS.some((e) => lowerPath.endsWith(e) || lowerUrl.includes(`${e}?`))
    ? 1.0
    : 0.0;

  let hasRedirectParam = 0.0;
  let hasAuthParam = 0.0;
  for (const [k, v] of queryPairs) {
    const kl = k.toLowerCase();
    const vl = decodeSafe(v).toLowerCase();
    if (
      REDIRECT_PARAM_KEYS.has(kl) ||
      vl.startsWith('http://') ||
      vl.startsWith('https://') ||
      vl.startsWith('//') ||
      vl.startsWith('intent://')
    ) {
      hasRedirectParam = 1.0;
    }
    if (AUTH_TOKEN_PARAM_KEYS.has(kl)) {
      hasAuthParam = 1.0;
    }
  }

  const matchedBrands = BRAND_KEYWORDS.filter((b) => foldConfusables(lowerUrl).includes(b));
  const hasBrand = matchedBrands.length > 0 ? 1.0 : 0.0;
  const etldRoot = (tldInfo?.domainWithoutSuffix || host).toLowerCase();
  const brandNotEtld =
    matchedBrands.length > 0 &&
    (hasNonAsciiHost > 0 || hasPunycode > 0 || !matchedBrands.some((b) => b === etldRoot))
      ? 1.0
      : 0.0;

  const hasLure = LURE_KEYWORDS.some((kw) => lowerUrl.includes(kw)) ? 1.0 : 0.0;
  const hasDoubleSlashPath = path.includes('//') ? 1.0 : 0.0;

  const structural = new Float32Array([
    Math.min(urlLen / 256.0, 2.0),
    Math.min(hostLen / 64.0, 2.0),
    Math.min(pathLen / 128.0, 2.0),
    Math.min(queryLen / 128.0, 2.0),
    Math.min(subdomainCount / 5.0, 2.0),
    Math.min(pathSegments.length / 8.0, 2.0),
    Math.min(queryPairs.length / 10.0, 2.0),
    digits / denomUrl,
    alphas / denomUrl,
    specials / denomUrl,
    hostDigits / denomHost,
    hostHyphens / denomHost,
    Math.min(shannonEntropy(normUrl) / 6.0, 1.5),
    Math.min(shannonEntropy(host) / 5.0, 1.5),
    isHttps,
    hasIpHost,
    hasNonStdPort,
    hasAtSymbol,
    hasUserinfoF,
    hasPunycode,
    hasNonAsciiHost,
    hasMixedScript,
    isHighRiskTld,
    isShortener,
    hasExecExt,
    hasArchExt,
    hasRedirectParam,
    hasAuthParam,
    hasBrand,
    hasLure,
    brandNotEtld,
    hasDoubleSlashPath,
  ]);

  const signals: string[] = [];
  if (hasMixedScript || hasPunycode || hasNonAsciiHost) {
    signals.push('IDN/homograph or punycode domain encoding');
  }
  if (hasIpHost) signals.push('Raw IP address used as hostname');
  if (hasUserinfoF || hasAtSymbol) signals.push('Userinfo/@ obfuscation in URL authority');
  if (brandNotEtld) {
    signals.push(`Brand keyword (${matchedBrands[0]}) outside registered domain (${etldPlusOne})`);
  }
  if (isHighRiskTld) signals.push(`High-abuse TLD (.${tld})`);
  if (isShortener) signals.push(`URL shortener domain (${etldPlusOne})`);
  if (hasExecExt) signals.push('Direct executable/APK payload path');
  if (hasArchExt) signals.push('Archive payload path');
  if (hasRedirectParam) signals.push('Open-redirect query parameter present');
  if (hasAuthParam) signals.push('Sensitive auth/session token parameter present');
  if (subdomainCount >= 3) signals.push(`Deep subdomain nesting (${subdomainCount} levels)`);
  if (hasLure && signals.length === 0) signals.push('Credential/action lure keywords in URL');

  return {
    charIds: encodeUrlChars(normUrl),
    structural,
    signals,
    etldPlusOne,
    normalizedUrl: normUrl,
  };
}

const CONFUSABLE_MAP: Record<string, string> = {
  '\u0430': 'a',
  '\u0435': 'e',
  '\u043e': 'o',
  '\u0440': 'p',
  '\u0441': 'c',
  '\u0456': 'i',
  '\u0445': 'x',
  '\u0443': 'y',
  '\u0455': 's',
  '\u0458': 'j',
  '\u03b1': 'a',
  '\u03bf': 'o',
  '\u03c1': 'p',
  '\u03b5': 'e',
  '\u03ba': 'k',
};

function foldConfusables(text: string): string {
  return text.replace(/[\u0430\u0435\u043e\u0440\u0441\u0456\u0445\u0443\u0455\u0458\u03b1\u03bf\u03c1\u03b5\u03ba]/g, (ch) => CONFUSABLE_MAP[ch] ?? ch);
}

function decodeSafe(val: string): string {
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}
