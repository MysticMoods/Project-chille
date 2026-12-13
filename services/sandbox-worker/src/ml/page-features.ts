import { parse as parseTld } from 'tldts';

export const STAGE2_MAX_SEQ_LEN = 192;
export const NUM_DOM_FEATURES = 18;

export const PAGE_CLASSES = [
  'benign_content',
  'credential_phishing',
  'malware_apk_lure',
  'financial_or_support_scam',
] as const;

export type PageIntentClass = (typeof PAGE_CLASSES)[number];

export interface PageDomSnapshot {
  url: string;
  finalUrl?: string;
  title: string;
  headings: string[];
  visibleText: string;
  ctaTexts: string[];
  formActions: string[];
  inputTypes: string[];
  inputNames: string[];
  hiddenIframeCount: number;
  redirectDepth: number;
}

const HIGH_RISK_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'buzz', 'click', 'link',
  'work', 'club', 'icu', 'vip', 'shop', 'cfd', 'sbs', 'cyou', 'rest',
  'monster', 'loan', 'win', 'bid', 'xin',
]);

const BRAND_KEYWORDS = [
  'paypal', 'google', 'apple', 'microsoft', 'amazon', 'netflix', 'whatsapp',
  'instagram', 'facebook', 'telegram', 'binance', 'coinbase', 'metamask',
  'sbi', 'hdfc', 'icici', 'axisbank', 'paytm', 'phonepe', 'gpay', 'chase',
  'wellsfargo', 'bankofamerica', 'citibank', 'fedex', 'dhl', 'usps', 'ups',
];

const OTP_HINTS = ['otp', 'pin', 'passcode', 'mfa', '2fa', 'cvv', 'mpin'];
const PAYMENT_HINTS = [
  'upi', 'card', 'cardnumber', 'iban', 'routing', 'account_number',
  'seed phrase', 'recovery phrase', 'mnemonic', 'private key', 'wallet',
];
const APK_LURE_HINTS = [
  '.apk', '.xapk', '.exe', 'install app', 'install update', 'download apk',
  'security patch', 'critical update', 'system update', 'enable unknown sources',
];
const URGENCY_HINTS = [
  'urgent', 'immediately', 'suspended', 'blocked', 'deactivated', 'locked',
  'expires today', 'within 24 hours', 'final warning', 'action required',
  'kyc expired', 'verify now',
];
const FINANCIAL_SCAM_HINTS = [
  'claim reward', 'cashback', 'won a prize', 'lottery', 'refund',
  'bonus', 'gift card', 'double your', 'airdrop', 'support helpline',
  'toll free', 'customer care', 'pay rs', 'upi://', 'intent://pay',
];
const CREDENTIAL_HINTS = [
  'sign in', 'log in', 'password', 'verify account', 'confirm identity',
  'update kyc', 'pan card', 'aadhaar', 'ssn', 'social security',
];

function cleanText(s: string, maxLen = 1400): string {
  return (s || '').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

function hostAndEtld(rawUrl: string): { scheme: string; host: string; etld: string; path: string } {
  const trimmed = (rawUrl || '').trim();
  const norm = trimmed && !trimmed.includes('://') ? `http://${trimmed}` : trimmed;
  try {
    const u = new URL(norm);
    const scheme = u.protocol.replace(':', '').toLowerCase() || 'http';
    const host = u.hostname.toLowerCase().replace(/\.+$/, '');
    const path = u.pathname || '/';
    if (!host) return { scheme, host: '', etld: '', path };
    const tldInfo = parseTld(host, { allowPrivateDomains: false });
    const etld = tldInfo.domain || host;
    return { scheme, host, etld, path };
  } catch {
    return { scheme: 'http', host: '', etld: '', path: '/' };
  }
}

function isIpLiteral(host: string): boolean {
  if (!host) return false;
  const clean = host.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) {
    return clean.split('.').every((o) => Number(o) >= 0 && Number(o) <= 255);
  }
  return clean.includes(':');
}

export function formatPageText(page: PageDomSnapshot): string {
  const targetUrl = page.finalUrl || page.url;
  const { host, path } = hostAndEtld(targetUrl);
  const headings = page.headings
    .slice(0, 6)
    .filter((h) => h.trim())
    .map((h) => cleanText(h, 120))
    .join(' ; ');
  const ctas = page.ctaTexts
    .slice(0, 8)
    .filter((c) => c.trim())
    .map((c) => cleanText(c, 80))
    .join(' ; ');
  const limit = Math.min(page.inputTypes.length, page.inputNames.length, 10);
  const inputPairs: string[] = [];
  for (let i = 0; i < limit; i++) {
    inputPairs.push(`${page.inputTypes[i]}:${page.inputNames[i]}`);
  }
  const inputs = inputPairs.join(' ').trim();
  const body = cleanText(page.visibleText, 1200);

  const segments = [`URL: ${host}${path.slice(0, 120)}`, `TITLE: ${cleanText(page.title, 180)}`];
  if (headings) segments.push(`HEADINGS: ${headings}`);
  if (ctas) segments.push(`CTAS: ${ctas}`);
  if (inputs) segments.push(`FORMS: ${inputs}`);
  if (body) segments.push(`TEXT: ${body}`);
  return segments.join(' | ');
}

export function extractDomStructuralFeatures(page: PageDomSnapshot): Float32Array {
  const targetUrl = page.finalUrl || page.url;
  const { scheme, host, etld } = hostAndEtld(targetUrl);

  const inputTypesLower = page.inputTypes.map((t) => t.toLowerCase());
  const inputMetaLower = [...page.inputNames, ...page.inputTypes].join(' ').toLowerCase();
  const fullTextLower = [
    page.title,
    page.headings.join(' '),
    page.ctaTexts.join(' '),
    page.visibleText,
    inputMetaLower,
  ]
    .join(' ')
    .toLowerCase();

  const hasPassword =
    inputTypesLower.includes('password') || inputMetaLower.includes('password') ? 1.0 : 0.0;
  const hasOtp = OTP_HINTS.some((h) => inputMetaLower.includes(h) || fullTextLower.includes(h))
    ? 1.0
    : 0.0;
  const hasPayment = PAYMENT_HINTS.some(
    (h) => inputMetaLower.includes(h) || fullTextLower.includes(h)
  )
    ? 1.0
    : 0.0;

  let externalForm = 0.0;
  for (const act of page.formActions) {
    const actS = (act || '').trim();
    if (/^(https?:|\/\/)/i.test(actS)) {
      const { etld: actEtld } = hostAndEtld(actS.startsWith('//') ? `https:${actS}` : actS);
      if (actEtld && etld && actEtld !== etld) {
        externalForm = 1.0;
        break;
      }
    }
  }

  const formCount = Math.max(page.formActions.length, page.inputTypes.length > 0 ? 1 : 0);
  const inputCount = page.inputTypes.length;

  const targetLower = targetUrl.toLowerCase();
  const hasApk = APK_LURE_HINTS.some((h) => fullTextLower.includes(h) || targetLower.includes(h))
    ? 1.0
    : 0.0;
  const hasUrgency = URGENCY_HINTS.some((h) => fullTextLower.includes(h)) ? 1.0 : 0.0;
  const hasFinScam = FINANCIAL_SCAM_HINTS.some((h) => fullTextLower.includes(h)) ? 1.0 : 0.0;
  const hasCredLure = CREDENTIAL_HINTS.some((h) => fullTextLower.includes(h)) ? 1.0 : 0.0;

  const etldRoot = etld ? etld.split('.')[0] : host;
  const titleAndHead = `${page.title} ${page.headings.slice(0, 3).join(' ')}`.toLowerCase();
  const brandMentions = BRAND_KEYWORDS.filter((b) => titleAndHead.includes(b));
  const brandMismatch =
    brandMentions.length > 0 &&
    !brandMentions.some((b) => etldRoot === b || etldRoot === `${b}bank` || etldRoot === `${b}accounts`)
      ? 1.0
      : 0.0;

  const tld = etld.includes('.') ? etld.split('.').pop() || '' : '';
  const hasCopyright =
    fullTextLower.includes('copyright') || fullTextLower.includes('©') ? 1.0 : 0.0;

  return new Float32Array([
    hasPassword,
    hasOtp,
    hasPayment,
    externalForm,
    Math.min(formCount / 5.0, 2.0),
    Math.min(inputCount / 12.0, 2.0),
    Math.min(page.hiddenIframeCount / 3.0, 2.0),
    Math.min(page.redirectDepth / 5.0, 2.0),
    hasApk,
    hasUrgency,
    hasFinScam,
    hasCredLure,
    brandMismatch,
    scheme === 'https' ? 1.0 : 0.0,
    isIpLiteral(host) ? 1.0 : 0.0,
    HIGH_RISK_TLDS.has(tld) ? 1.0 : 0.0,
    Math.min(page.visibleText.length / 1500.0, 2.0),
    hasCopyright,
  ]);
}

/**
 * Pure-TypeScript BERT uncased WordPiece tokenizer matching `vocab.txt` exported from HuggingFace.
 */
export class WordPieceTokenizer {
  private readonly vocab: Map<string, number>;
  private readonly clsId: number;
  private readonly sepId: number;
  private readonly unkId: number;

  constructor(vocabText: string) {
    this.vocab = new Map();
    const lines = vocabText.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const tok = lines[i].trim();
      if (tok) {
        this.vocab.set(tok, i);
      }
    }
    this.clsId = this.vocab.get('[CLS]') ?? 101;
    this.sepId = this.vocab.get('[SEP]') ?? 102;
    this.unkId = this.vocab.get('[UNK]') ?? 100;
  }

  public encode(text: string, maxLen = STAGE2_MAX_SEQ_LEN): {
    inputIds: BigInt64Array;
    attentionMask: BigInt64Array;
  } {
    const clean = text
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '');

    const basicTokens: string[] = [];
    let current = '';
    for (const ch of clean) {
      if (/\s/.test(ch)) {
        if (current) {
          basicTokens.push(current);
          current = '';
        }
      } else if (/[\p{P}\p{S}]/u.test(ch)) {
        if (current) {
          basicTokens.push(current);
          current = '';
        }
        basicTokens.push(ch);
      } else {
        current += ch;
      }
    }
    if (current) basicTokens.push(current);

    const wpIds: number[] = [this.clsId];
    const maxBodyTokens = maxLen - 2;

    for (const word of basicTokens) {
      if (wpIds.length - 1 >= maxBodyTokens) break;
      const chars = Array.from(word);
      if (chars.length > 100) {
        wpIds.push(this.unkId);
        continue;
      }
      let start = 0;
      let isBad = false;
      const subIds: number[] = [];
      while (start < chars.length) {
        let end = chars.length;
        let foundId: number | undefined;
        while (start < end) {
          const slice = (start > 0 ? '##' : '') + chars.slice(start, end).join('');
          const id = this.vocab.get(slice);
          if (id !== undefined) {
            foundId = id;
            break;
          }
          end--;
        }
        if (foundId === undefined) {
          isBad = true;
          break;
        }
        subIds.push(foundId);
        start = end;
      }
      if (isBad) {
        wpIds.push(this.unkId);
      } else {
        for (const id of subIds) {
          if (wpIds.length - 1 >= maxBodyTokens) break;
          wpIds.push(id);
        }
      }
    }

    wpIds.push(this.sepId);

    const inputIds = new BigInt64Array(maxLen);
    const attentionMask = new BigInt64Array(maxLen);
    const count = Math.min(wpIds.length, maxLen);
    for (let i = 0; i < count; i++) {
      inputIds[i] = BigInt(wpIds[i]);
      attentionMask[i] = 1n;
    }

    return { inputIds, attentionMask };
  }
}
