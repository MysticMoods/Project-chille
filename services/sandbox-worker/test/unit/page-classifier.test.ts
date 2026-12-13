import assert from 'node:assert';
import test from 'node:test';
import { PageIntentClassifier } from '../../src/ml/page-classifier.js';
import {
  extractDomStructuralFeatures,
  formatPageText,
  NUM_DOM_FEATURES,
  STAGE2_MAX_SEQ_LEN,
  WordPieceTokenizer,
} from '../../src/ml/page-features.js';

test('PageFeatures - extracts 18 DOM structural features and detects passwordless KYC phishing', () => {
  const phishSnap = {
    url: 'https://sbi-kyc-portal99.xyz/verify',
    title: 'SBI Account Suspended - Update KYC Now',
    headings: ['Immediate Action Required'],
    visibleText: 'Enter your mobile number, PAN card, and OTP immediately to restore access.',
    ctaTexts: ['Verify & Restore Access'],
    formActions: ['https://drop-collect.icu/steal.php'],
    inputTypes: ['tel', 'text', 'text'],
    inputNames: ['mobile', 'pan_card', 'otp_code'],
    hiddenIframeCount: 1,
    redirectDepth: 2,
  };
  const vec = extractDomStructuralFeatures(phishSnap);
  assert.strictEqual(vec.length, NUM_DOM_FEATURES);
  assert.strictEqual(vec[1], 1.0, 'has_otp_or_pin_input');
  assert.strictEqual(vec[3], 1.0, 'external_form_action');
  assert.strictEqual(vec[12], 1.0, 'brand_domain_mismatch');
  assert.strictEqual(vec[15], 1.0, 'is_high_risk_tld');

  const formatted = formatPageText(phishSnap);
  assert.ok(formatted.includes('TITLE: SBI Account Suspended'));
  assert.ok(formatted.includes('FORMS:'));
});

test('WordPieceTokenizer - produces fixed-length CLS/SEP padded tensors', () => {
  const vocab = '[PAD]\n[UNK]\n[CLS]\n[SEP]\nhello\nworld\n##s\n';
  const tok = new WordPieceTokenizer(vocab);
  const { inputIds, attentionMask } = tok.encode('Hello worlds!', STAGE2_MAX_SEQ_LEN);
  assert.strictEqual(inputIds.length, STAGE2_MAX_SEQ_LEN);
  assert.strictEqual(attentionMask.length, STAGE2_MAX_SEQ_LEN);
  assert.strictEqual(inputIds[0], 2n); // [CLS]
  assert.strictEqual(attentionMask[0], 1n);
  assert.strictEqual(attentionMask[STAGE2_MAX_SEQ_LEN - 1], 0n);
});

test('PageIntentClassifier - returns null if missing and runs INT8 ONNX inference when present', async () => {
  const missing = new PageIntentClassifier('/tmp/missing-page-model.onnx', '/tmp/missing-vocab.txt');
  assert.strictEqual(missing.isAvailable(), false);
  assert.strictEqual(
    await missing.classify({
      url: 'https://example.com',
      title: 'Example',
      headings: [],
      visibleText: 'Hello world',
      ctaTexts: [],
      formActions: [],
      inputTypes: [],
      inputNames: [],
      hiddenIframeCount: 0,
      redirectDepth: 0,
    }),
    null
  );

  const clf = PageIntentClassifier.getInstance();
  if (!clf.isAvailable()) {
    return;
  }

  const benignRes = await clf.classify({
    url: 'https://accounts.google.com/signin/v2',
    title: 'Sign in - Google Accounts',
    headings: ['Sign in'],
    visibleText: 'Use your Google Account. Copyright Google LLC.',
    ctaTexts: ['Next', 'Create account'],
    formActions: ['/signin/v2/challenge'],
    inputTypes: ['email', 'password'],
    inputNames: ['identifier', 'Passwd'],
    hiddenIframeCount: 0,
    redirectDepth: 0,
  });
  assert.ok(benignRes);
  assert.strictEqual(benignRes.predicted_class, 'benign_content');

  const kycRes = await clf.classify({
    url: 'https://sbi-kyc-portal99.xyz/verify',
    title: 'SBI Account Suspended - Update KYC Now',
    headings: ['Immediate Action Required'],
    visibleText: 'Your SBI bank account will be blocked within 24 hours. Enter your mobile number, PAN card, and OTP.',
    ctaTexts: ['Verify & Restore Access'],
    formActions: ['https://drop-collect.icu/steal.php'],
    inputTypes: ['tel', 'text', 'text'],
    inputNames: ['mobile', 'pan_card', 'otp_code'],
    hiddenIframeCount: 1,
    redirectDepth: 2,
  });
  assert.ok(kycRes);
  assert.notStrictEqual(kycRes.predicted_class, 'benign_content');
  assert.ok(kycRes.threat_probability >= 0.75, `Expected threat_probability >= 0.75, got ${kycRes.threat_probability}`);

  const apkRes = await clf.classify({
    url: 'https://android-patch-verify.top/dl',
    title: 'Critical Security Update Required',
    headings: ['Device Infected'],
    visibleText: 'Download Urgent_Security_Fix.apk immediately and enable Install from Unknown Sources.',
    ctaTexts: ['Download Security Patch APK'],
    formActions: [],
    inputTypes: [],
    inputNames: [],
    hiddenIframeCount: 1,
    redirectDepth: 1,
  });
  assert.ok(apkRes);
  assert.strictEqual(apkRes.predicted_class, 'malware_apk_lure');
});
