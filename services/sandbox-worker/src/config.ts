import path from 'path';

export const CONFIG = {
  port: parseInt(process.env.PORT || '8000', 10),
  host: process.env.HOST || '0.0.0.0',

  // Binary and script paths
  chromePath: process.env.CHROME_PATH || process.env.PUPPETEER_EXECUTABLE_PATH,
  threatAnalyzerPath: process.env.THREAT_ANALYZER_PATH || path.resolve('/mnt/Projects/Project-chille/services/threat-analyzer/analyze.py'),
  downloadBasePath: process.env.DOWNLOAD_PATH || '/tmp/chille/downloads',

  // Detonation Timings (ms)
  phase1GraceMs: parseInt(process.env.PHASE1_GRACE_MS || '2000', 10), // Real-world hydration window
  phase2WarpMs: parseInt(process.env.PHASE2_WARP_MS || '60000', 10),  // Virtual time fast-forward amount
  defaultTimeoutMs: parseInt(process.env.DETONATION_TIMEOUT_MS || '8000', 10), // Maximum real wall-clock run time
  nodeBRetestTimeoutMs: parseInt(process.env.NODE_B_TIMEOUT_MS || '6000', 10),

  // Mobile Device Profile (Google Pixel 8)
  mobileProfile: {
    userAgent: process.env.CHILLE_USER_AGENT || 'Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/UD1A.231105.004) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.179 Mobile Safari/537.36',
    viewport: {
      width: 412,
      height: 915,
      deviceScaleFactor: 2.625,
      isMobile: true,
      hasTouch: true,
    },
    platform: 'Linux armv8l',
    hardwareConcurrency: 8,
    deviceMemory: 8,
    maxTouchPoints: 5,
  },

  // High-Risk TLDs often abused in phishing/malware distribution
  highRiskTlds: [
    '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.ru',
    '.cc', '.buzz', '.work', '.click', '.fit', '.link', '.pw',
    '.su', '.cn', '.rest', '.quest', '.stream', '.live'
  ],

  // Intent Package Whitelists by Origin Domain
  authorizedIntentMappings: [
    { origin: 'youtube.com', packages: ['com.google.android.youtube'] },
    { origin: 'youtu.be', packages: ['com.google.android.youtube'] },
    { origin: 'google.com', packages: ['com.google.android.apps.', 'com.google.android.googlequicksearchbox'] },
    { origin: 'maps.google.com', packages: ['com.google.android.apps.maps'] },
    { origin: 'whatsapp.com', packages: ['com.whatsapp'] },
    { origin: 'wa.me', packages: ['com.whatsapp'] },
    { origin: 'telegram.org', packages: ['org.telegram.messenger'] },
    { origin: 't.me', packages: ['org.telegram.messenger'] },
    { origin: 'twitter.com', packages: ['com.twitter.android'] },
    { origin: 'x.com', packages: ['com.twitter.android'] },
    { origin: 'instagram.com', packages: ['com.instagram.android'] },
    { origin: 'facebook.com', packages: ['com.facebook.katana'] },
    { origin: 'linkedin.com', packages: ['com.linkedin.android'] },
    { origin: 'spotify.com', packages: ['com.spotify.music'] },
    { origin: 'netflix.com', packages: ['com.netflix.mediaclient'] }
  ],

  // High-Risk Target Packages that should never be invoked without strict origin authority
  sensitiveIntentPackages: [
    // Banking & Financial UPI apps
    'com.google.android.apps.nbu.paisa.user', // Google Pay
    'net.one97.paytm',                        // Paytm
    'com.phonepe.app',                        // PhonePe
    'in.org.npci.upiapp',                     // BHIM
    'com.sbi.lotusintouch',                   // YONO SBI
    'com.icicibank.mobile',                   // iMobile
    'com.hdfcbank.android',                   // HDFC MobileBanking
    'com.chase.sig.android',                  // Chase
    'com.bankofamerica.mobilebanking',        // BofA
    'com.wellsfargo.mobile',                  // Wells Fargo
    // Authenticator / OTP
    'com.google.android.apps.authenticator2', // Google Authenticator
    'com.google.android.apps.authenticator',
    'com.authy.authy',                        // Twilio Authy
    'com.azure.authenticator',                // Microsoft Authenticator
    // System Settings & Accessibility
    'com.android.settings',
    'com.android.packageinstaller',
    'com.google.android.packageinstaller'
  ],

  // Maximum browser instances to keep warm
  poolSize: parseInt(process.env.BROWSER_POOL_SIZE || '2', 10),
  maxDetonationsBeforeRecycle: 100,
  maxMemoryRssMb: 450,
};
