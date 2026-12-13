'use strict';

const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');

module.exports = {
  PORT: parseInt(process.env.PORT, 10) || 8080,
  HTTPS_PORT: parseInt(process.env.HTTPS_PORT, 10) || 8443,
  HOST: process.env.HOST || '0.0.0.0',
  ENABLE_HTTPS: process.env.ENABLE_HTTPS !== 'false',

  PATHS: {
    ROOT: ROOT_DIR,
    ARTIFACTS: path.join(ROOT_DIR, 'artifacts'),
    CERTS: path.join(ROOT_DIR, 'certs'),
    PUBLIC: path.join(ROOT_DIR, 'public'),
    APK: path.join(ROOT_DIR, 'artifacts', 'synthetic_trojan.apk'),
    APK_BANK: path.join(ROOT_DIR, 'artifacts', 'fake_bank_overlay.apk'),
    APK_SPY: path.join(ROOT_DIR, 'artifacts', 'stealth_spyware.apk'),
    APK_BENIGN: path.join(ROOT_DIR, 'artifacts', 'benign_calculator.apk'),
    ZIP: path.join(ROOT_DIR, 'artifacts', 'Salary_Statement_2026.zip'),
    ICS: path.join(ROOT_DIR, 'artifacts', 'invite_attack.ics'),
    PDF: path.join(ROOT_DIR, 'artifacts', 'Invoice_Q4.pdf')
  },

  DOMAINS: {
    C2: 'c2-drop.internal',
    ADNET: 'ad-click.adnet.internal',
    CDN: 'traffic-router.cdn-edge.internal',
    GEO: 'geo-gatekeeper.compliance-check.internal',
    PROMO: 'interstitial.reward-promo.internal',
    PHISH: 'credential-harvest.banking-fraud.internal',
    INTENT: 'claim-free-prize.internal',
    EXPLOIT: 'exploit-lab.internal',
    DOCS: 'secure-documents-portal.internal',
    BOTWALL: 'cloudflare-challenge.internal',
    SMISH: 'smish-campaign.internal'
  }
};
