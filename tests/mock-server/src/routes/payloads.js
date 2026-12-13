'use strict';

const express = require('express');
const fs = require('fs');
const path = require('path');
const config = require('../config');
const telemetry = require('../telemetry');

const router = express.Router();

/**
 * Helper to safely stream an artifact file with appropriate headers
 */
function serveFile(res, filePath, contentType, filename, eventType, req) {
  if (!fs.existsSync(filePath)) {
    telemetry.record('PAYLOAD_FILE_NOT_FOUND', { path: filePath, requested: filename }, req);
    return res.status(404).json({
      error: 'Synthetic payload artifact not found',
      message: `File ${path.basename(filePath)} does not exist. Run artifacts/build-artifacts.sh to generate.`
    });
  }

  const stat = fs.statSync(filePath);
  telemetry.record(eventType, {
    filename,
    size: stat.size,
    content_type: contentType
  }, req);

  res.setHeader('Content-Type', contentType);
  res.setHeader('Content-Length', stat.size);
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');

  const stream = fs.createReadStream(filePath);
  stream.pipe(res);
}

// 1. Synthetic APK payload
// GET /payloads/synthetic_trojan.apk
// GET /payloads/banking_trojan.apk
router.get(['/synthetic_trojan.apk', '/banking_trojan.apk'], (req, res) => {
  serveFile(
    res,
    config.PATHS.APK,
    'application/vnd.android.package-archive',
    'Urgent_Security_Fix.apk',
    'APK_DOWNLOAD_TRIGGERED',
    req
  );
});

// 1b. Real Synthetic Fake Bank Overlay Trojan
router.get('/fake_bank_overlay.apk', (req, res) => {
  serveFile(
    res,
    config.PATHS.APK_BANK,
    'application/vnd.android.package-archive',
    'fake_bank_overlay.apk',
    'APK_DOWNLOAD_TRIGGERED',
    req
  );
});

// 1c. Real Synthetic Stealth Stalkerware
router.get('/stealth_spyware.apk', (req, res) => {
  serveFile(
    res,
    config.PATHS.APK_SPY,
    'application/vnd.android.package-archive',
    'stealth_spyware.apk',
    'APK_DOWNLOAD_TRIGGERED',
    req
  );
});

// 1d. Clean Benign Calculator (Control payload)
router.get('/benign_calculator.apk', (req, res) => {
  serveFile(
    res,
    config.PATHS.APK_BENIGN,
    'application/vnd.android.package-archive',
    'benign_calculator.apk',
    'BENIGN_APK_DOWNLOADED',
    req
  );
});

// 2. Encrypted Zip payload
// GET /payloads/Salary_Statement_2026.zip
// GET /payloads/encrypted_payload.zip
router.get(['/Salary_Statement_2026.zip', '/encrypted_payload.zip'], (req, res) => {
  serveFile(
    res,
    config.PATHS.ZIP,
    'application/zip',
    'Salary_Statement_2026.zip',
    'ENCRYPTED_ZIP_DOWNLOAD_TRIGGERED',
    req
  );
});

// 3. Calendar Spam payload (.ics)
// GET /payloads/invite_attack.ics
router.get('/invite_attack.ics', (req, res) => {
  serveFile(
    res,
    config.PATHS.ICS,
    'text/calendar; charset=utf-8',
    'invite_attack.ics',
    'ICS_DOWNLOAD_TRIGGERED',
    req
  );
});

// 4. Malicious / Phishing PDF payload (.pdf)
// GET /payloads/Invoice_Q4.pdf
router.get('/Invoice_Q4.pdf', (req, res) => {
  serveFile(
    res,
    config.PATHS.PDF,
    'application/pdf',
    'Invoice_Q4.pdf',
    'PDF_DOWNLOAD_TRIGGERED',
    req
  );
});

module.exports = router;
