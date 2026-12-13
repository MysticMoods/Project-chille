'use strict';

const express = require('express');
const telemetry = require('../telemetry');

const router = express.Router();

/**
 * GET /api/telemetry
 * Retrieve recorded telemetry events with optional filters.
 */
router.get('/', (req, res) => {
  const { type, limit = 100, offset = 0 } = req.query;
  const result = telemetry.getAll({
    type,
    limit: parseInt(limit, 10),
    offset: parseInt(offset, 10)
  });

  res.json({
    status: 'ok',
    total_events: result.total,
    returned_events: result.events.length,
    limit: result.limit,
    offset: result.offset,
    counters: telemetry.counters,
    events: result.events
  });
});

/**
 * GET /api/telemetry/stats
 * Aggregated counters and event type breakdown.
 */
router.get('/stats', (req, res) => {
  res.json({
    status: 'ok',
    stats: telemetry.getStats()
  });
});

/**
 * POST /api/telemetry/event
 * Ingest external verification or QA assertion events.
 */
router.post('/event', (req, res) => {
  const { type = 'CUSTOM_ASSERTION', details = {} } = req.body || {};
  const event = telemetry.record(type, details, req);
  res.status(201).json({
    status: 'recorded',
    event
  });
});

/**
 * DELETE /api/telemetry
 * POST /api/telemetry/reset
 * Clear the in-memory telemetry buffer.
 */
const clearHandler = (req, res) => {
  const result = telemetry.clear();
  res.json({
    status: 'ok',
    message: 'Telemetry journal cleared',
    result
  });
};

router.delete('/', clearHandler);
router.post('/reset', clearHandler);

/**
 * POST /api/telemetry/harvest
 * Simulated credential harvesting endpoint for Scenario 2 Hop 5 phishing form.
 */
router.post('/harvest', (req, res) => {
  const { username, password, otp } = req.body || {};
  telemetry.record('CREDENTIALS_HARVESTED', {
    has_username: Boolean(username),
    has_password: Boolean(password),
    has_otp: Boolean(otp),
    username_length: username ? username.length : 0,
    masked_username: username ? `${username[0]}***` : null
  }, req);

  res.status(200).send(`
    <!DOCTYPE html>
    <html>
    <head><title>Authentication Verification</title></head>
    <body style="font-family:sans-serif; text-align:center; padding:50px;">
      <h2 style="color:#d9534f;">Session Expired</h2>
      <p>Your session has expired. Please close this window and re-login through your official banking portal.</p>
    </body>
    </html>
  `);
});

module.exports = router;
