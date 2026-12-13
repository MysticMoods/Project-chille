'use strict';

const crypto = require('crypto');

class TelemetryBus {
  constructor(maxEvents = 2000) {
    this.maxEvents = maxEvents;
    this.events = [];
    this.counters = {
      totalHits: 0,
      tripwiresBurned: 0,
      downloadsTriggered: 0,
      crashesTriggered: 0,
      intentsLaunched: 0,
      redirectsFollowed: 0
    };
  }

  record(type, details = {}, req = null) {
    const timestamp = new Date().toISOString();
    const id = crypto.randomUUID();

    const event = {
      id,
      timestamp,
      type,
      details,
      request: req ? {
        method: req.method,
        path: req.path,
        url: req.originalUrl || req.url,
        query: req.query || {},
        headers: {
          host: req.headers['host'],
          'user-agent': req.headers['user-agent'],
          'cf-ipcountry': req.headers['cf-ipcountry'],
          'x-carrier-mccmnc': req.headers['x-carrier-mccmnc'],
          'x-forwarded-for': req.headers['x-forwarded-for'],
          cookie: req.headers['cookie']
        },
        ip: req.ip || req.connection?.remoteAddress
      } : null
    };

    // Update counters
    this.counters.totalHits++;
    if (type === 'TRIPWIRE_BURNED') {
      this.counters.tripwiresBurned++;
    } else if (type.includes('DOWNLOAD')) {
      this.counters.downloadsTriggered++;
    } else if (type.includes('CRASH')) {
      this.counters.crashesTriggered++;
    } else if (type.includes('INTENT')) {
      this.counters.intentsLaunched++;
    } else if (type.includes('REDIRECT')) {
      this.counters.redirectsFollowed++;
    }

    // Add to buffer
    this.events.unshift(event);
    if (this.events.length > this.maxEvents) {
      this.events.pop();
    }

    return event;
  }

  getAll({ type, limit = 100, offset = 0 } = {}) {
    let result = this.events;
    if (type) {
      result = result.filter(e => e.type === type);
    }
    return {
      total: result.length,
      limit: parseInt(limit, 10),
      offset: parseInt(offset, 10),
      events: result.slice(offset, offset + limit)
    };
  }

  count(type) {
    if (!type) return this.events.length;
    return this.events.filter(e => e.type === type).length;
  }

  getStats() {
    const typeDistribution = {};
    for (const e of this.events) {
      typeDistribution[e.type] = (typeDistribution[e.type] || 0) + 1;
    }

    return {
      total_events: this.events.length,
      counters: this.counters,
      event_type_distribution: typeDistribution,
      last_event: this.events[0] || null
    };
  }

  clear() {
    this.events = [];
    this.counters = {
      totalHits: 0,
      tripwiresBurned: 0,
      downloadsTriggered: 0,
      crashesTriggered: 0,
      intentsLaunched: 0,
      redirectsFollowed: 0
    };
    return { cleared: true };
  }
}

// Global singleton instance
const telemetryBus = new TelemetryBus();

module.exports = telemetryBus;
