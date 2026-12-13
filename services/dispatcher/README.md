# Project Chille - Central Ingestion, Dispatcher & Threat Hash Cache

High-performance, event-driven central ingestion engine and fleet threat cache for Project Chille.

## Architectural Capabilities

1. **Sub-Millisecond Canonicalizer & Hasher (`src/cache/canonicalizer.ts`)**:
   - Strips advertising and click tracking tokens (`utm_*`, `fbclid`, `gclid`, etc.) while preserving operational query arguments.
   - Normalizes schemes, hostnames, removes default ports, and produces deterministic SHA-256 hashes.
2. **Two-Tier Whitelist (`src/cache/whitelist.ts`)**:
   - High-speed in-memory trie/set of verified global benign domains (`google.com`, `apple.com`, `wikipedia.org`, etc.) and wildcard subdomains.
   - Generates synthetic `SAFE` verdicts in `< 1ms`, completely bypassing sandbox detonation overhead.
3. **Probabilistic Bloom Filter & LRU Cache (`src/cache/threat-cache.ts`)**:
   - Mathematical Bloom filter ($n=100,000, p=0.01$) using Kirsch-Mitzenmacher double hashing for $O(1)$ set membership tests.
   - Dual-tier LRU cache with adaptive TTL (up to 48 hours for critical malware, 2 hours for benign links).
   - **Fleet-Wide Herd Immunity**: When an SBC worker flags a link, its hash is instantly committed to the Bloom filter and LRU cache. All subsequent queries across the fleet return in $0\text{ ms}$.
4. **SBC Worker Pool & Load Balancer (`src/pool/worker-pool.ts`)**:
   - Manages bare-metal ARM64 SBC detonation nodes with physical MAC validation.
   - Least-connections scheduling with round-robin tie-breaking.
   - Real-time heartbeat probes and automatic fault degradation.
5. **Mobile Scout & Gatekeeper Integration (`src/routes/inspect.ts`)**:
   - Implements the 1,500ms DNS hold-window race: returns instant verdict if available, or returns HTTP 202 `PENDING` if detonation exceeds hold budget while continuing analysis asynchronously in the background.

## API Specification

* `POST /api/v1/inspect` - Ingests link from Scout (`notification`, `clipboard`, `manual`). Returns verdict or 202 pending.
* `GET /api/v1/verdict/:hash` - Instant 0ms query by SHA-256 URL hash.
* `GET /api/v1/workers` - Lists status, MACs, active jobs, and latencies of connected SBC workers.
* `POST /api/v1/workers/register` - SBC worker registration endpoint.
* `GET /api/v1/stats` - Telemetry metrics (cache hit rate, bloom filter items, uptime).
* `GET /healthz` - Health check endpoint.
