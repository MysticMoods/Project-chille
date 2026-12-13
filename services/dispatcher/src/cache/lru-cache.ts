import { DetonationVerdict } from '../types/index.js';

interface CacheEntry {
  verdict: DetonationVerdict;
  expiresAt: number;
}

export class LruCache {
  private capacity: number;
  private defaultTtlMs: number;
  private map: Map<string, CacheEntry> = new Map();

  public hits: number = 0;
  public misses: number = 0;
  public evictions: number = 0;

  /**
   * @param capacity Maximum number of entries before LRU eviction
   * @param defaultTtlMs Default expiration time in milliseconds (default: 4 hours)
   */
  constructor(capacity: number = 50000, defaultTtlMs: number = 4 * 60 * 60 * 1000) {
    if (capacity <= 0) throw new Error('Capacity must be > 0');
    this.capacity = capacity;
    this.defaultTtlMs = defaultTtlMs;
  }

  /**
   * Retrieves a verdict from cache if present and not expired.
   */
  public get(key: string): DetonationVerdict | null {
    const entry = this.map.get(key);
    if (!entry) {
      this.misses++;
      return null;
    }

    // Check expiration
    if (Date.now() > entry.expiresAt) {
      this.map.delete(key);
      this.misses++;
      return null;
    }

    // Refresh LRU position (delete and re-insert)
    this.map.delete(key);
    this.map.set(key, entry);

    this.hits++;
    // Return clone with cached: true
    return {
      ...entry.verdict,
      cached: true,
    };
  }

  /**
   * Inserts or updates a verdict in cache.
   */
  public set(key: string, verdict: DetonationVerdict, ttlMs?: number): void {
    const ttl = ttlMs !== undefined ? ttlMs : this.calculateTtl(verdict);
    const expiresAt = Date.now() + ttl;

    // If key exists, delete it so re-insertion places it at the end
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.capacity) {
      // Evict oldest (first key in map iterator)
      const oldestKey = this.map.keys().next().value;
      if (oldestKey !== undefined) {
        this.map.delete(oldestKey);
        this.evictions++;
      }
    }

    this.map.set(key, { verdict, expiresAt });
  }

  /**
   * Check existence without refreshing LRU order or counting hits.
   */
  public has(key: string): boolean {
    const entry = this.map.get(key);
    if (!entry) return false;
    if (Date.now() > entry.expiresAt) {
      this.map.delete(key);
      return false;
    }
    return true;
  }

  public delete(key: string): boolean {
    return this.map.delete(key);
  }

  public clear(): void {
    this.map.clear();
    this.hits = 0;
    this.misses = 0;
    this.evictions = 0;
  }

  public get size(): number {
    return this.map.size;
  }

  /**
   * Adaptive TTL based on verdict severity:
   * - Critical Malicious: 48 hours (persist threat block)
   * - Malicious: 24 hours
   * - Suspicious: 6 hours
   * - Safe: 2 hours (allow periodic re-inspection in case domain gets compromised)
   */
  private calculateTtl(verdict: DetonationVerdict): number {
    switch (verdict.verdict) {
      case 'CRITICAL_MALICIOUS':
        return 48 * 60 * 60 * 1000;
      case 'MALICIOUS':
        return 24 * 60 * 60 * 1000;
      case 'SUSPICIOUS':
        return 6 * 60 * 60 * 1000;
      case 'SAFE':
        return 2 * 60 * 60 * 1000;
      default:
        return this.defaultTtlMs;
    }
  }
}
