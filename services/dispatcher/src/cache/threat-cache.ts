import { BloomFilter } from './bloom-filter.js';
import { canonicalizeUrl, CanonicalResult } from './canonicalizer.js';
import { LruCache } from './lru-cache.js';
import { WhitelistManager } from './whitelist.js';
import { DetonationVerdict } from '../types/index.js';

export class ThreatCacheManager {
  private whitelist: WhitelistManager;
  private bloomFilter: BloomFilter;
  private lruCache: LruCache;

  constructor(
    whitelist?: WhitelistManager,
    bloomFilter?: BloomFilter,
    lruCache?: LruCache
  ) {
    this.whitelist = whitelist || new WhitelistManager();
    this.bloomFilter = bloomFilter || new BloomFilter(100000, 0.01);
    this.lruCache = lruCache || new LruCache(50000);
  }

  /**
   * Fast query path for a URL:
   * 1. Canonicalize URL.
   * 2. Check Whitelist (0ms).
   * 3. Check Bloom Filter -> If negative, definitely not in cache (0ms).
   * 4. If Bloom positive, check LRU Cache for full DetonationVerdict.
   * Returns:
   *  { hit: true, canonical, verdict, source: 'WHITELIST' | 'CACHE_HIT' }
   *  or
   *  { hit: false, canonical, verdict: null, source: null }
   */
  public query(rawUrl: string): {
    hit: boolean;
    canonical: CanonicalResult;
    verdict: DetonationVerdict | null;
    source: 'WHITELIST' | 'CACHE_HIT' | null;
  } {
    const canonical = canonicalizeUrl(rawUrl);

    // 1. Tier-1 Whitelist Check
    if (this.whitelist.isWhitelisted(canonical)) {
      const verdict = this.whitelist.createWhitelistedVerdict(canonical);
      return {
        hit: true,
        canonical,
        verdict,
        source: 'WHITELIST',
      };
    }

    // 2. Probabilistic Bloom Filter Check (avoids hash map lock contention)
    if (!this.bloomFilter.has(canonical.url_hash)) {
      return {
        hit: false,
        canonical,
        verdict: null,
        source: null,
      };
    }

    // 3. LRU Cache Lookup
    const cachedVerdict = this.lruCache.get(canonical.url_hash);
    if (cachedVerdict) {
      return {
        hit: true,
        canonical,
        verdict: cachedVerdict,
        source: 'CACHE_HIT',
      };
    }

    // Bloom false positive or expired from LRU
    return {
      hit: false,
      canonical,
      verdict: null,
      source: null,
    };
  }

  /**
   * Records a completed detonation verdict in the cache.
   * Immediately confers fleet-wide herd immunity: any mobile client querying this hash
   * gets an instant hit without re-detonating.
   */
  public recordVerdict(verdict: DetonationVerdict): void {
    this.bloomFilter.add(verdict.url_hash);
    this.lruCache.set(verdict.url_hash, verdict);
  }

  /**
   * Direct hash lookup (used by DNS Gatekeeper or verdict queries).
   */
  public getByHash(hash: string): DetonationVerdict | null {
    if (!this.bloomFilter.has(hash)) {
      return null;
    }
    return this.lruCache.get(hash);
  }

  public get stats() {
    return {
      whitelist_count: this.whitelist.count,
      bloom_filter_items: this.bloomFilter.count,
      cache_size: this.lruCache.size,
      cache_hits: this.lruCache.hits,
      cache_misses: this.lruCache.misses,
      cache_evictions: this.lruCache.evictions,
    };
  }

  public getWhitelistManager(): WhitelistManager {
    return this.whitelist;
  }

  public getBloomFilter(): BloomFilter {
    return this.bloomFilter;
  }

  public getLruCache(): LruCache {
    return this.lruCache;
  }
}
