import crypto from 'node:crypto';

/**
 * Mathematical Bloom Filter implementation for Project Chille.
 * Provides high-speed O(1) probabilistic set membership with bounded false positive rate.
 */
export class BloomFilter {
  private size: number; // m (in bits)
  private numHashes: number; // k
  private bitArray: Uint8Array;
  private itemCount: number = 0;

  /**
   * @param expectedItems Expected number of elements (n)
   * @param falsePositiveRate Acceptable false positive probability (p), e.g. 0.01 for 1%
   */
  constructor(expectedItems: number = 100000, falsePositiveRate: number = 0.01) {
    if (expectedItems <= 0) throw new Error('expectedItems must be > 0');
    if (falsePositiveRate <= 0 || falsePositiveRate >= 1) {
      throw new Error('falsePositiveRate must be between 0 and 1');
    }

    // m = - (n * ln(p)) / (ln(2)^2)
    this.size = Math.ceil(-1 * (expectedItems * Math.log(falsePositiveRate)) / Math.pow(Math.LN2, 2));
    // k = (m / n) * ln(2)
    this.numHashes = Math.max(1, Math.round((this.size / expectedItems) * Math.LN2));

    const numBytes = Math.ceil(this.size / 8);
    this.bitArray = new Uint8Array(numBytes);
  }

  /**
   * Inserts an item (e.g. URL hash) into the Bloom filter.
   */
  public add(item: string): void {
    const [h1, h2] = this.hash64(item);
    for (let i = 0; i < this.numHashes; i++) {
      // Kirsch-Mitzenmacher technique: (h1 + i * h2) % m
      const bitIndex = Math.abs(Number((BigInt(h1) + BigInt(i) * BigInt(h2)) % BigInt(this.size)));
      const byteIndex = Math.floor(bitIndex / 8);
      const bitOffset = bitIndex % 8;
      this.bitArray[byteIndex] |= 1 << bitOffset;
    }
    this.itemCount++;
  }

  /**
   * Tests whether an item might be in the set.
   * False negatives are impossible. False positives occur at rate <= p.
   */
  public has(item: string): boolean {
    const [h1, h2] = this.hash64(item);
    for (let i = 0; i < this.numHashes; i++) {
      const bitIndex = Math.abs(Number((BigInt(h1) + BigInt(i) * BigInt(h2)) % BigInt(this.size)));
      const byteIndex = Math.floor(bitIndex / 8);
      const bitOffset = bitIndex % 8;
      if ((this.bitArray[byteIndex] & (1 << bitOffset)) === 0) {
        return false;
      }
    }
    return true;
  }

  /**
   * Generates two 64-bit hash components from SHA-256 for double hashing.
   */
  private hash64(item: string): [bigint, bigint] {
    const hash = crypto.createHash('sha256').update(item).digest();
    const h1 = hash.readBigUInt64BE(0);
    const h2 = hash.readBigUInt64BE(8);
    return [h1, h2];
  }

  /**
   * Clears the filter.
   */
  public clear(): void {
    this.bitArray.fill(0);
    this.itemCount = 0;
  }

  public get count(): number {
    return this.itemCount;
  }

  public get bitSize(): number {
    return this.size;
  }

  public get hashCount(): number {
    return this.numHashes;
  }
}
