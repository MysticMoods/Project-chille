import { CDPSession } from 'puppeteer-core';
import { RedirectChain, RedirectHop, RedirectType } from '../types/index.js';
import { analyzeEtld, isCrossEtldHop } from '../utils/etld.js';
import { logger } from '../utils/logger.js';

export class RedirectTracker {
  private hops: RedirectHop[] = [];
  private currentUrl: string = '';
  private initialUrl: string = '';
  private lastDocumentUrl: string = '';

  constructor(private jobId: string) {}

  public async attach(cdp: CDPSession, startUrl: string): Promise<void> {
    this.initialUrl = startUrl;
    this.currentUrl = startUrl;
    this.lastDocumentUrl = startUrl;

    await cdp.send('Network.enable', {
      maxTotalBufferSize: 50000000,
    });

    cdp.on('Network.requestWillBeSent', (evt: {
      requestId: string;
      request: { url: string; method: string; headers?: Record<string, string> };
      redirectResponse?: { url: string; status: number; headers?: Record<string, string> };
      initiator?: { type: string; url?: string };
      type?: string;
      documentURL?: string;
    }) => {
      // 1. HTTP 3xx Redirect detection
      if (evt.redirectResponse) {
        const fromUrl = evt.redirectResponse.url;
        const toUrl = evt.request.url;
        const status = evt.redirectResponse.status;
        const fromEtld = analyzeEtld(fromUrl);
        const toEtld = analyzeEtld(toUrl);
        const isCross = isCrossEtldHop(fromUrl, toUrl);

        const hop: RedirectHop = {
          hop_number: this.hops.length + 1,
          from_url: fromUrl,
          to_url: toUrl,
          status_code: status,
          redirect_type: 'http_3xx',
          timestamp: Date.now(),
          headers: evt.redirectResponse.headers,
          from_etld_plus_one: fromEtld.domain || undefined,
          to_etld_plus_one: toEtld.domain || undefined,
          is_cross_etld: isCross,
        };

        this.hops.push(hop);
        this.currentUrl = toUrl;
        logger.detonate(
          this.jobId,
          `[REDIRECT: HTTP ${status}] Hop ${hop.hop_number}: ${fromUrl} -> ${toUrl} (Cross-TLD: ${isCross})`
        );
        return;
      }

      // 2. Client-side navigation / Meta refresh / Script location
      const isDocument = evt.type === 'Document' || (evt.documentURL && evt.documentURL === evt.request.url);
      if (isDocument && this.lastDocumentUrl && evt.request.url !== this.lastDocumentUrl) {
        const initiatorType = evt.initiator?.type;
        let redirectType: RedirectType = 'http_3xx';

        if (initiatorType === 'parser') {
          redirectType = 'meta_refresh';
        } else if (initiatorType === 'script') {
          redirectType = 'js_location';
        } else {
          redirectType = 'http_3xx';
        }

        const fromUrl = this.lastDocumentUrl;
        const toUrl = evt.request.url;
        const fromEtld = analyzeEtld(fromUrl);
        const toEtld = analyzeEtld(toUrl);
        const isCross = isCrossEtldHop(fromUrl, toUrl);

        const hop: RedirectHop = {
          hop_number: this.hops.length + 1,
          from_url: fromUrl,
          to_url: toUrl,
          redirect_type: redirectType,
          timestamp: Date.now(),
          from_etld_plus_one: fromEtld.domain || undefined,
          to_etld_plus_one: toEtld.domain || undefined,
          is_cross_etld: isCross,
        };

        this.hops.push(hop);
        this.currentUrl = toUrl;
        this.lastDocumentUrl = toUrl;
        logger.detonate(
          this.jobId,
          `[REDIRECT: ${redirectType.toUpperCase()}] Hop ${hop.hop_number}: ${fromUrl} -> ${toUrl}`
        );
      } else if (isDocument) {
        this.lastDocumentUrl = evt.request.url;
      }
    });
  }

  public registerClientRedirect(fromUrl: string, toUrl: string, type: 'js_location' | 'meta_refresh'): void {
    if (fromUrl === toUrl) return;

    const fromEtld = analyzeEtld(fromUrl);
    const toEtld = analyzeEtld(toUrl);
    const isCross = isCrossEtldHop(fromUrl, toUrl);

    const hop: RedirectHop = {
      hop_number: this.hops.length + 1,
      from_url: fromUrl,
      to_url: toUrl,
      redirect_type: type,
      timestamp: Date.now(),
      from_etld_plus_one: fromEtld.domain || undefined,
      to_etld_plus_one: toEtld.domain || undefined,
      is_cross_etld: isCross,
    };

    this.hops.push(hop);
    this.currentUrl = toUrl;
    logger.detonate(
      this.jobId,
      `[REDIRECT: ${type.toUpperCase()}] Hop ${hop.hop_number}: ${fromUrl} -> ${toUrl}`
    );
  }

  public getFinalUrl(): string {
    return this.currentUrl || this.initialUrl;
  }

  public getHops(): RedirectHop[] {
    return this.hops;
  }

  public getSummary(): RedirectChain {
    let crossTldHops = 0;
    let highRiskTldDetected = false;
    const details: string[] = [];

    for (const hop of this.hops) {
      if (hop.is_cross_etld) {
        crossTldHops++;
      }
      const toAnalysis = analyzeEtld(hop.to_url);
      if (toAnalysis.isHighRiskTld) {
        highRiskTldDetected = true;
        details.push(`High risk TLD in redirect hop ${hop.hop_number}: ${toAnalysis.hostname}`);
      }
    }

    const depth = this.hops.length;
    const isCloaked = depth >= 3 || crossTldHops >= 2;

    if (isCloaked) {
      details.push(`Cloaked Traffic Distribution System (TDS) pattern detected (Depth: ${depth}, Cross-TLD Hops: ${crossTldHops})`);
    }

    return {
      hops: this.hops,
      depth,
      cross_tld_hops: crossTldHops,
      is_cloaked: isCloaked,
      high_risk_tld_detected: highRiskTldDetected,
      details,
    };
  }
}
