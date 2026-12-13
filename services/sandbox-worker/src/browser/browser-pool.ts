import puppeteer, { Browser, BrowserContext } from 'puppeteer-core';
import { findChromeExecutable } from './chrome-finder.js';
import { getHardenedChromiumFlags } from './flags.js';
import { logger } from '../utils/logger.js';
import { CONFIG } from '../config.js';

export class BrowserPool {
  private static instance: BrowserPool | null = null;

  private primaryBrowser: Browser | null = null;
  private secondaryBrowser: Browser | null = null;
  private detonationCount = 0;
  private isShuttingDown = false;

  private constructor() {}

  public static getInstance(): BrowserPool {
    if (!BrowserPool.instance) {
      BrowserPool.instance = new BrowserPool();
    }
    return BrowserPool.instance;
  }

  /**
   * Initializes the primary (Node A) and secondary (Node B) browser daemons.
   */
  public async initialize(): Promise<void> {
    if (this.primaryBrowser && this.primaryBrowser.connected) {
      return;
    }
    this.primaryBrowser = await this.launchBrowserInstance('Node-A');
  }

  private async launchBrowserInstance(nodeLabel: string): Promise<Browser> {
    const chromePath = findChromeExecutable();
    const flags = getHardenedChromiumFlags();

    logger.info(`[${nodeLabel}] Spawning headless Chromium instance at: ${chromePath}`);
    const browser = await puppeteer.launch({
      executablePath: chromePath,
      args: flags,
      headless: true,
      acceptInsecureCerts: true,
      defaultViewport: {
        width: CONFIG.mobileProfile.viewport.width,
        height: CONFIG.mobileProfile.viewport.height,
        deviceScaleFactor: CONFIG.mobileProfile.viewport.deviceScaleFactor,
        isMobile: true,
        hasTouch: true,
      },
    });

    browser.on('disconnected', () => {
      logger.warn(`[${nodeLabel}] Browser process disconnected or terminated.`);
      if (!this.isShuttingDown) {
        if (nodeLabel === 'Node-A') {
          this.primaryBrowser = null;
        } else if (nodeLabel === 'Node-B') {
          this.secondaryBrowser = null;
        }
      }
    });

    return browser;
  }

  /**
   * Allocates an ephemeral, in-memory incognito browser context on Node A.
   */
  public async acquireContext(node: 'Node-A' | 'Node-B' = 'Node-A'): Promise<{ context: BrowserContext; browser: Browser }> {
    if (this.detonationCount >= CONFIG.maxDetonationsBeforeRecycle && node === 'Node-A') {
      logger.info(`Detonation count threshold reached (${this.detonationCount}). Gracefully recycling Node-A...`);
      await this.recyclePrimaryBrowser();
    }

    let browser: Browser;
    if (node === 'Node-A') {
      if (!this.primaryBrowser || !this.primaryBrowser.connected) {
        this.primaryBrowser = await this.launchBrowserInstance('Node-A');
      }
      browser = this.primaryBrowser;
      this.detonationCount++;
    } else {
      if (!this.secondaryBrowser || !this.secondaryBrowser.connected) {
        this.secondaryBrowser = await this.launchBrowserInstance('Node-B');
      }
      browser = this.secondaryBrowser;
    }

    const context = await browser.createBrowserContext();
    return { context, browser };
  }

  /**
   * Release and cleanly destroy the ephemeral browser context and RAM session.
   */
  public async releaseContext(context: BrowserContext): Promise<void> {
    try {
      if (context) {
        await Promise.race([
          context.close(),
          new Promise<void>((resolve) => setTimeout(resolve, 2000)),
        ]);
      }
    } catch (err) {
      logger.debug('Context close error (may have already closed on crash):', err);
    }
  }

  public async recyclePrimaryBrowser(): Promise<void> {
    if (this.primaryBrowser) {
      try {
        await this.primaryBrowser.close();
      } catch {
        // ignore
      }
      this.primaryBrowser = null;
    }
    this.detonationCount = 0;
    this.primaryBrowser = await this.launchBrowserInstance('Node-A');
  }

  public async shutdown(): Promise<void> {
    this.isShuttingDown = true;
    logger.info('Shutting down BrowserPool...');
    if (this.primaryBrowser) {
      try {
        await this.primaryBrowser.close();
      } catch {
        // ignore
      }
      this.primaryBrowser = null;
    }
    if (this.secondaryBrowser) {
      try {
        await this.secondaryBrowser.close();
      } catch {
        // ignore
      }
      this.secondaryBrowser = null;
    }
  }

  public getStats() {
    return {
      primaryConnected: Boolean(this.primaryBrowser?.connected),
      secondaryConnected: Boolean(this.secondaryBrowser?.connected),
      detonationCount: this.detonationCount,
    };
  }
}
