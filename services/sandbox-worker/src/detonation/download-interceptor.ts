import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { CDPSession } from 'puppeteer-core';
import { CONFIG } from '../config.js';
import { logger } from '../utils/logger.js';
import { InterceptedDownload } from '../types/index.js';
import { runThreatAnalyzer } from '../analyzer-bridge/threat-analyzer.js';

export class DownloadInterceptor {
  private downloadDir: string;
  private downloads: Map<string, InterceptedDownload> = new Map();
  private userGestureDispatched = false;
  private initialUrl?: string;
  private pendingCompletions: Map<string, (dl: InterceptedDownload) => void> = new Map();

  constructor(private jobId: string) {
    this.downloadDir = path.join(CONFIG.downloadBasePath, jobId);
    fs.mkdirSync(this.downloadDir, { recursive: true });
  }

  public getDownloadDir(): string {
    return this.downloadDir;
  }

  public setUserGestureDispatched(value: boolean): void {
    this.userGestureDispatched = value;
  }

  /**
   * Configures CDP session for download interception.
   */
  public async attach(cdp: CDPSession, initialUrl?: string): Promise<void> {
    this.initialUrl = initialUrl;
    try {
      await cdp.send('Page.setDownloadBehavior', {
        behavior: 'allow',
        downloadPath: this.downloadDir,
      });
    } catch {
      // Fallback for newer CDP specs where Page domain deprecates this
    }

    await cdp.send('Browser.setDownloadBehavior', {
      behavior: 'allowAndName',
      downloadPath: this.downloadDir,
      eventsEnabled: true,
    });

    cdp.on('Browser.downloadWillBegin', (evt: { frameId?: string; guid: string; url: string; suggestedFilename: string }) => {
      const isDirectTarget = Boolean(
        this.initialUrl &&
        (this.initialUrl === evt.url || /\.(apk|zip|pdf|ics|mobileconfig)(\?|$)/i.test(this.initialUrl))
      );
      const isUnprovoked = !this.userGestureDispatched && !isDirectTarget;
      logger.detonate(
        this.jobId,
        `[DOWNLOAD WILL BEGIN] GUID: ${evt.guid}, File: ${evt.suggestedFilename}, URL: ${evt.url}, Unprovoked: ${isUnprovoked}`
      );

      const downloadItem: InterceptedDownload = {
        guid: evt.guid,
        file_path: path.join(this.downloadDir, evt.guid),
        suggested_filename: evt.suggestedFilename,
        source_url: evt.url,
        total_bytes: 0,
        has_user_gesture: this.userGestureDispatched,
        is_unprovoked_drive_by: isUnprovoked,
      };

      this.downloads.set(evt.guid, downloadItem);
    });

    cdp.on('Browser.downloadProgress', async (evt: { guid: string; totalBytes: number; receivedBytes: number; state: string }) => {
      const item = this.downloads.get(evt.guid);
      if (!item) return;

      item.total_bytes = evt.totalBytes || evt.receivedBytes;

      if (evt.state === 'completed') {
        logger.detonate(
          this.jobId,
          `[DOWNLOAD COMPLETED] GUID: ${evt.guid}, Total Bytes: ${evt.receivedBytes}`
        );

        // Verify file on disk and compute SHA-256
        const diskPath = path.join(this.downloadDir, evt.guid);
        if (fs.existsSync(diskPath)) {
          item.file_path = diskPath;
          try {
            const buf = fs.readFileSync(diskPath);
            item.sha256 = crypto.createHash('sha256').update(buf).digest('hex');
            item.total_bytes = buf.length;
          } catch (err) {
            logger.warn(`Error reading downloaded file ${diskPath}:`, err);
          }
        }

        const resolver = this.pendingCompletions.get(evt.guid);
        if (resolver) {
          resolver(item);
          this.pendingCompletions.delete(evt.guid);
        }
      } else if (evt.state === 'canceled') {
        logger.detonate(this.jobId, `[DOWNLOAD CANCELED] GUID: ${evt.guid}`);
        item.error = 'Download canceled by browser engine';
      }
    });
  }

  /**
   * Awaits all pending downloads to finish (up to waitMs).
   */
  public async waitForDownloads(waitMs = 3000): Promise<void> {
    const promises: Promise<unknown>[] = [];

    for (const [guid, item] of this.downloads.entries()) {
      if (!item.sha256 && !item.error) {
        const p = new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, waitMs);
          this.pendingCompletions.set(guid, () => {
            clearTimeout(timer);
            resolve();
          });
        });
        promises.push(p);
      }
    }

    if (promises.length > 0) {
      await Promise.all(promises);
    }
  }

  /**
   * Processes all intercepted downloads through Threat Analyzer.
   */
  public async analyzeAllDownloads(domText?: string): Promise<InterceptedDownload[]> {
    const results: InterceptedDownload[] = [];

    for (const item of this.downloads.values()) {
      let resolvedPath = item.file_path;
      if (!fs.existsSync(resolvedPath)) {
        const altPath = path.join(this.downloadDir, item.suggested_filename);
        if (fs.existsSync(altPath)) {
          resolvedPath = altPath;
        } else if (fs.existsSync(this.downloadDir)) {
          const files = fs.readdirSync(this.downloadDir).filter(f => !f.endsWith('.crdownload'));
          const matching = files.find(f => f === item.suggested_filename || f === item.guid) || files[0];
          if (matching) {
            resolvedPath = path.join(this.downloadDir, matching);
          }
        }
      }

      if (fs.existsSync(resolvedPath)) {
        item.file_path = resolvedPath;
        if (!item.sha256) {
          const buf = fs.readFileSync(resolvedPath);
          item.sha256 = crypto.createHash('sha256').update(buf).digest('hex');
          item.total_bytes = buf.length;
        }

        const deliveryVector = item.is_unprovoked_drive_by ? 'drive_by' : 'explicit';
        logger.detonate(this.jobId, `Executing Threat Analyzer on resolved file: ${resolvedPath} (${item.suggested_filename})`);
        const analysis = await runThreatAnalyzer(resolvedPath, {
          deliveryVector,
          domText,
        });
        item.threat_analysis = analysis;
      } else {
        logger.warn(`Could not resolve downloaded file on disk for GUID: ${item.guid}`);
      }
      results.push(item);
    }

    return results;
  }

  public getInterceptedDownloads(): InterceptedDownload[] {
    return Array.from(this.downloads.values());
  }

  /**
   * Cleanup ephemeral downloads directory.
   */
  public cleanup(): void {
    try {
      if (fs.existsSync(this.downloadDir)) {
        fs.rmSync(this.downloadDir, { recursive: true, force: true });
      }
    } catch (err) {
      logger.warn(`Failed to cleanup download dir ${this.downloadDir}:`, err);
    }
  }
}
