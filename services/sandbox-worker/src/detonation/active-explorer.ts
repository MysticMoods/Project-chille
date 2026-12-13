import { CDPSession, Page } from 'puppeteer-core';
import { CtaCandidate, UnhiddenIframe } from '../types/index.js';
import { logger } from '../utils/logger.js';
import { classifySensitiveAuthUrl } from '../utils/auth-classifier.js';

export class ActiveExplorer {
  constructor(private jobId: string) {}

  /**
   * Scans DOM for interactive Call-To-Action candidates and returns ranked list.
   */
  public async scanCtaCandidates(page: Page): Promise<CtaCandidate[]> {
    try {
      const candidates = await page.evaluate(() => {
        const results: Array<{
          tag_name: string;
          text: string;
          href?: string;
          download_attr?: string;
          coordinates: { x: number; y: number; width: number; height: number };
          salience_score: number;
          matched_keywords: string[];
          is_sensitive_auth: boolean;
        }> = [];

        const elements = document.querySelectorAll('button, a, input[type="submit"], input[type="button"], [role="button"]');

        const HIGH_RISK_KW = /(download|install|update|get app|descargar|telecharger|installieren|obter|patch)/i;
        const GATE_KW = /(verify|continue|proceed|click here|im not a robot|confirm|unblock|claim)/i;
        const FILE_EXT_KW = /\.(apk|zip|rar|bin|iso|exe|dmg|mobileconfig|ics|pdf)/i;

        elements.forEach((el) => {
          const rect = el.getBoundingClientRect();
          if (rect.width === 0 || rect.height === 0) return;

          const style = window.getComputedStyle(el);
          if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) < 0.1) {
            return;
          }

          const text = (el.textContent || (el as HTMLInputElement).value || el.getAttribute('aria-label') || '').trim();
          const href = (el as HTMLAnchorElement).href || el.getAttribute('data-url') || '';
          const downloadAttr = el.getAttribute('download') || undefined;

          let score = 0;
          const matched: string[] = [];

          if (HIGH_RISK_KW.test(text) || HIGH_RISK_KW.test(href)) {
            score += 40;
            matched.push('payload_trigger');
          }
          if (GATE_KW.test(text)) {
            score += 30;
            matched.push('gate_verification');
          }
          if (FILE_EXT_KW.test(href) || (downloadAttr && FILE_EXT_KW.test(downloadAttr))) {
            score += 50;
            matched.push('direct_file_extension');
          }

          // Viewport and geometry salience
          if (rect.top >= 0 && rect.top < 915) {
            score += 15; // Above the fold
          }
          if (rect.width >= 100 && rect.height >= 30) {
            score += 20; // Prominent size
          }
          if (el.tagName.toLowerCase() === 'button' || downloadAttr) {
            score += 15;
          }

          if (score > 20) {
            results.push({
              tag_name: el.tagName.toLowerCase(),
              text: text.slice(0, 100),
              href: href || undefined,
              download_attr: downloadAttr,
              coordinates: {
                x: rect.left + rect.width / 2,
                y: rect.top + rect.height / 2,
                width: rect.width,
                height: rect.height,
              },
              salience_score: score,
              matched_keywords: matched,
              is_sensitive_auth: false,
            });
          }
        });

        // Sort descending by score
        results.sort((a, b) => b.salience_score - a.salience_score);
        return results;
      });

      return candidates;
    } catch (err) {
      logger.debug('Error scanning CTA candidates:', err);
      return [];
    }
  }

  /**
   * Executes authentic user interaction via CDP Input domain (isTrusted: true).
   */
  public async dispatchTrustedClick(
    cdp: CDPSession,
    candidate: CtaCandidate,
    pageUrl: string
  ): Promise<boolean> {
    // 1. Safeguard against sensitive auth tokens
    const authCheck = classifySensitiveAuthUrl(pageUrl);
    if (authCheck.isSensitive) {
      logger.detonate(
        this.jobId,
        `[SAFEGUARD] Suppressed CTA click on sensitive auth URL: ${authCheck.reason}`
      );
      return false;
    }

    if (candidate.href) {
      const hrefAuthCheck = classifySensitiveAuthUrl(candidate.href);
      if (hrefAuthCheck.isSensitive) {
        logger.detonate(
          this.jobId,
          `[SAFEGUARD] Suppressed click on sensitive auth target: ${candidate.href}`
        );
        return false;
      }
    }

    const { x, y } = candidate.coordinates;
    const clickX = Math.round(x);
    const clickY = Math.round(y);

    logger.detonate(
      this.jobId,
      `[ACTIVE EXPLORATION] Dispatching CDP Trusted Click at (${clickX}, ${clickY}) on "${candidate.text}" (Score: ${candidate.salience_score})`
    );

    try {
      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mousePressed',
        x: clickX,
        y: clickY,
        button: 'left',
        clickCount: 1,
      });

      await new Promise(r => setTimeout(r, 120));

      await cdp.send('Input.dispatchMouseEvent', {
        type: 'mouseReleased',
        x: clickX,
        y: clickY,
        button: 'left',
        clickCount: 1,
      });

      return true;
    } catch (err) {
      logger.warn(`Failed to dispatch CDP mouse event at (${clickX}, ${clickY}):`, err);
      return false;
    }
  }

  /**
   * Finds 0-pixel or hidden iframes, logs them, and forces them visible to detonate triggers.
   */
  public async unhideObscuredIframes(page: Page): Promise<UnhiddenIframe[]> {
    try {
      const unhidden = await page.evaluate(() => {
        const iframes = document.querySelectorAll('iframe');
        const list: Array<{
          src: string;
          original_style?: string;
          is_foreign_origin: boolean;
          payload_candidate: boolean;
        }> = [];

        iframes.forEach((frame) => {
          const rect = frame.getBoundingClientRect();
          const style = window.getComputedStyle(frame);
          const isHidden = rect.width <= 5 || rect.height <= 5 || style.display === 'none' || style.visibility === 'hidden';

          if (isHidden) {
            const src = frame.src || frame.getAttribute('data-src') || '';
            const isPayload = /\.(apk|zip|bin|exe|pdf|ics)/i.test(src);
            const isForeign = Boolean(src && !src.startsWith(window.location.origin) && !src.startsWith('about:'));

            // Force visibility in Blink layout
            frame.setAttribute(
              'style',
              'width: 400px !important; height: 400px !important; display: block !important; visibility: visible !important; position: static !important;'
            );

            list.push({
              src,
              original_style: style.cssText ? style.cssText.slice(0, 100) : undefined,
              is_foreign_origin: isForeign,
              payload_candidate: isPayload,
            });
          }
        });

        return list;
      });

      if (unhidden.length > 0) {
        logger.detonate(
          this.jobId,
          `[ACTIVE EXPLORATION] Un-hid ${unhidden.length} obscured/0-pixel iframe(s). Payload candidates: ${unhidden.filter(f => f.payload_candidate).length}`
        );
      }

      return unhidden;
    } catch (err) {
      logger.debug('Error unhiding obscured iframes:', err);
      return [];
    }
  }

  /**
   * Scrapes page DOM for credentials or passwords (e.g. for encrypted ZIPs).
   */
  public async scrapeDomPasswords(page: Page): Promise<string[]> {
    try {
      const passwords = await page.evaluate(() => {
        const text = document.body ? document.body.innerText : '';
        const found: string[] = [];

        // Match patterns like "Password: chille2026", "Extraction Password: xyz", "Pass: abc"
        const regexes = [
          /(?:password|pass|extraction\s+password|unlock\s+doc|pwd|key)\s*[:=]\s*([A-Za-z0-9!@#$%^&*_\-+]+)/gi,
          /password is\s+([A-Za-z0-9!@#$%^&*_\-+]+)/gi,
        ];

        for (const regex of regexes) {
          let m: RegExpExecArray | null;
          while ((m = regex.exec(text)) !== null) {
            if (m[1] && m[1].trim().length > 2) {
              found.push(m[1].trim());
            }
          }
        }

        return Array.from(new Set(found));
      });

      return passwords;
    } catch {
      return [];
    }
  }
}
