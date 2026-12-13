import crypto from 'crypto';
import { Page, CDPSession } from 'puppeteer-core';
import { CONFIG } from '../config.js';
import { logger } from '../utils/logger.js';
import { BrowserPool } from '../browser/browser-pool.js';
import { VIRTUAL_TIMER_INJECTION_SCRIPT } from './time-warp.js';
import { DownloadInterceptor } from './download-interceptor.js';
import { RedirectTracker } from './redirect-tracker.js';
import { ActiveExplorer } from './active-explorer.js';
import { IntentVerifier } from './intent-verifier.js';
import { CrashTriage } from './crash-triage.js';
import { classifySensitiveAuthUrl } from '../utils/auth-classifier.js';
import { AiPageIntent, PageIntentClassifier } from '../ml/page-classifier.js';
import { PageDomSnapshot } from '../ml/page-features.js';
import {
  CtaCandidate,
  DetonationVerdict,
  InspectionRequest,
  ThreatSeverity,
  ThreatVerdict,
  UnhiddenIframe,
} from '../types/index.js';

export class Detonator {
  private jobId: string;
  private startTime: number = 0;

  constructor(jobId?: string) {
    this.jobId = jobId || crypto.randomUUID();
  }

  public async detonate(request: InspectionRequest): Promise<DetonationVerdict> {
    this.startTime = Date.now();
    const targetUrl = request.url;
    logger.detonate(this.jobId, `Starting detonation for: ${targetUrl}`);

    const pool = BrowserPool.getInstance();
    const downloadInterceptor = new DownloadInterceptor(this.jobId);
    const redirectTracker = new RedirectTracker(this.jobId);
    const activeExplorer = new ActiveExplorer(this.jobId);
    const intentVerifier = new IntentVerifier(this.jobId);
    const crashTriage = new CrashTriage(this.jobId);

    // 1. Initial Auth / Single-Use Token Safeguard Check
    const authCheck = classifySensitiveAuthUrl(targetUrl);
    const isSensitiveAuth = authCheck.isSensitive;
    if (isSensitiveAuth) {
      logger.detonate(
        this.jobId,
        `[AUTH CLASSIFIER] Target URL flagged as sensitive auth / token: ${authCheck.reason}`
      );
    }

    let scannedCtas: CtaCandidate[] = [];
    let clickedCta: CtaCandidate | null = null;
    let unhiddenIframes: UnhiddenIframe[] = [];
    let domPasswords: string[] = [];
    let domPhishingDetected = false;
    let aiPageIntent: AiPageIntent | null = null;
    const antiAnalysisShields: string[] = [];
    let timersDrained = 0;
    const timeWarpEnabled = !request.options?.disable_time_warp && !isSensitiveAuth;

    // Acquire Node-A browser context
    const { context } = await pool.acquireContext('Node-A');
    let page: Page | null = null;

    try {
      page = await context.newPage();

      // Configure mobile viewport and emulation
      await page.setViewport({
        width: request.client_metadata?.viewport?.width || CONFIG.mobileProfile.viewport.width,
        height: request.client_metadata?.viewport?.height || CONFIG.mobileProfile.viewport.height,
        deviceScaleFactor: CONFIG.mobileProfile.viewport.deviceScaleFactor,
        isMobile: true,
        hasTouch: true,
      });

      // Configure headers
      const customHeaders: Record<string, string> = {};
      if (request.client_metadata?.carrier) {
        customHeaders['X-Carrier-MCCMNC'] = request.client_metadata.carrier;
      }
      if (request.client_metadata?.country_code) {
        customHeaders['CF-IPCountry'] = request.client_metadata.country_code;
      }
      if (request.client_metadata?.ip) {
        customHeaders['X-Forwarded-For'] = request.client_metadata.ip;
      }
      if (Object.keys(customHeaders).length > 0) {
        await page.setExtraHTTPHeaders(customHeaders);
      }

      // User agent
      const ua = request.client_metadata?.user_agent || CONFIG.mobileProfile.userAgent;
      await page.setUserAgent(ua);

      // Attach CDP session
      const cdp: CDPSession = await page.createCDPSession();

      // Attach sub-interceptors
      await redirectTracker.attach(cdp, targetUrl);
      await downloadInterceptor.attach(cdp, targetUrl);
      crashTriage.attach(cdp, page, 'Node-A');

      // Expose intent sink for client-side intent interception
      try {
        await page.exposeFunction('__chille_intent_sink', (uri: string) => {
          logger.detonate(this.jobId, `[PROTOCOL TRAPPED] Client intent intercepted: ${uri}`);
          intentVerifier.evaluate(uri, page ? page.url() : targetUrl);
        });
      } catch {
        // Function may already be exposed in reused context
      }

      await page.evaluateOnNewDocument(() => {
        try {
          const checkUri = (u: unknown) => {
            if (typeof u === 'string') {
              const lower = u.toLowerCase().trim();
              if (
                lower.startsWith('intent:') ||
                lower.startsWith('upi:') ||
                lower.startsWith('whatsapp:') ||
                lower.startsWith('market:') ||
                lower.startsWith('tg:') ||
                lower.startsWith('tel:')
              ) {
                if (typeof (window as unknown as { __chille_intent_sink?: (u: string) => void }).__chille_intent_sink === 'function') {
                  (window as unknown as { __chille_intent_sink: (u: string) => void }).__chille_intent_sink(u);
                }
              }
            }
          };

          const origAssign = window.location.assign;
          window.location.assign = function(url) { checkUri(url); return origAssign ? origAssign.apply(this, [url]) : undefined; };
          const origReplace = window.location.replace;
          window.location.replace = function(url) { checkUri(url); return origReplace ? origReplace.apply(this, [url]) : undefined; };

          try {
            const proto = Location.prototype;
            const desc = Object.getOwnPropertyDescriptor(proto, 'href');
            if (desc && desc.set) {
              const origSet = desc.set;
              Object.defineProperty(proto, 'href', {
                set: function(val) {
                  checkUri(val);
                  return origSet.call(this, val);
                }
              });
            }
          } catch {}

          window.addEventListener('click', (e) => {
            const target = e.target as HTMLElement | null;
            const a = target?.closest ? target.closest('a') : null;
            if (a && a.href) checkUri(a.href);
          }, true);
        } catch {}
      });

      // Inject virtual timer shim before navigation
      if (timeWarpEnabled) {
        await page.evaluateOnNewDocument(VIRTUAL_TIMER_INJECTION_SCRIPT);
      }

      // Navigate to target URL with crash & hard-timeout guard (prevents Puppeteer hang on renderer crash)
      const navTimeoutMs = Math.min(request.options?.timeout_ms || CONFIG.defaultTimeoutMs, 6000);
      logger.detonate(this.jobId, `Navigating to ${targetUrl}...`);
      try {
        await this.withCrashGuard(
          page,
          cdp,
          page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: navTimeoutMs }),
          navTimeoutMs + 500,
          'navigation'
        );
      } catch (navErr: unknown) {
        const errStr = String(navErr);
        logger.warn(`Navigation finished with condition: ${errStr}`);
        if (errStr.includes('crashed') || errStr.includes('Target closed') || errStr.includes('Session closed')) {
          crashTriage.recordNodeACrash('crashed', 139);
        }
      }

      // Phase 1: Hydration Grace Period (skip waiting if Node A already crashed during navigation)
      if (!crashTriage.hasNodeACrashed()) {
        const phase1Wait = Math.min(CONFIG.phase1GraceMs, 2000);
        await new Promise(r => setTimeout(r, phase1Wait));
      }

      // Check if Node A crashed during hydration; skip DOM exploration & download settle if already dead
      if (!crashTriage.hasNodeACrashed()) {
        let explorationCancelled = false;
        try {
          await this.withCrashGuard(
            page,
            cdp,
            (async () => {
              // Inspect DOM for anti-analysis shields, phishing indicators, and Stage 2 AI snapshot
              let domSnapshot: PageDomSnapshot | null = null;
              try {
                const domAnalysis = await page!.evaluate(() => {
                  const hasPassword = Boolean(document.querySelector('input[type="password"]'));
                  const hasOtp = Boolean(document.querySelector('input[name*="otp" i], input[id*="otp" i]'));
                  const hasTurnstile = Boolean(
                    document.querySelector('.cf-turnstile, [data-sitekey], .cf-browser-verification')
                  );
                  const headings = Array.from(document.querySelectorAll('h1, h2, h3'))
                    .slice(0, 8)
                    .map((el) => (el.textContent || '').trim())
                    .filter(Boolean);
                  const ctaTexts = Array.from(document.querySelectorAll('button, a'))
                    .slice(0, 12)
                    .map((el) => (el.textContent || '').trim())
                    .filter((t) => t.length >= 2 && t.length <= 80);
                  const formActions = Array.from(document.querySelectorAll('form'))
                    .slice(0, 8)
                    .map((f) => f.getAttribute('action') || '');
                  const inputs = Array.from(document.querySelectorAll('input, select, textarea')).slice(0, 16);
                  const inputTypes = inputs.map(
                    (el) => (el.getAttribute('type') || el.tagName.toLowerCase() || 'text').toLowerCase()
                  );
                  const inputNames = inputs.map((el) =>
                    ['name', 'id', 'placeholder', 'aria-label']
                      .map((attr) => el.getAttribute(attr) || '')
                      .join(' ')
                      .trim()
                  );
                  const hiddenIframeCount = Array.from(document.querySelectorAll('iframe')).filter((ifr) => {
                    const st = (ifr.getAttribute('style') || '').toLowerCase();
                    const w = ifr.getAttribute('width') || '';
                    const h = ifr.getAttribute('height') || '';
                    return st.includes('display:none') || st.includes('visibility:hidden') || w === '0' || h === '0';
                  }).length;
                  const visibleText = (document.body?.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 2000);

                  return {
                    hasPassword,
                    hasOtp,
                    hasTurnstile,
                    title: document.title,
                    headings,
                    ctaTexts,
                    formActions,
                    inputTypes,
                    inputNames,
                    hiddenIframeCount,
                    visibleText,
                    currentUrl: window.location.href,
                  };
                });

                if (explorationCancelled || crashTriage.hasNodeACrashed()) return;

                if (domAnalysis.hasPassword || domAnalysis.hasOtp) {
                  domPhishingDetected = true;
                }
                if (domAnalysis.hasTurnstile) {
                  antiAnalysisShields.push('Cloudflare Turnstile');
                }

                domSnapshot = {
                  url: targetUrl,
                  finalUrl: domAnalysis.currentUrl || redirectTracker.getFinalUrl(),
                  title: domAnalysis.title || '',
                  headings: domAnalysis.headings || [],
                  visibleText: domAnalysis.visibleText || '',
                  ctaTexts: domAnalysis.ctaTexts || [],
                  formActions: domAnalysis.formActions || [],
                  inputTypes: domAnalysis.inputTypes || [],
                  inputNames: domAnalysis.inputNames || [],
                  hiddenIframeCount: domAnalysis.hiddenIframeCount || 0,
                  redirectDepth: redirectTracker.getSummary().depth,
                };
              } catch {
                // Ignore DOM query failures if page navigated away
              }

              if (explorationCancelled || crashTriage.hasNodeACrashed()) return;

              if (domSnapshot) {
                try {
                  aiPageIntent = await PageIntentClassifier.getInstance().classify(domSnapshot);
                } catch (mlErr) {
                  logger.debug('Stage 2 PageIntentClassifier skipped:', mlErr);
                }
              }

              if (explorationCancelled || crashTriage.hasNodeACrashed()) return;

              // Scrape DOM passwords (e.g. for encrypted ZIPs)
              domPasswords = await activeExplorer.scrapeDomPasswords(page!);

              if (explorationCancelled || crashTriage.hasNodeACrashed()) return;

              // Phase 2: Virtual Time Warp
              if (timeWarpEnabled) {
                try {
                  logger.detonate(this.jobId, `Executing Phase 2 Virtual Time Warp (+${CONFIG.phase2WarpMs}ms)...`);
                  const warpResult = await page!.evaluate(async (warpMs) => {
                    if (typeof (window as unknown as { __chille_warp_time?: (ms: number) => Promise<{ timers_drained: number }> }).__chille_warp_time === 'function') {
                      return await (window as unknown as { __chille_warp_time: (ms: number) => Promise<{ timers_drained: number }> }).__chille_warp_time(warpMs);
                    }
                    return { timers_drained: 0 };
                  }, CONFIG.phase2WarpMs);

                  timersDrained = warpResult?.timers_drained || 0;
                  logger.detonate(this.jobId, `Virtual Time Warp completed. Timers drained: ${timersDrained}`);
                } catch (warpErr) {
                  logger.debug('Virtual time warp evaluation failed or was unneeded:', warpErr);
                }
              }

              if (explorationCancelled || crashTriage.hasNodeACrashed()) return;

              // Active DOM Exploration
              if (!request.options?.disable_active_exploration && !isSensitiveAuth) {
                unhiddenIframes = await activeExplorer.unhideObscuredIframes(page!);
                if (explorationCancelled || crashTriage.hasNodeACrashed()) return;
                scannedCtas = await activeExplorer.scanCtaCandidates(page!);
                if (scannedCtas.length > 0 && !explorationCancelled && !crashTriage.hasNodeACrashed()) {
                  const topCandidate = scannedCtas[0];
                  clickedCta = topCandidate;
                  downloadInterceptor.setUserGestureDispatched(true);
                  await activeExplorer.dispatchTrustedClick(cdp, topCandidate, page!.url());
                  await new Promise(r => setTimeout(r, 800));
                }
              }
            })(),
            8000,
            'dom_exploration'
          );
        } catch (exploreErr: unknown) {
          explorationCancelled = true;
          const errStr = String(exploreErr);
          if (errStr.includes('crashed') || errStr.includes('Target closed') || errStr.includes('Session closed')) {
            crashTriage.recordNodeACrash('crashed', 139);
          } else {
            logger.debug('DOM exploration finished with condition:', exploreErr);
          }
        }
      }

      // Settle downloads if Node A is still alive; otherwise retest on Node B regardless of which phase crashed
      if (!crashTriage.hasNodeACrashed()) {
        await downloadInterceptor.waitForDownloads(2000);
      }
      if (crashTriage.hasNodeACrashed()) {
        logger.warn(`[NODE-A CRASH] Node A crashed during inspection. Executing Node-B re-test...`);
        await this.executeNodeBRetest(targetUrl, request, crashTriage);
      }
      const domTextForDecryption = domPasswords.length > 0 ? `Password: ${domPasswords.join(' ')}` : undefined;
      await downloadInterceptor.analyzeAllDownloads(domTextForDecryption);

    } catch (detonationErr: unknown) {
      logger.error(`Detonation error on ${targetUrl}:`, detonationErr);
    } finally {
      // Clean up browser context
      if (context) {
        await pool.releaseContext(context);
      }
    }

    // Evaluate Crash Triage report
    const crashReport = crashTriage.evaluate();

    // Check redirect hops for any intent / custom scheme
    for (const hop of redirectTracker.getHops()) {
      if (
        hop.to_url.startsWith('intent://') ||
        hop.to_url.startsWith('upi://') ||
        hop.to_url.startsWith('whatsapp://') ||
        hop.to_url.startsWith('market://') ||
        hop.to_url.startsWith('tg://')
      ) {
        intentVerifier.evaluate(hop.to_url, hop.from_url);
      }
    }

    // Synthesize final threat verdict
    const verdict = this.synthesizeVerdict(
      targetUrl,
      redirectTracker.getFinalUrl(),
      redirectTracker.getSummary(),
      downloadInterceptor.getInterceptedDownloads(),
      intentVerifier.getTrappedIntents(),
      crashReport,
      scannedCtas,
      clickedCta,
      unhiddenIframes,
      domPasswords,
      domPhishingDetected,
      antiAnalysisShields,
      timersDrained,
      isSensitiveAuth,
      aiPageIntent
    );

    // Clean up temporary files
    downloadInterceptor.cleanup();

    logger.detonate(
      this.jobId,
      `Detonation finished in ${verdict.execution_time_ms}ms. Final Verdict: ${verdict.verdict} (Score: ${verdict.risk_score}/100)`
    );

    return verdict;
  }

  private async executeNodeBRetest(
    targetUrl: string,
    request: InspectionRequest,
    crashTriage: CrashTriage
  ): Promise<void> {
    const pool = BrowserPool.getInstance();
    logger.info(`[RETEST STATE MACHINE] Dispatching ${targetUrl} to clean Node-B...`);

    let nodeBContext;
    try {
      const { context } = await pool.acquireContext('Node-B');
      nodeBContext = context;
      const nodeBPage = await context.newPage();
      const nodeBCdp = await nodeBPage.createCDPSession();

      crashTriage.attach(nodeBCdp, nodeBPage, 'Node-B');

      const nodeBTimeoutMs = Math.max(CONFIG.nodeBRetestTimeoutMs, 6000);
      await this.withCrashGuard(
        nodeBPage,
        nodeBCdp,
        nodeBPage.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: nodeBTimeoutMs }),
        nodeBTimeoutMs + 500,
        'nodeB_navigation'
      );

      // Observe up to nodeBTimeoutMs, waking immediately if Node-B renderer crashes
      await this.withCrashGuard(
        nodeBPage,
        nodeBCdp,
        new Promise<void>((resolve) => setTimeout(resolve, nodeBTimeoutMs)),
        nodeBTimeoutMs + 500,
        'nodeB_observation'
      );
      crashTriage.recordNodeBRetestComplete();
    } catch (err: unknown) {
      const errStr = String(err);
      if (errStr.includes('crashed') || errStr.includes('Target closed') || errStr.includes('Session closed')) {
        crashTriage.recordNodeBRetestComplete({
          status: 'crashed',
          errorCode: 139,
          timestamp: Date.now(),
        });
      } else if (errStr.includes('timeout') || errStr.includes('Navigation timeout')) {
        crashTriage.recordTimeout('Node-B');
        crashTriage.recordNodeBRetestComplete();
      } else {
        crashTriage.recordNodeBRetestComplete();
      }
    } finally {
      if (nodeBContext) {
        await pool.releaseContext(nodeBContext);
      }
    }
  }

  private async withCrashGuard<T>(
    page: Page,
    cdp: CDPSession,
    operation: Promise<T>,
    timeoutMs: number,
    phaseLabel: string
  ): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | null = null;
    let onPageError: ((err: Error) => void) | null = null;
    let onTargetCrashed: (() => void) | null = null;

    const crashOrTimeoutPromise = new Promise<never>((_resolve, reject) => {
      onPageError = (err: Error) =>
        reject(new Error(`Page crashed during ${phaseLabel}: ${err.message}`));
      onTargetCrashed = () =>
        reject(new Error(`Target crashed during ${phaseLabel}`));
      page.once('error', onPageError);
      cdp.once('Target.targetCrashed', onTargetCrashed);
      timer = setTimeout(() => {
        reject(new Error(`Hard timeout after ${timeoutMs}ms during ${phaseLabel}`));
      }, timeoutMs);
    });

    operation.catch(() => {});

    try {
      return await Promise.race([operation, crashOrTimeoutPromise]);
    } finally {
      if (timer) clearTimeout(timer);
      if (onPageError) page.off('error', onPageError);
      if (onTargetCrashed) cdp.off('Target.targetCrashed', onTargetCrashed);
    }
  }

  private synthesizeVerdict(
    initialUrl: string,
    finalUrl: string,
    redirectChain: ReturnType<RedirectTracker['getSummary']>,
    downloads: ReturnType<DownloadInterceptor['getInterceptedDownloads']>,
    intents: ReturnType<IntentVerifier['getTrappedIntents']>,
    crashReport: ReturnType<CrashTriage['evaluate']>,
    scannedCtas: CtaCandidate[],
    clickedCta: CtaCandidate | null,
    unhiddenIframes: UnhiddenIframe[],
    domPasswords: string[],
    domPhishingDetected: boolean,
    antiAnalysisShields: string[],
    timersDrained: number,
    isSensitiveAuth: boolean,
    aiPageIntent: AiPageIntent | null = null
  ): DetonationVerdict {
    let riskScore = 0;
    const threatReasons: string[] = [];
    const categories: string[] = [];

    // 1. Evaluate Intercepted Downloads
    for (const dl of downloads) {
      if (dl.threat_analysis) {
        const analysis = dl.threat_analysis;
        if (analysis.risk_score && analysis.risk_score > riskScore) {
          riskScore = Math.max(riskScore, analysis.risk_score);
        }

        if (analysis.verdict === 'CRITICAL_MALICIOUS' || analysis.verdict === 'HIGH_RISK') {
          categories.push('MALICIOUS_PAYLOAD');
          threatReasons.push(
            `Downloaded binary (${dl.suggested_filename}) flagged as ${analysis.verdict} (Risk: ${analysis.risk_score})`
          );
        }

        if (analysis.extracted_archive_info?.decrypted_successfully) {
          categories.push('ENCRYPTED_ARCHIVE_BYPASS');
          threatReasons.push(
            `Decrypted password-protected archive using DOM password (${analysis.extracted_archive_info.password_used}) revealing malicious payload.`
          );
        }
      }

      if (dl.is_unprovoked_drive_by) {
        riskScore = 100;
        categories.push('DRIVE_BY_DOWNLOAD');
        threatReasons.push(
          `Unprompted drive-by download triggered without authentic user gesture (${dl.suggested_filename}).`
        );
      }
    }

    // 2. Evaluate Crash Triage
    if (crashReport.classification === 'CRITICAL_RISK_EXPLOIT') {
      riskScore = 100;
      categories.push('BROWSER_CRASHER_EXPLOIT');
      threatReasons.push(
        'Reproducible browser-crasher memory exploit verified across dual-node test harness (SIGSEGV).'
      );
    } else if (crashReport.classification === 'CRITICAL_RISK_OOM') {
      riskScore = Math.max(riskScore, 95);
      categories.push('MEMORY_EXHAUSTION_DOS');
      threatReasons.push(
        'Reproducible V8 heap memory exhaustion (OOM) verified across dual-node test harness.'
      );
    } else if (crashReport.classification === 'SUSPICIOUS_UNSTABLE') {
      riskScore = Math.max(riskScore, 60);
      categories.push('BROWSER_INSTABILITY');
      threatReasons.push(
        'Browser renderer crashed during page inspection with inconsistent re-test outcome.'
      );
    }

    // 3. Evaluate Contextual Intent Hijacking
    for (const intent of intents) {
      if (intent.threat_severity === 'CRITICAL') {
        riskScore = Math.max(riskScore, 90);
        categories.push('MALICIOUS_INTENT_HIJACK');
        threatReasons.push(intent.reason);
      } else if (intent.threat_severity === 'MEDIUM') {
        riskScore = Math.max(riskScore, 40);
        categories.push('SUSPICIOUS_INTENT');
        threatReasons.push(intent.reason);
      }
    }

    // 4. Evaluate Redirect Chain & Cloaking
    if (redirectChain.is_cloaked) {
      riskScore = Math.max(riskScore, riskScore + 35);
      categories.push('CLOAKED_REDIRECT_CHAIN');
      threatReasons.push(
        `Traffic Distribution System (TDS) detected: Depth=${redirectChain.depth}, Cross-TLD Hops=${redirectChain.cross_tld_hops}.`
      );
    }
    if (redirectChain.high_risk_tld_detected) {
      riskScore = Math.max(riskScore, riskScore + 25);
      categories.push('HIGH_RISK_TLD');
      threatReasons.push('Redirect chain traverses known high-abuse / malicious top-level domains.');
    }

    // 5. Evaluate DOM Phishing & Anti-Bot Shields
    if (domPhishingDetected && redirectChain.depth > 0) {
      riskScore = Math.max(riskScore, 85);
      categories.push('CREDENTIAL_PHISHING');
      threatReasons.push('Deceptive credential harvesting login / OTP form discovered at destination.');
    }

    if (antiAnalysisShields.length > 0) {
      riskScore = Math.max(riskScore, 35);
      categories.push('ANTI_ANALYSIS_SHIELD');
      threatReasons.push(`Anti-bot challenge shield present (${antiAnalysisShields.join(', ')}).`);
    }

    // 6. Evaluate Stage 2 Semantic Page & DOM AI Intent
    if (
      aiPageIntent &&
      aiPageIntent.predicted_class !== 'benign_content' &&
      aiPageIntent.threat_probability >= 0.75
    ) {
      if (aiPageIntent.predicted_class === 'credential_phishing') {
        domPhishingDetected = true;
        riskScore = Math.max(riskScore, Math.round(aiPageIntent.threat_probability * 90));
        categories.push('CREDENTIAL_PHISHING');
        threatReasons.push(
          `AI Page Intent classified rendered DOM as credential phishing (${Math.round(aiPageIntent.threat_probability * 100)}% confidence).`
        );
      } else if (aiPageIntent.predicted_class === 'malware_apk_lure') {
        riskScore = Math.max(riskScore, Math.round(aiPageIntent.threat_probability * 88));
        categories.push('MALWARE_APK_LURE');
        threatReasons.push(
          `AI Page Intent detected social-engineering APK/malware lure (${Math.round(aiPageIntent.threat_probability * 100)}% confidence).`
        );
      } else if (aiPageIntent.predicted_class === 'financial_or_support_scam') {
        riskScore = Math.max(riskScore, Math.round(aiPageIntent.threat_probability * 85));
        categories.push('FINANCIAL_OR_SUPPORT_SCAM');
        threatReasons.push(
          `AI Page Intent detected financial/UPI or tech-support scam (${Math.round(aiPageIntent.threat_probability * 100)}% confidence).`
        );
      }
    }

    // Clamp score
    riskScore = Math.min(100, Math.max(0, Math.round(riskScore)));

    // Categorize final verdict string
    let finalVerdict: ThreatVerdict = 'SAFE';
    let severity: ThreatSeverity = 'SAFE';

    if (riskScore >= 80) {
      finalVerdict = 'CRITICAL_MALICIOUS';
      severity = 'CRITICAL';
    } else if (riskScore >= 50) {
      finalVerdict = 'HIGH_RISK';
      severity = 'HIGH';
    } else if (riskScore >= 25) {
      finalVerdict = 'SUSPICIOUS';
      severity = 'MEDIUM';
    } else {
      finalVerdict = 'SAFE';
      severity = 'SAFE';
    }

    const executionTimeMs = Date.now() - this.startTime;

    return {
      url: initialUrl,
      final_url: finalUrl,
      verdict: finalVerdict,
      risk_score: riskScore,
      severity,
      confidence: riskScore > 0 ? 0.95 : 0.90,
      execution_time_ms: executionTimeMs,
      threat_reasons: threatReasons,
      categories: Array.from(new Set(categories)),
      redirect_chain: redirectChain,
      downloads,
      dom_exploration: {
        scanned_ctas: scannedCtas,
        clicked_cta: clickedCta,
        unhidden_iframes: unhiddenIframes,
      },
      intents_trapped: intents,
      crash_triage: crashReport,
      dom_passwords_found: domPasswords,
      virtual_time_warp: {
        phase1_grace_ms: CONFIG.phase1GraceMs,
        phase2_warp_ms: CONFIG.phase2WarpMs,
        timers_drained: timersDrained,
        enabled: !isSensitiveAuth,
      },
      dom_phishing_detected: domPhishingDetected,
      sensitive_auth_url: isSensitiveAuth,
      anti_analysis_shields: antiAnalysisShields,
      ai_page_intent: aiPageIntent,
    };
  }
}
