import test from 'node:test';
import assert from 'node:assert';
import puppeteer from 'puppeteer-core';
import { findChromeExecutable } from '../../src/browser/chrome-finder.js';
import { getHardenedChromiumFlags } from '../../src/browser/flags.js';
import { VIRTUAL_TIMER_INJECTION_SCRIPT } from '../../src/detonation/time-warp.js';

test('Two-Phase Virtual Time Warp - Injected script acceleration', async () => {
  try {
    const chromePath = findChromeExecutable();
    const browser = await puppeteer.launch({
      executablePath: chromePath,
      args: getHardenedChromiumFlags(),
      headless: true,
    });

    const page = await browser.newPage();
    await page.evaluateOnNewDocument(VIRTUAL_TIMER_INJECTION_SCRIPT);

    // Set up a page that schedules a 25-second timer
    const htmlContent = `
      <!DOCTYPE html>
      <html>
        <head><title>Timer Test</title></head>
        <body>
          <div id="status">pending</div>
          <script>
            const start = Date.now();
            window.timerExecuted = false;
            window.elapsedDelta = 0;
            setTimeout(function() {
              window.timerExecuted = true;
              window.elapsedDelta = Date.now() - start;
              document.getElementById('status').innerText = 'detonated';
            }, 25000); // 25,000ms delay
          </script>
        </body>
      </html>
    `;
    await page.goto(`data:text/html;charset=utf-8,${encodeURIComponent(htmlContent)}`);

    // Verify before warp: timer has not fired
    const beforeWarp = await page.evaluate(() => (window as any).timerExecuted);
    assert.strictEqual(beforeWarp, false);

    // Fast-forward virtual time by 60,000ms
    const warpResult = await page.evaluate(async () => {
      return await (window as unknown as { __chille_warp_time: (ms: number) => Promise<{ timers_drained: number }> }).__chille_warp_time(60000);
    });

    assert.strictEqual(warpResult.timers_drained >= 1, true);

    // Verify after warp: timer executed and delta is >= 25,000ms
    const afterWarp = await page.evaluate(() => ({
      executed: (window as any).timerExecuted,
      delta: (window as any).elapsedDelta,
    }));

    assert.strictEqual(afterWarp.executed, true);
    assert.strictEqual(afterWarp.delta >= 25000, true);

    await browser.close();
  } catch (e) {
    console.error('TIME-WARP TEST ERROR:', e);
    throw e;
  }
});
