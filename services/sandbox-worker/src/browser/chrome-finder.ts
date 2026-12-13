import fs from 'fs';
import path from 'path';
import os from 'os';
import { execSync } from 'child_process';
import { logger } from '../utils/logger.js';

let cachedChromePath: string | null = null;

export function findChromeExecutable(): string {
  if (cachedChromePath && fs.existsSync(cachedChromePath)) {
    return cachedChromePath;
  }

  // 1. Explicit environment variables
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    cachedChromePath = process.env.CHROME_PATH;
    logger.info(`Using Chrome binary from CHROME_PATH: ${cachedChromePath}`);
    return cachedChromePath;
  }

  if (process.env.PUPPETEER_EXECUTABLE_PATH && fs.existsSync(process.env.PUPPETEER_EXECUTABLE_PATH)) {
    cachedChromePath = process.env.PUPPETEER_EXECUTABLE_PATH;
    logger.info(`Using Chrome binary from PUPPETEER_EXECUTABLE_PATH: ${cachedChromePath}`);
    return cachedChromePath;
  }

  // 2. Playwright cached binaries in user home directory
  const homeDir = os.homedir();
  const playwrightDir = path.join(homeDir, '.cache', 'ms-playwright');
  if (fs.existsSync(playwrightDir)) {
    try {
      const entries = fs.readdirSync(playwrightDir);
      for (const entry of entries) {
        if (entry.startsWith('chromium-')) {
          const candidate = path.join(playwrightDir, entry, 'chrome-linux', 'chrome');
          if (fs.existsSync(candidate)) {
            cachedChromePath = candidate;
            logger.info(`Discovered Chrome binary in Playwright cache: ${cachedChromePath}`);
            return cachedChromePath;
          }
        }
      }
    } catch (err) {
      logger.debug('Error scanning ms-playwright directory:', err);
    }
  }

  // 3. Common system binary paths
  const standardPaths = [
    '/usr/bin/google-chrome-stable',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium-browser',
    '/usr/bin/chromium',
    '/snap/bin/chromium',
    '/usr/local/bin/chrome',
    '/usr/local/bin/chromium',
  ];

  for (const p of standardPaths) {
    if (fs.existsSync(p)) {
      cachedChromePath = p;
      logger.info(`Discovered standard system Chrome binary: ${cachedChromePath}`);
      return cachedChromePath;
    }
  }

  // 4. Try `which` command resolution
  const binariesToTest = ['chromium', 'chromium-browser', 'google-chrome-stable', 'google-chrome'];
  for (const bin of binariesToTest) {
    try {
      const resolved = execSync(`which ${bin} 2>/dev/null`, { encoding: 'utf8' }).trim();
      if (resolved && fs.existsSync(resolved)) {
        cachedChromePath = resolved;
        logger.info(`Discovered Chrome via which ${bin}: ${cachedChromePath}`);
        return cachedChromePath;
      }
    } catch {
      // Continue to next binary candidate
    }
  }

  throw new Error(
    'Unable to find Chrome or Chromium executable. Set CHROME_PATH or PUPPETEER_EXECUTABLE_PATH.'
  );
}
