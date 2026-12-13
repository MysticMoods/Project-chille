import { CONFIG } from '../config.js';

export function getHardenedChromiumFlags(customUserAgent?: string): string[] {
  const ua = customUserAgent || CONFIG.mobileProfile.userAgent;

  return [
    '--headless=new',
    '--disable-gpu',
    '--disable-software-rasterizer',
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--disable-setuid-sandbox',

    // Mobile Hardware Profile & Touchscreen Emulation
    `--user-agent=${ua}`,
    `--window-size=${CONFIG.mobileProfile.viewport.width},${CONFIG.mobileProfile.viewport.height}`,
    `--device-scale-factor=${CONFIG.mobileProfile.viewport.deviceScaleFactor}`,
    '--touch-events=enabled',
    '--enable-viewport',

    // Performance Optimization & Background Throttling Disablement
    '--disable-background-timer-throttling',
    '--disable-backgrounding-occluded-windows',
    '--disable-renderer-backgrounding',
    '--disable-background-networking',
    '--disable-ipc-flooding-protection',
    '--disable-hang-monitor',
    '--disable-client-side-phishing-detection',
    '--disable-default-apps',
    '--disable-sync',
    '--disable-translate',
    '--metrics-recording-only',
    '--no-first-run',
    '--safebrowsing-disable-auto-update',

    // Audio & Media Nullification
    '--mute-audio',
    '--disable-speech-api',
    '--disable-audio-output',

    // Process & V8 Limits
    '--renderer-process-limit=2',
    '--js-flags=--max-old-space-size=256 --stack-size=1024',

    // Mobile Digitizer Pointer Emulation
    '--blink-settings=primaryHoverType=0,primaryPointerType=4,availableHoverTypes=0,availablePointerTypes=4',

    // Testing and SSL Tolerance
    '--ignore-certificate-errors',
    '--allow-running-insecure-content',
  ];
}
