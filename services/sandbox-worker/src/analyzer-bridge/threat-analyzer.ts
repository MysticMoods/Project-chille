import { execFile } from 'child_process';
import { promisify } from 'util';
import fs from 'fs';
import { CONFIG } from '../config.js';
import { logger } from '../utils/logger.js';
import { ThreatAnalyzerResult } from '../types/index.js';

const execFileAsync = promisify(execFile);

export interface AnalyzeOptions {
  deliveryVector?: 'drive_by' | 'deceptive' | 'explicit';
  domText?: string;
  targetSdk?: number;
}

export async function runThreatAnalyzer(
  filePath: string,
  options: AnalyzeOptions = {}
): Promise<ThreatAnalyzerResult | null> {
  if (!fs.existsSync(filePath)) {
    logger.warn(`Threat analyzer target file does not exist: ${filePath}`);
    return null;
  }

  const analyzerBin = CONFIG.threatAnalyzerPath;
  if (!fs.existsSync(analyzerBin)) {
    logger.error(`Threat analyzer CLI script not found at: ${analyzerBin}`);
    return null;
  }

  const args: string[] = [analyzerBin, filePath, '--json'];

  if (options.deliveryVector) {
    args.push('--delivery', options.deliveryVector);
  }

  if (options.domText && options.domText.trim().length > 0) {
    // Truncate domText to 20,000 characters to prevent argument overflow
    const safeDomText = options.domText.slice(0, 20000);
    args.push('--dom-text', safeDomText);
  }

  if (options.targetSdk) {
    args.push('--target-sdk', options.targetSdk.toString());
  }

  try {
    logger.info(`Invoking Threat Analyzer for ${filePath} (delivery: ${options.deliveryVector || 'explicit'})...`);
    const { stdout, stderr } = await execFileAsync('python3', args, {
      maxBuffer: 10 * 1024 * 1024,
      timeout: 10000,
    });

    if (stderr && stderr.trim().length > 0) {
      logger.debug(`Threat analyzer stderr output: ${stderr}`);
    }

    const result = JSON.parse(stdout.trim()) as ThreatAnalyzerResult;
    return result;
  } catch (err: unknown) {
    logger.error(`Failed to analyze threat payload at ${filePath}:`, err);
    return null;
  }
}
