import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as ort from 'onnxruntime-node';
import { ThreatVerdict } from '../types/index.js';
import {
  extractUrlFeatures,
  MAX_URL_LEN,
  NUM_STRUCTURAL_FEATURES,
  URL_CLASSES,
  UrlClass,
} from './url-features.js';

export interface AiUrlTriage {
  model_version: string;
  predicted_class: UrlClass;
  threat_probability: number;
  risk_score: number;
  verdict: ThreatVerdict;
  probabilities: Record<UrlClass, number>;
  signals: string[];
  inference_ms: number;
}

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_MODEL_PATH = path.resolve(
  THIS_DIR,
  '../../../url-classifier/artifacts/url_triage.onnx'
);

export class UrlTriageClassifier {
  private readonly modelPath: string;
  private sessionPromise: Promise<ort.InferenceSession | null> | null = null;

  constructor(modelPath?: string) {
    this.modelPath = modelPath || process.env.CHILLE_URL_MODEL_PATH || DEFAULT_MODEL_PATH;
  }

  public isAvailable(): boolean {
    return fs.existsSync(this.modelPath);
  }

  public async warmup(): Promise<boolean> {
    const sess = await this.getSession();
    if (!sess) return false;
    await this.classify('https://example.com/');
    return true;
  }

  private getSession(): Promise<ort.InferenceSession | null> {
    if (!this.sessionPromise) {
      this.sessionPromise = (async () => {
        if (!fs.existsSync(this.modelPath)) {
          return null;
        }
        return ort.InferenceSession.create(this.modelPath, {
          executionProviders: ['cpu'],
          intraOpNumThreads: 1,
        });
      })();
    }
    return this.sessionPromise;
  }

  public async classify(rawUrl: string): Promise<AiUrlTriage | null> {
    const session = await this.getSession();
    if (!session) return null;

    const start = performance.now();
    const encoded = extractUrlFeatures(rawUrl);

    const charTensor = new ort.Tensor('int64', encoded.charIds, [1, MAX_URL_LEN]);
    const structTensor = new ort.Tensor('float32', encoded.structural, [1, NUM_STRUCTURAL_FEATURES]);

    const outputs = await session.run({
      char_ids: charTensor,
      structural: structTensor,
    });

    const probsTensor = outputs.probabilities;
    const data = probsTensor.data as Float32Array;

    let bestIdx = 0;
    let bestProb = data[0] ?? 0;
    const probabilities = {} as Record<UrlClass, number>;
    for (let i = 0; i < URL_CLASSES.length; i++) {
      const val = Number((data[i] ?? 0).toFixed(4));
      probabilities[URL_CLASSES[i]] = val;
      if ((data[i] ?? 0) > bestProb) {
        bestProb = data[i] ?? 0;
        bestIdx = i;
      }
    }

    const threatProb = Math.min(1, Math.max(0, Number((1 - (data[0] ?? 0)).toFixed(4))));
    const riskScore = Math.round(threatProb * 100);
    let verdict: ThreatVerdict = 'SAFE';
    if (riskScore >= 80) {
      verdict = 'CRITICAL_MALICIOUS';
    } else if (riskScore >= 55) {
      verdict = 'MALICIOUS';
    } else if (riskScore >= 25) {
      verdict = 'SUSPICIOUS';
    }

    return {
      model_version: 'HybridUrlClassifier-1.0.0',
      predicted_class: URL_CLASSES[bestIdx],
      threat_probability: threatProb,
      risk_score: riskScore,
      verdict,
      probabilities,
      signals: encoded.signals,
      inference_ms: Number((performance.now() - start).toFixed(2)),
    };
  }
}
