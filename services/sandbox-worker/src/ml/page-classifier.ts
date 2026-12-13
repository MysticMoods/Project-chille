import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as ort from 'onnxruntime-node';
import {
  extractDomStructuralFeatures,
  formatPageText,
  NUM_DOM_FEATURES,
  PAGE_CLASSES,
  PageDomSnapshot,
  PageIntentClass,
  STAGE2_MAX_SEQ_LEN,
  WordPieceTokenizer,
} from './page-features.js';

export interface AiPageIntent {
  model_version: string;
  predicted_class: PageIntentClass;
  threat_probability: number;
  risk_score: number;
  probabilities: Record<PageIntentClass, number>;
  inference_ms: number;
}

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_MODEL_PATH = path.resolve(
  THIS_DIR,
  '../../../page-classifier/artifacts/page_intent_int8.onnx'
);
const DEFAULT_VOCAB_PATH = path.resolve(
  THIS_DIR,
  '../../../page-classifier/artifacts/vocab.txt'
);

export class PageIntentClassifier {
  private static instance: PageIntentClassifier | null = null;
  private readonly modelPath: string;
  private readonly vocabPath: string;
  private runtimePromise: Promise<{
    session: ort.InferenceSession;
    tokenizer: WordPieceTokenizer;
  } | null> | null = null;

  constructor(modelPath?: string, vocabPath?: string) {
    this.modelPath = modelPath || process.env.CHILLE_PAGE_MODEL_PATH || DEFAULT_MODEL_PATH;
    this.vocabPath = vocabPath || process.env.CHILLE_PAGE_VOCAB_PATH || DEFAULT_VOCAB_PATH;
  }

  public static getInstance(): PageIntentClassifier {
    if (!PageIntentClassifier.instance) {
      PageIntentClassifier.instance = new PageIntentClassifier();
    }
    return PageIntentClassifier.instance;
  }

  public isAvailable(): boolean {
    return fs.existsSync(this.modelPath) && fs.existsSync(this.vocabPath);
  }

  private getRuntime(): Promise<{
    session: ort.InferenceSession;
    tokenizer: WordPieceTokenizer;
  } | null> {
    if (!this.runtimePromise) {
      this.runtimePromise = (async () => {
        if (!this.isAvailable()) return null;
        const vocabText = fs.readFileSync(this.vocabPath, 'utf-8');
        const tokenizer = new WordPieceTokenizer(vocabText);
        const session = await ort.InferenceSession.create(this.modelPath, {
          executionProviders: ['cpu'],
          intraOpNumThreads: 2,
        });
        return { session, tokenizer };
      })();
    }
    return this.runtimePromise;
  }

  public async classify(snapshot: PageDomSnapshot): Promise<AiPageIntent | null> {
    const rt = await this.getRuntime();
    if (!rt) return null;

    const start = performance.now();
    const formatted = formatPageText(snapshot);
    const { inputIds, attentionMask } = rt.tokenizer.encode(formatted, STAGE2_MAX_SEQ_LEN);
    const domVec = extractDomStructuralFeatures(snapshot);

    const outputs = await rt.session.run({
      input_ids: new ort.Tensor('int64', inputIds, [1, STAGE2_MAX_SEQ_LEN]),
      attention_mask: new ort.Tensor('int64', attentionMask, [1, STAGE2_MAX_SEQ_LEN]),
      dom_features: new ort.Tensor('float32', domVec, [1, NUM_DOM_FEATURES]),
    });

    const data = outputs.probabilities.data as Float32Array;
    let bestIdx = 0;
    let bestProb = data[0] ?? 0;
    const probabilities = {} as Record<PageIntentClass, number>;

    for (let i = 0; i < PAGE_CLASSES.length; i++) {
      const p = Number((data[i] ?? 0).toFixed(4));
      probabilities[PAGE_CLASSES[i]] = p;
      if ((data[i] ?? 0) > bestProb) {
        bestProb = data[i] ?? 0;
        bestIdx = i;
      }
    }

    const threatProb = Math.min(1, Math.max(0, Number((1 - (data[0] ?? 0)).toFixed(4))));
    return {
      model_version: 'HybridPageClassifier-MiniLM-INT8-1.0.0',
      predicted_class: PAGE_CLASSES[bestIdx],
      threat_probability: threatProb,
      risk_score: Math.round(threatProb * 100),
      probabilities,
      inference_ms: Number((performance.now() - start).toFixed(2)),
    };
  }
}
