import {
  AutoModelForSequenceClassification,
  AutoTokenizer,
  env,
} from '@huggingface/transformers';

export interface SemanticPrediction {
  probability: number;
  latencyMs: number;
  provider: string;
}

type TokenizerInstance = Awaited<ReturnType<typeof AutoTokenizer.from_pretrained>>;
type ClassifierInstance = Awaited<
  ReturnType<typeof AutoModelForSequenceClassification.from_pretrained>
>;

export class SemanticRunner {
  private tokenizer: TokenizerInstance | null = null;
  private model: ClassifierInstance | null = null;
  private initPromise: Promise<void> | null = null;
  private activeProvider = 'wasm';

  public async warmup(): Promise<void> {
    if (this.tokenizer && this.model) return;
    if (this.initPromise) {
      await this.initPromise;
      return;
    }

    this.initPromise = this.initialize().finally(() => {
      this.initPromise = null;
    });
    await this.initPromise;
  }

  private async initialize(): Promise<void> {
    env.allowRemoteModels = false;
    env.allowLocalModels = true;

    if (typeof chrome !== 'undefined' && chrome.runtime?.getURL) {
      env.localModelPath = chrome.runtime.getURL('models/');
      if (env.backends?.onnx?.wasm) {
        env.backends.onnx.wasm.wasmPaths = chrome.runtime.getURL('ort-wasm/');
        env.backends.onnx.wasm.numThreads = 1;
      }
    }

    const modelId = 'semantic';
    this.tokenizer = await AutoTokenizer.from_pretrained(modelId, {
      local_files_only: true,
    });

    // INT8 dynamically quantized (QInt8) ONNX graphs execute accurately and fastest
    // on WASM SIMD (< 25 ms), avoiding WebGPU QInt8 kernel fallback overhead.
    this.model = await AutoModelForSequenceClassification.from_pretrained(modelId, {
      local_files_only: true,
      dtype: 'q8',
      device: 'wasm',
    });
    this.activeProvider = 'wasm-q8';

    // Run one tiny warmup pass so JIT/WASM allocations occur before page scans
    const warmEncoded = await this.tokenizer('warmup', {
      truncation: true,
      padding: true,
      max_length: 16,
    });
    await this.model(warmEncoded);
  }

  public async predict(url: string, visibleText: string): Promise<SemanticPrediction> {
    await this.warmup();
    if (!this.tokenizer || !this.model) {
      throw new Error('Semantic INT8 model failed to initialize');
    }

    const normalizedText = visibleText.replace(/\s+/g, ' ').trim().slice(0, 1200);
    const inputText = `url: ${url} | content: ${normalizedText}`;

    const t0 = performance.now();
    const encoded = await this.tokenizer(inputText, {
      truncation: true,
      padding: true,
      max_length: 128,
    });

    const outputs = (await this.model(encoded)) as { logits?: { data: Float32Array | number[] } };
    const latencyMs = performance.now() - t0;

    const logits = outputs.logits?.data;
    if (!logits || logits.length < 2) {
      return { probability: 0.5, latencyMs, provider: this.activeProvider };
    }

    const l0 = Number(logits[0]);
    const l1 = Number(logits[1]);
    const maxL = Math.max(l0, l1);
    const e0 = Math.exp(l0 - maxL);
    const e1 = Math.exp(l1 - maxL);
    const phishingProb = e1 / (e0 + e1);

    return {
      probability: Math.max(0, Math.min(1, phishingProb)),
      latencyMs,
      provider: this.activeProvider,
    };
  }
}
