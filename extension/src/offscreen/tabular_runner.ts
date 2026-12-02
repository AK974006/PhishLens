import * as ort from 'onnxruntime-web';
import { NUM_FEATURES } from '../shared/features_spec';

export interface TabularPrediction {
  probability: number;
  latencyMs: number;
  provider: string;
}

export class TabularRunner {
  private session: ort.InferenceSession | null = null;
  private initPromise: Promise<void> | null = null;
  private activeProvider = 'wasm';

  public async warmup(): Promise<void> {
    if (this.session) return;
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
    if (typeof chrome !== 'undefined' && chrome.runtime?.getURL) {
      ort.env.wasm.wasmPaths = chrome.runtime.getURL('ort-wasm/');
    }
    ort.env.wasm.numThreads = 1;
    ort.env.wasm.simd = true;

    const modelUrl =
      typeof chrome !== 'undefined' && chrome.runtime?.getURL
        ? chrome.runtime.getURL('models/tabular_model.onnx')
        : '/models/tabular_model.onnx';

    const hasWebGpu = typeof navigator !== 'undefined' && 'gpu' in navigator;
    if (hasWebGpu) {
      try {
        this.session = await ort.InferenceSession.create(modelUrl, {
          executionProviders: ['webgpu', 'wasm'],
          graphOptimizationLevel: 'all',
        });
        this.activeProvider = 'webgpu';
        await this.runWarmupInference();
        return;
      } catch {
        // Fall through to pure WASM backend
      }
    }

    this.session = await ort.InferenceSession.create(modelUrl, {
      executionProviders: ['wasm'],
      graphOptimizationLevel: 'all',
    });
    this.activeProvider = 'wasm';
    await this.runWarmupInference();
  }

  private async runWarmupInference(): Promise<void> {
    if (!this.session) return;
    const inputName = this.session.inputNames[0] ?? 'float_input';
    const zeros = new Float32Array(NUM_FEATURES);
    const tensor = new ort.Tensor('float32', zeros, [1, NUM_FEATURES]);
    await this.session.run({ [inputName]: tensor });
  }

  public async predict(features: number[]): Promise<TabularPrediction> {
    await this.warmup();
    if (!this.session) {
      throw new Error('Tabular ONNX session failed to initialize');
    }

    const padded = new Float32Array(NUM_FEATURES);
    for (let i = 0; i < NUM_FEATURES; i += 1) {
      const v = features[i];
      padded[i] = Number.isFinite(v) ? v : 0;
    }

    const inputName = this.session.inputNames[0] ?? 'float_input';
    const tensor = new ort.Tensor('float32', padded, [1, NUM_FEATURES]);

    const t0 = performance.now();
    const outputs = await this.session.run({ [inputName]: tensor });
    const latencyMs = performance.now() - t0;

    // onnxmltools LightGBM classifier outputs [label, probabilities]
    const probOutputName =
      this.session.outputNames.find((n) => n.toLowerCase().includes('prob')) ??
      this.session.outputNames[1] ??
      this.session.outputNames[0];

    const probTensor = outputs[probOutputName];
    const data = probTensor.data as Float32Array | number[];
    const phishingProb = data.length >= 2 ? Number(data[1]) : Number(data[0] ?? 0);

    return {
      probability: Math.max(0, Math.min(1, phishingProb)),
      latencyMs,
      provider: this.activeProvider,
    };
  }
}
