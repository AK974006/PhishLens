import { describe, expect, it, vi } from 'vitest';
import { evaluateWithCascade, shouldRunStageB } from '../../src/offscreen/pipeline';
import { NUM_FEATURES } from '../../src/shared/features_spec';
import type { AnalysisPayload } from '../../src/shared/types';

function makePayload(overrides: Partial<AnalysisPayload> = {}): AnalysisPayload {
  return {
    url: 'https://example.com/login',
    hostname: 'example.com',
    title: 'Example Sign In',
    features: new Array<number>(NUM_FEATURES).fill(0),
    featureMap: {},
    visibleText: 'Sign in to your account to manage settings and view notifications.',
    triggerReason: 'initial',
    timestamp: Date.now(),
    ...overrides,
  };
}

describe('Two-stage ONNX cascade logic', () => {
  it('skips Stage B when Stage A is confidently benign and no dynamic login surface exists', async () => {
    const predictTabular = vi.fn().mockResolvedValue({
      probability: 0.05,
      latencyMs: 3.2,
      provider: 'wasm',
    });
    const predictSemantic = vi.fn();

    const result = await evaluateWithCascade(
      makePayload({ visibleText: 'Documentation homepage with release notes.' }),
      { predictTabular, predictSemantic },
    );

    expect(predictSemantic).not.toHaveBeenCalled();
    expect(result.verdict).toBe('safe');
    expect(result.metrics.stageBInvoked).toBe(false);
    expect(result.blockedByDefault).toBe(false);
  });

  it('invokes Stage B for ambiguous scores and escalates dynamic cloaked phishing', async () => {
    const payload = makePayload({
      url: 'https://portal-doc-view.xyz/invoice',
      hostname: 'portal-doc-view.xyz',
      visibleText:
        'Security Alert: Your Microsoft password expired. Verify your account within 24 hours.',
      featureMap: {
        late_injected_form_count: 1,
        has_hidden_overlay_modal: 1,
        title_brand_mismatch: 1,
        credential_keyword_density: 0.75,
      },
    });

    expect(shouldRunStageB(0.52, payload)).toBe(true);

    const predictTabular = vi.fn().mockResolvedValue({
      probability: 0.64,
      latencyMs: 4.1,
      provider: 'wasm',
    });
    const predictSemantic = vi.fn().mockResolvedValue({
      probability: 0.91,
      latencyMs: 32.4,
      provider: 'wasm-q8',
    });

    const result = await evaluateWithCascade(payload, { predictTabular, predictSemantic });

    expect(predictSemantic).toHaveBeenCalledTimes(1);
    expect(result.metrics.stageBInvoked).toBe(true);
    expect(result.verdict).toBe('phishing');
    expect(result.blockedByDefault).toBe(true);
    expect(result.riskScore).toBeGreaterThanOrEqual(0.75);
    expect(result.reasons.some((r) => r.code === 'LATE_INJECTED_FORM')).toBe(true);
    expect(result.reasons.some((r) => r.code === 'SEMANTIC_MODEL_ALERT')).toBe(true);
  });
});
