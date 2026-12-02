import {
  RISK_THRESHOLD_PHISHING,
  RISK_THRESHOLD_SUSPICIOUS,
  STAGE_A_AMBIGUOUS_HIGH,
  STAGE_A_AMBIGUOUS_LOW,
} from '../shared/constants';
import type { AnalysisPayload, RiskAssessment, RiskReason, Verdict } from '../shared/types';
import { SemanticRunner } from './semantic_runner';
import { TabularRunner } from './tabular_runner';

export interface InferencePipelineDeps {
  predictTabular: (features: number[]) => Promise<{ probability: number; latencyMs: number; provider: string }>;
  predictSemantic: (url: string, text: string) => Promise<{ probability: number; latencyMs: number; provider: string }>;
}

export function buildRiskReasons(
  featureMap: Record<string, number>,
  stageAScore: number,
  stageBScore: number | null,
): RiskReason[] {
  const reasons: RiskReason[] = [];

  if ((featureMap.late_injected_form_count ?? 0) > 0) {
    reasons.push({
      code: 'LATE_INJECTED_FORM',
      label: 'Dynamic Cloaked Login Form',
      detail: 'A login or password form was dynamically injected after initial page load.',
      severity: 'high',
    });
  }

  if ((featureMap.has_hidden_overlay_modal ?? 0) > 0) {
    reasons.push({
      code: 'OVERLAY_CREDENTIAL_MODAL',
      label: 'Overlay Credential Modal',
      detail: 'A floating high-priority modal overlay is requesting sensitive inputs.',
      severity: 'high',
    });
  }

  if ((featureMap.cross_origin_form_action ?? 0) > 0) {
    reasons.push({
      code: 'CROSS_ORIGIN_FORM',
      label: 'External Credential Destination',
      detail: 'The form submits entered credentials to an external domain.',
      severity: 'high',
    });
  }

  if ((featureMap.title_brand_mismatch ?? 0) > 0 || (featureMap.brand_in_subdomain_or_path ?? 0) > 0) {
    reasons.push({
      code: 'BRAND_IMPERSONATION',
      label: 'Brand Impersonation Signal',
      detail: 'Page title or URL references a protected brand not matching this domain.',
      severity: 'high',
    });
  }

  if ((featureMap.favicon_cross_origin ?? 0) > 0) {
    reasons.push({
      code: 'HOTLINKED_FAVICON',
      label: 'External Brand Favicon',
      detail: 'Site icon is hotlinked from a different domain, common in credential clones.',
      severity: 'medium',
    });
  }

  if ((featureMap.empty_or_js_form_action ?? 0) > 0 && (featureMap.num_password_inputs ?? 0) > 0) {
    reasons.push({
      code: 'JS_FORM_EXFIL',
      label: 'Script-Intercepted Password Form',
      detail: 'Password form lacks a standard server destination and relies on JS interception.',
      severity: 'medium',
    });
  }

  if ((featureMap.inline_script_obfuscation_score ?? 0) >= 0.4) {
    reasons.push({
      code: 'OBFUSCATED_SCRIPT',
      label: 'Obfuscated Inline JavaScript',
      detail: 'Page contains encoded/dynamic evaluation patterns often used to evade scanners.',
      severity: 'medium',
    });
  }

  if ((featureMap.credential_keyword_density ?? 0) >= 0.25 || (featureMap.urgency_countdown_present ?? 0) > 0) {
    reasons.push({
      code: 'SOCIAL_ENGINEERING',
      label: 'Urgent Account-Suspension Language',
      detail: 'Visible text uses high-pressure verification or countdown phishing cues.',
      severity: 'medium',
    });
  }

  if ((featureMap.has_punycode ?? 0) > 0 || (featureMap.has_ip_host ?? 0) > 0 || (featureMap.suspicious_tld ?? 0) > 0) {
    reasons.push({
      code: 'SUSPICIOUS_HOST',
      label: 'High-Risk Host Characteristics',
      detail: 'URL uses an IP address, homograph encoding, or high-abuse top-level domain.',
      severity: 'medium',
    });
  }

  if (stageBScore !== null && stageBScore >= 0.65) {
    reasons.push({
      code: 'SEMANTIC_MODEL_ALERT',
      label: 'AI Semantic Intent Detection',
      detail: `On-device transformer scored page language at ${Math.round(stageBScore * 100)}% phishing intent.`,
      severity: 'high',
    });
  }

  if (reasons.length === 0 && stageAScore >= RISK_THRESHOLD_SUSPICIOUS) {
    reasons.push({
      code: 'TABULAR_ANOMALY',
      label: 'Combined Structural & Behavioral Anomaly',
      detail: `LightGBM classifier flagged combined URL/DOM risk (${Math.round(stageAScore * 100)}%).`,
      severity: 'medium',
    });
  }

  return reasons;
}

export function shouldRunStageB(stageAScore: number, payload: AnalysisPayload): boolean {
  const hasVisibleText = payload.visibleText.trim().length >= 20;
  if (!hasVisibleText) return false;

  const isAmbiguous =
    stageAScore >= STAGE_A_AMBIGUOUS_LOW && stageAScore <= STAGE_A_AMBIGUOUS_HIGH;
  const hasDynamicCredentialSurface =
    (payload.featureMap.num_password_inputs ?? 0) > 0 ||
    (payload.featureMap.late_injected_form_count ?? 0) > 0 ||
    (payload.featureMap.has_hidden_overlay_modal ?? 0) > 0;
  const hasBrandOrHostSignal =
    (payload.featureMap.brand_in_subdomain_or_path ?? 0) > 0 ||
    (payload.featureMap.title_brand_mismatch ?? 0) > 0 ||
    (payload.featureMap.has_punycode ?? 0) > 0 ||
    (payload.featureMap.has_at_symbol ?? 0) > 0 ||
    (payload.featureMap.suspicious_tld ?? 0) > 0;

  return isAmbiguous || hasDynamicCredentialSurface || hasBrandOrHostSignal;
}

export async function evaluateWithCascade(
  payload: AnalysisPayload,
  deps: InferencePipelineDeps,
): Promise<RiskAssessment> {
  const totalStart = performance.now();

  const stageA = await deps.predictTabular(payload.features);
  let stageBScore: number | null = null;
  let stageBMs: number | null = null;
  let stageBInvoked = false;
  let provider = stageA.provider;

  if (shouldRunStageB(stageA.probability, payload)) {
    const stageB = await deps.predictSemantic(payload.url, payload.visibleText);
    stageBScore = stageB.probability;
    stageBMs = stageB.latencyMs;
    stageBInvoked = true;
    provider = `${stageA.provider}+${stageB.provider}`;
  }

  // Risk fusion: Stage A captures structural/behavioral signals; Stage B refines ambiguous/credential intent
  let riskScore = stageA.probability;
  if (stageBScore !== null) {
    riskScore = 0.58 * stageA.probability + 0.42 * stageBScore;
    // Strong consensus boost when dynamic cloaking + semantic threat co-occur
    const hasCloaking =
      (payload.featureMap.late_injected_form_count ?? 0) > 0 &&
      (payload.featureMap.has_hidden_overlay_modal ?? 0) > 0;
    if (hasCloaking && stageBScore >= 0.65) {
      riskScore = Math.max(riskScore, 0.85);
    }
  }

  // Lexical & impersonation guardrails for step-1 / redirect / URL-based phishing
  const f = payload.featureMap;
  const brandSignal = (f.brand_in_subdomain_or_path ?? 0) > 0 || (f.title_brand_mismatch ?? 0) > 0;
  const highRiskHost =
    (f.suspicious_tld ?? 0) > 0 || (f.has_punycode ?? 0) > 0 || (f.has_at_symbol ?? 0) > 0;
  const strongSocialEng =
    (f.credential_keyword_density ?? 0) >= 0.25 || (f.urgency_countdown_present ?? 0) > 0;

  if ((f.has_at_symbol ?? 0) > 0 && (brandSignal || (f.suspicious_tld ?? 0) > 0)) {
    riskScore = Math.max(riskScore, 0.80);
  } else if (
    brandSignal &&
    (highRiskHost || (f.cross_origin_form_action ?? 0) > 0 || (f.is_https ?? 1) === 0 || strongSocialEng)
  ) {
    riskScore = Math.max(riskScore, 0.78);
  } else if (
    brandSignal ||
    (f.has_punycode ?? 0) > 0 ||
    ((f.suspicious_tld ?? 0) > 0 && ((f.is_https ?? 1) === 0 || strongSocialEng || (f.num_password_inputs ?? 0) > 0))
  ) {
    riskScore = Math.max(riskScore, 0.62);
  } else if (
    strongSocialEng &&
    ((f.empty_or_js_form_action ?? 0) > 0 ||
      (f.cross_origin_form_action ?? 0) > 0 ||
      (f.is_https ?? 1) === 0 ||
      (f.num_hidden_inputs ?? 0) > 0)
  ) {
    riskScore = Math.max(riskScore, 0.60);
  }

  riskScore = Math.max(0, Math.min(1, riskScore));

  let verdict: Verdict = 'safe';
  if (riskScore >= RISK_THRESHOLD_PHISHING) {
    verdict = 'phishing';
  } else if (riskScore >= RISK_THRESHOLD_SUSPICIOUS) {
    verdict = 'suspicious';
  }

  const reasons = buildRiskReasons(payload.featureMap, stageA.probability, stageBScore);
  const totalMs = performance.now() - totalStart;

  return {
    url: payload.url,
    hostname: payload.hostname,
    riskScore,
    stageAScore: stageA.probability,
    stageBScore,
    verdict,
    reasons,
    metrics: {
      stageAMs: stageA.latencyMs,
      stageBMs,
      totalMs,
      executionProvider: provider,
      stageBInvoked,
    },
    timestamp: Date.now(),
    blockedByDefault: verdict === 'phishing' || verdict === 'suspicious',
  };
}

export class TwoStageInferenceEngine {
  private readonly tabular = new TabularRunner();
  private readonly semantic = new SemanticRunner();
  private evalQueue: Promise<unknown> = Promise.resolve();

  public async warmup(): Promise<void> {
    await Promise.all([this.tabular.warmup(), this.semantic.warmup()]);
  }

  public evaluate(payload: AnalysisPayload): Promise<RiskAssessment> {
    // Serialize ONNX Runtime Web WASM calls across tabs to prevent concurrent session.run() deadlocks
    const next = this.evalQueue.then(() =>
      evaluateWithCascade(payload, {
        predictTabular: (features) => this.tabular.predict(features),
        predictSemantic: (url, text) => this.semantic.predict(url, text),
      }),
    );
    this.evalQueue = next.catch(() => undefined);
    return next;
  }
}
