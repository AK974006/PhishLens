export type TriggerReason = 'initial' | 'mutation' | 'interaction' | 'manual';

export type Verdict = 'safe' | 'suspicious' | 'phishing' | 'trusted';

export interface RiskReason {
  code: string;
  label: string;
  detail: string;
  severity: 'high' | 'medium' | 'low';
}

export interface StageMetrics {
  stageAMs: number;
  stageBMs: number | null;
  totalMs: number;
  executionProvider: string;
  stageBInvoked: boolean;
}

export interface AnalysisPayload {
  url: string;
  hostname: string;
  title: string;
  features: number[];
  featureMap: Record<string, number>;
  visibleText: string;
  triggerReason: TriggerReason;
  timestamp: number;
}

export interface RiskAssessment {
  url: string;
  hostname: string;
  riskScore: number;
  stageAScore: number;
  stageBScore: number | null;
  verdict: Verdict;
  reasons: RiskReason[];
  metrics: StageMetrics;
  timestamp: number;
  blockedByDefault: boolean;
}

export interface AllowlistEntry {
  hostname: string;
  addedAt: number;
  note?: string;
}

export type ExtensionMessage =
  | { type: 'ANALYZE_PAGE'; payload: AnalysisPayload }
  | { type: 'SCAN_URL'; payload: AnalysisPayload }
  | { type: 'OFFSCREEN_INFER'; payload: AnalysisPayload }
  | { type: 'OFFSCREEN_WARMUP' }
  | { type: 'TRUST_SITE'; hostname: string; note?: string }
  | { type: 'REMOVE_TRUSTED_SITE'; hostname: string }
  | { type: 'GET_TAB_ASSESSMENT'; tabId?: number }
  | { type: 'GET_ALLOWLIST' }
  | { type: 'PING_OFFSCREEN' };
