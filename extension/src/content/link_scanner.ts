import { RISK_THRESHOLD_SUSPICIOUS } from '../shared/constants';
import { vectorizeFeatureMap } from '../shared/features_spec';
import type { AnalysisPayload, RiskAssessment } from '../shared/types';
import { BANNER_HOST_ID } from './dom_extractor';
import { extractLexicalFeatures } from './lexical';

export interface FlaggedLink {
  url: string;
  assessment: RiskAssessment;
}

export interface LinkScannerCallbacks {
  onRiskyLinkFound: (flagged: FlaggedLink) => void;
  onRiskyLinkClicked: (flagged: FlaggedLink, proceed: () => void) => void;
}

export class LinkScanner {
  private readonly scannedUrls = new Map<string, RiskAssessment>();
  private readonly pendingUrls = new Set<string>();
  private readonly callbacks: LinkScannerCallbacks;
  private observer: MutationObserver | null = null;
  private scanTimer: number | null = null;
  private bypassUrl: string | null = null;

  constructor(callbacks: LinkScannerCallbacks) {
    this.callbacks = callbacks;
  }

  public start(): void {
    this.attachClickGuard();
    this.scheduleScan(250);

    const root = document.documentElement;
    if (!root) return;

    this.observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        for (const node of Array.from(m.addedNodes)) {
          if (!(node instanceof Element)) continue;
          if (node.id === BANNER_HOST_ID || node.closest(`#${BANNER_HOST_ID}`)) continue;
          if (node.tagName.toLowerCase() === 'a' || node.querySelector('a[href]')) {
            this.scheduleScan(200);
            return;
          }
        }
      }
    });

    this.observer.observe(root, { childList: true, subtree: true });
  }

  public stop(): void {
    if (this.observer) {
      this.observer.disconnect();
      this.observer = null;
    }
    if (this.scanTimer !== null) {
      window.clearTimeout(this.scanTimer);
      this.scanTimer = null;
    }
  }

  private scheduleScan(delayMs: number): void {
    if (this.scanTimer !== null) {
      window.clearTimeout(this.scanTimer);
    }
    this.scanTimer = window.setTimeout(() => {
      void this.collectAndCheckLinks();
    }, delayMs);
  }

  private attachClickGuard(): void {
    document.addEventListener(
      'click',
      (event) => {
        const target = event.target;
        if (!(target instanceof Element)) return;
        if (target.id === BANNER_HOST_ID || target.closest(`#${BANNER_HOST_ID}`)) return;

        const anchor = target.closest('a[href]');
        if (!(anchor instanceof HTMLAnchorElement)) return;

        const resolved = this.normalizeAnchorUrl(anchor);
        if (!resolved) return;

        if (this.bypassUrl === resolved) {
          this.bypassUrl = null;
          return;
        }

        const cached = this.scannedUrls.get(resolved);
        if (cached && cached.verdict !== 'trusted' && cached.riskScore >= RISK_THRESHOLD_SUSPICIOUS) {
          event.preventDefault();
          event.stopImmediatePropagation();
          this.callbacks.onRiskyLinkClicked({ url: resolved, assessment: cached }, () => {
            this.bypassUrl = resolved;
            window.location.assign(resolved);
          });
        }
      },
      true,
    );
  }

  private normalizeAnchorUrl(anchor: HTMLAnchorElement): string | null {
    const rawHref = (anchor.getAttribute('href') ?? '').trim();
    if (!rawHref || rawHref.startsWith('#') || rawHref.toLowerCase().startsWith('javascript:')) {
      return null;
    }
    try {
      const parsed = new URL(rawHref, window.location.href);
      if (!parsed.protocol.startsWith('http')) return null;
      return parsed.href;
    } catch {
      return null;
    }
  }

  private async collectAndCheckLinks(): Promise<void> {
    const anchors = Array.from(document.querySelectorAll('a[href]')).filter(
      (el): el is HTMLAnchorElement =>
        el instanceof HTMLAnchorElement &&
        el.id !== BANNER_HOST_ID &&
        !el.closest(`#${BANNER_HOST_ID}`),
    );

    const candidates: Array<{ url: string; anchor: HTMLAnchorElement; lexical: Record<string, number> }> = [];

    for (const anchor of anchors) {
      const resolved = this.normalizeAnchorUrl(anchor);
      if (!resolved) continue;

      const cached = this.scannedUrls.get(resolved);
      if (cached) {
        if (cached.verdict !== 'trusted' && cached.riskScore >= RISK_THRESHOLD_SUSPICIOUS) {
          this.decorateAnchor(anchor, cached);
        }
        continue;
      }

      if (this.pendingUrls.has(resolved)) continue;

      const lexical = { ...extractLexicalFeatures(resolved) };
      const hasLexicalAnomaly =
        lexical.brand_in_subdomain_or_path > 0 ||
        lexical.has_punycode > 0 ||
        lexical.has_at_symbol > 0 ||
        lexical.suspicious_tld > 0 ||
        (lexical.has_ip_host > 0 && resolved !== window.location.href);

      if (!hasLexicalAnomaly) continue;

      this.pendingUrls.add(resolved);
      candidates.push({ url: resolved, anchor, lexical });
      if (candidates.length >= 20) break;
    }

    for (const item of candidates) {
      try {
        const hostname = new URL(item.url).hostname.toLowerCase();
        const payload: AnalysisPayload = {
          url: item.url,
          hostname,
          title: item.anchor.textContent?.trim() || '',
          features: vectorizeFeatureMap(item.lexical),
          featureMap: item.lexical,
          visibleText: item.anchor.textContent?.trim() || '',
          triggerReason: 'initial',
          timestamp: Date.now(),
        };

        const assessment = (await chrome.runtime.sendMessage({
          type: 'SCAN_URL',
          payload,
        })) as RiskAssessment | undefined;

        if (!assessment) continue;
        this.scannedUrls.set(item.url, assessment);

        if (assessment.verdict !== 'trusted' && assessment.riskScore >= RISK_THRESHOLD_SUSPICIOUS) {
          this.decorateAnchorsMatching(item.url, assessment);
          this.callbacks.onRiskyLinkFound({ url: item.url, assessment });
        }
      } catch {
        // Ignore transient messaging errors during page unload
      } finally {
        this.pendingUrls.delete(item.url);
      }
    }
  }

  private decorateAnchorsMatching(targetUrl: string, assessment: RiskAssessment): void {
    const anchors = document.querySelectorAll('a[href]');
    for (const el of Array.from(anchors)) {
      if (!(el instanceof HTMLAnchorElement)) continue;
      if (this.normalizeAnchorUrl(el) === targetUrl) {
        this.decorateAnchor(el, assessment);
      }
    }
  }

  private decorateAnchor(anchor: HTMLAnchorElement, assessment: RiskAssessment): void {
    const isFraud = assessment.verdict === 'phishing';
    anchor.setAttribute('data-phishlens-status', assessment.verdict);
    anchor.style.outline = isFraud ? '2px solid #ef4444' : '2px dashed #f59e0b';
    anchor.style.outlineOffset = '2px';
    anchor.style.borderRadius = '4px';
    anchor.title = `PhishLens Alert: ${isFraud ? 'Fraud/Phishing' : 'Suspicious'} link (${Math.round(
      assessment.riskScore * 100,
    )}% risk)`;
  }
}
