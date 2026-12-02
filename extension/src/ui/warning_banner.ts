import type { RiskAssessment } from '../shared/types';
import { BANNER_HOST_ID } from '../content/dom_extractor';

export interface WarningBannerCallbacks {
  onTrustSite: (hostname: string) => Promise<void>;
  onDismissOnce: () => void;
  onUnlockForm: () => void;
}

const BANNER_STYLES = `
  :host {
    all: initial;
    position: fixed;
    top: 16px;
    right: 16px;
    z-index: 2147483647;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    color: #f8fafc;
  }
  .pg-card {
    width: 400px;
    max-width: calc(100vw - 32px);
    background: linear-gradient(160deg, #1a0b12 0%, #111827 100%);
    border: 1.5px solid #ef4444;
    border-radius: 14px;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.55), 0 0 0 1px rgba(239, 68, 68, 0.25);
    padding: 16px 18px;
    box-sizing: border-box;
    animation: pg-slide-in 0.22s ease-out;
  }
  .pg-card.suspicious {
    border-color: #f59e0b;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5), 0 0 0 1px rgba(245, 158, 11, 0.25);
  }
  @keyframes pg-slide-in {
    from { opacity: 0; transform: translateY(-10px) scale(0.98); }
    to { opacity: 1; transform: translateY(0) scale(1); }
  }
  .pg-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }
  .pg-title-wrap {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .pg-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background: rgba(239, 68, 68, 0.18);
    color: #fca5a5;
    font-weight: 800;
    font-size: 18px;
    flex-shrink: 0;
  }
  .pg-card.suspicious .pg-badge {
    background: rgba(245, 158, 11, 0.18);
    color: #fcd34d;
  }
  .pg-title {
    margin: 0;
    font-size: 15px;
    font-weight: 700;
    line-height: 1.25;
    color: #ffffff;
  }
  .pg-subtitle {
    margin: 3px 0 0;
    font-size: 12px;
    color: #cbd5e1;
  }
  .pg-score-pill {
    font-size: 12px;
    font-weight: 700;
    padding: 4px 8px;
    border-radius: 999px;
    background: rgba(239, 68, 68, 0.22);
    color: #fecaca;
    white-space: nowrap;
  }
  .pg-card.suspicious .pg-score-pill {
    background: rgba(245, 158, 11, 0.22);
    color: #fde68a;
  }
  .pg-alert-lock {
    margin-top: 12px;
    padding: 8px 10px;
    border-radius: 8px;
    background: rgba(239, 68, 68, 0.14);
    border: 1px solid rgba(239, 68, 68, 0.35);
    font-size: 12px;
    line-height: 1.4;
    color: #fecaca;
  }
  .pg-reasons {
    margin: 12px 0 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .pg-reason-item {
    font-size: 12px;
    line-height: 1.4;
    padding: 7px 9px;
    border-radius: 8px;
    background: rgba(255, 255, 255, 0.05);
    color: #e2e8f0;
  }
  .pg-reason-item strong {
    color: #ffffff;
    display: block;
    margin-bottom: 1px;
  }
  .pg-metrics {
    margin-top: 10px;
    font-size: 11px;
    color: #94a3b8;
    display: flex;
    justify-content: space-between;
  }
  .pg-actions {
    margin-top: 14px;
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  button {
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    border-radius: 8px;
    padding: 8px 12px;
    cursor: pointer;
    border: 1px solid transparent;
    transition: background 0.15s ease, opacity 0.15s ease;
  }
  .pg-btn-primary {
    background: #ef4444;
    color: #ffffff;
    flex: 1;
  }
  .pg-btn-primary:hover {
    background: #dc2626;
  }
  .pg-btn-secondary {
    background: rgba(255, 255, 255, 0.08);
    color: #e2e8f0;
    border-color: rgba(255, 255, 255, 0.15);
  }
  .pg-btn-secondary:hover {
    background: rgba(255, 255, 255, 0.14);
  }
  .pg-btn-link {
    background: transparent;
    color: #94a3b8;
    padding: 8px 6px;
  }
  .pg-btn-link:hover {
    color: #f8fafc;
  }
`;

export interface LinkAlertOptions {
  clicked: boolean;
  onProceed?: () => void;
}

export class ShadowWarningBanner {
  private host: HTMLElement | null = null;
  private shadow: ShadowRoot | null = null;
  private callbacks: WarningBannerCallbacks;
  private currentAssessment: RiskAssessment | null = null;
  private formUnlocked = false;

  constructor(callbacks: WarningBannerCallbacks) {
    this.callbacks = callbacks;
    window.addEventListener('phishlens:submit-blocked', () => {
      this.flashLockNotice();
    });
  }

  public renderLinkAlert(
    targetUrl: string,
    assessment: RiskAssessment,
    options: LinkAlertOptions,
  ): void {
    this.renderInternal(assessment, {
      mode: 'link',
      targetUrl,
      clicked: options.clicked,
      onProceed: options.onProceed,
    });
  }

  public render(assessment: RiskAssessment): void {
    this.renderInternal(assessment, { mode: 'page' });
  }

  private renderInternal(
    assessment: RiskAssessment,
    context:
      | { mode: 'page' }
      | { mode: 'link'; targetUrl: string; clicked: boolean; onProceed?: () => void },
  ): void {
    this.currentAssessment = assessment;
    const mountTarget = document.body || document.documentElement;
    if (!mountTarget) return;

    if (!this.host || !document.contains(this.host)) {
      this.host = document.createElement('div');
      this.host.id = BANNER_HOST_ID;
      this.host.setAttribute('data-testid', 'phishlens-warning-host');
      this.shadow = this.host.attachShadow({ mode: 'open' });
      mountTarget.appendChild(this.host);
    }

    if (!this.shadow) return;

    const pct = Math.round(assessment.riskScore * 100);
    const isSuspiciousOnly = assessment.verdict === 'suspicious';
    let headline: string;
    if (context.mode === 'link') {
      if (context.clicked) {
        headline = isSuspiciousOnly
          ? 'Navigation Blocked: Suspicious Link'
          : 'Navigation Blocked: Fraud / Phishing Link';
      } else {
        headline = isSuspiciousOnly
          ? 'Suspicious Link Detected on Page'
          : 'Fraud / Phishing Link Detected on Page';
      }
    } else {
      headline = isSuspiciousOnly
        ? 'Suspicious Sign-In Activity Detected'
        : 'Phishing Threat Blocked by PhishLens';
    }

    this.shadow.innerHTML = '';

    const styleEl = document.createElement('style');
    styleEl.textContent = BANNER_STYLES;
    this.shadow.appendChild(styleEl);

    const card = document.createElement('div');
    card.className = `pg-card${isSuspiciousOnly ? ' suspicious' : ''}`;
    card.setAttribute('role', 'alert');
    card.setAttribute('data-testid', 'phishlens-warning-banner');

    const header = document.createElement('div');
    header.className = 'pg-header';

    const titleWrap = document.createElement('div');
    titleWrap.className = 'pg-title-wrap';

    const badge = document.createElement('div');
    badge.className = 'pg-badge';
    badge.textContent = '!';

    const titleBox = document.createElement('div');
    const title = document.createElement('h2');
    title.className = 'pg-title';
    title.textContent = headline;

    const subtitle = document.createElement('p');
    subtitle.className = 'pg-subtitle';
    subtitle.textContent =
      context.mode === 'link'
        ? `Link Host: ${assessment.hostname || 'unknown'}`
        : `Host: ${assessment.hostname || 'unknown'}`;

    titleBox.append(title, subtitle);
    titleWrap.append(badge, titleBox);

    const scorePill = document.createElement('span');
    scorePill.className = 'pg-score-pill';
    scorePill.textContent = `Risk ${pct}%`;

    header.append(titleWrap, scorePill);
    card.appendChild(header);

    if (context.mode === 'link') {
      const linkNotice = document.createElement('div');
      linkNotice.className = 'pg-alert-lock';
      linkNotice.setAttribute('data-testid', 'phishlens-lock-notice');
      linkNotice.textContent = context.clicked
        ? `PhishLens intercepted click to: ${context.targetUrl}`
        : `Auto-detected unsafe link: ${context.targetUrl}`;
      card.appendChild(linkNotice);
    } else if (assessment.blockedByDefault && !this.formUnlocked) {
      const lockNotice = document.createElement('div');
      lockNotice.className = 'pg-alert-lock';
      lockNotice.setAttribute('data-testid', 'phishlens-lock-notice');
      lockNotice.textContent =
        'Form submission has been blocked by default to protect your credentials.';
      card.appendChild(lockNotice);
    }

    const reasonList = document.createElement('ul');
    reasonList.className = 'pg-reasons';
    for (const reason of assessment.reasons.slice(0, 4)) {
      const li = document.createElement('li');
      li.className = 'pg-reason-item';
      const strong = document.createElement('strong');
      strong.textContent = reason.label;
      const span = document.createElement('span');
      span.textContent = reason.detail;
      li.append(strong, span);
      reasonList.appendChild(li);
    }
    card.appendChild(reasonList);

    const metrics = document.createElement('div');
    metrics.className = 'pg-metrics';
    const stageInfo = assessment.metrics.stageBInvoked
      ? `Stage A ${assessment.metrics.stageAMs.toFixed(1)}ms + Stage B ${assessment.metrics.stageBMs?.toFixed(1) ?? '0'}ms`
      : `Stage A ${assessment.metrics.stageAMs.toFixed(1)}ms`;
    const leftMetric = document.createElement('span');
    leftMetric.textContent = `${stageInfo} (${assessment.metrics.executionProvider})`;
    const rightMetric = document.createElement('span');
    rightMetric.textContent = `On-device AI`;
    metrics.append(leftMetric, rightMetric);
    card.appendChild(metrics);

    const actions = document.createElement('div');
    actions.className = 'pg-actions';

    if (context.mode === 'link') {
      const staySafeBtn = document.createElement('button');
      staySafeBtn.type = 'button';
      staySafeBtn.className = 'pg-btn-primary';
      staySafeBtn.textContent = 'Stay Safe';
      staySafeBtn.addEventListener('click', () => {
        this.remove();
      });

      const trustBtn = document.createElement('button');
      trustBtn.type = 'button';
      trustBtn.className = 'pg-btn-secondary';
      trustBtn.setAttribute('data-testid', 'phishlens-trust-site');
      trustBtn.textContent = 'Trust link site';
      trustBtn.addEventListener('click', async () => {
        await this.callbacks.onTrustSite(assessment.hostname);
        this.remove();
      });

      actions.append(staySafeBtn, trustBtn);

      if (context.onProceed) {
        const proceedBtn = document.createElement('button');
        proceedBtn.type = 'button';
        proceedBtn.className = 'pg-btn-link';
        proceedBtn.textContent = 'Open Anyway';
        proceedBtn.addEventListener('click', () => {
          this.remove();
          context.onProceed?.();
        });
        actions.appendChild(proceedBtn);
      }
    } else {
      const leaveBtn = document.createElement('button');
      leaveBtn.type = 'button';
      leaveBtn.className = 'pg-btn-primary';
      leaveBtn.textContent = 'Leave Site Safely';
      leaveBtn.addEventListener('click', () => {
        if (window.history.length > 1) {
          window.history.back();
        } else {
          window.location.href = 'about:blank';
        }
      });

      const trustBtn = document.createElement('button');
      trustBtn.type = 'button';
      trustBtn.className = 'pg-btn-secondary';
      trustBtn.setAttribute('data-testid', 'phishlens-trust-site');
      trustBtn.textContent = 'Trust this site';
      trustBtn.addEventListener('click', async () => {
        await this.callbacks.onTrustSite(assessment.hostname);
        this.remove();
      });

      const unlockBtn = document.createElement('button');
      unlockBtn.type = 'button';
      unlockBtn.className = 'pg-btn-link';
      unlockBtn.textContent = this.formUnlocked ? 'Dismiss' : 'Unlock & Dismiss';
      unlockBtn.addEventListener('click', () => {
        this.formUnlocked = true;
        this.callbacks.onUnlockForm();
        this.callbacks.onDismissOnce();
        this.remove();
      });

      actions.append(leaveBtn, trustBtn, unlockBtn);
    }

    card.appendChild(actions);
    this.shadow.appendChild(card);
  }

  public remove(): void {
    if (this.host && this.host.parentNode) {
      this.host.parentNode.removeChild(this.host);
    }
    this.host = null;
    this.shadow = null;
  }

  private flashLockNotice(): void {
    if (!this.shadow && this.currentAssessment) {
      this.render(this.currentAssessment);
    }
    const notice = this.shadow?.querySelector('[data-testid="phishlens-lock-notice"]');
    if (notice instanceof HTMLElement) {
      notice.textContent =
        'Submission intercepted! PhishLens blocked credentials from leaving this page.';
      notice.style.background = 'rgba(239, 68, 68, 0.35)';
    }
  }
}
