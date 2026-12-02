import { RISK_THRESHOLD_SUSPICIOUS } from '../shared/constants';
import type { RiskAssessment, TriggerReason } from '../shared/types';
import { ShadowWarningBanner } from '../ui/warning_banner';
import { BehaviorMonitor } from './behavior_monitor';
import { collectAnalysisPayload } from './collector';
import { LinkScanner } from './link_scanner';

function initContentProtection(): void {
  if (!window.location.protocol.startsWith('http')) {
    return;
  }

  let dismissedForPage = false;
  let pageIsFlagged = false;
  let inFlight = false;
  let queuedReason: TriggerReason | null = null;

  const monitor = new BehaviorMonitor((reason) => {
    void runScan(reason);
  });

  const banner = new ShadowWarningBanner({
    onTrustSite: async (hostname: string) => {
      if (hostname === window.location.hostname.toLowerCase()) {
        monitor.setTrustedOverride(true);
      }
      await chrome.runtime.sendMessage({
        type: 'TRUST_SITE',
        hostname,
        note: 'Trusted via warning banner override',
      });
    },
    onDismissOnce: () => {
      dismissedForPage = true;
    },
    onUnlockForm: () => {
      monitor.setSubmissionBlocked(false);
    },
  });

  const linkScanner = new LinkScanner({
    onRiskyLinkFound: (flagged) => {
      if (!pageIsFlagged && !dismissedForPage) {
        banner.renderLinkAlert(flagged.url, flagged.assessment, { clicked: false });
      }
    },
    onRiskyLinkClicked: (flagged, proceed) => {
      banner.renderLinkAlert(flagged.url, flagged.assessment, {
        clicked: true,
        onProceed: proceed,
      });
    },
  });

  async function runScan(reason: TriggerReason): Promise<void> {
    if (dismissedForPage) return;
    if (inFlight) {
      queuedReason = reason;
      return;
    }

    inFlight = true;
    try {
      const payload = collectAnalysisPayload(monitor, reason);
      const assessment = (await chrome.runtime.sendMessage({
        type: 'ANALYZE_PAGE',
        payload,
      })) as RiskAssessment | undefined;

      if (!assessment) return;

      if (assessment.verdict === 'trusted') {
        pageIsFlagged = false;
        monitor.setTrustedOverride(true);
        banner.remove();
        return;
      }

      if (assessment.riskScore >= RISK_THRESHOLD_SUSPICIOUS) {
        pageIsFlagged = true;
        monitor.setSubmissionBlocked(assessment.blockedByDefault);
        banner.render(assessment);
      } else {
        pageIsFlagged = false;
        monitor.setSubmissionBlocked(false);
      }
    } catch (err) {
      console.warn('[PhishLens] Content scan error:', err);
    } finally {
      inFlight = false;
      if (queuedReason) {
        const next = queuedReason;
        queuedReason = null;
        void runScan(next);
      }
    }
  }

  monitor.start();
  linkScanner.start();

  if (document.readyState === 'loading') {
    document.addEventListener(
      'DOMContentLoaded',
      () => {
        void runScan('initial');
      },
      { once: true },
    );
  } else {
    void runScan('initial');
  }
}

initContentProtection();
