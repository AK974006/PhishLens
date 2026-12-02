import { OFFSCREEN_DOCUMENT_PATH, RISK_THRESHOLD_PHISHING, RISK_THRESHOLD_SUSPICIOUS } from '../shared/constants';
import {
  addTrustedHostname,
  deleteTabAssessment,
  getAllowlist,
  getTabAssessment,
  isHostnameTrusted,
  removeTrustedHostname,
  saveTabAssessment,
} from '../shared/storage';
import type {
  AnalysisPayload,
  ExtensionMessage,
  RiskAssessment,
} from '../shared/types';

let creatingOffscreen: Promise<void> | null = null;

async function ensureOffscreenDocument(): Promise<void> {
  const offscreenUrl = chrome.runtime.getURL(OFFSCREEN_DOCUMENT_PATH);

  if (typeof chrome.runtime.getContexts === 'function') {
    const existingContexts = await chrome.runtime.getContexts({
      contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT],
      documentUrls: [offscreenUrl],
    });
    if (existingContexts.length > 0) {
      return;
    }
  }

  if (creatingOffscreen) {
    await creatingOffscreen;
    return;
  }

  creatingOffscreen = chrome.offscreen
    .createDocument({
      url: OFFSCREEN_DOCUMENT_PATH,
      reasons: [chrome.offscreen.Reason.WORKERS],
      justification:
        'Keep ONNX Runtime Web and Transformers.js models warm for low-latency local anti-phishing inference.',
    })
    .catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.includes('single offscreen document')) {
        throw err;
      }
    })
    .finally(() => {
      creatingOffscreen = null;
    });

  await creatingOffscreen;
  await waitForOffscreenReady();
}

async function waitForOffscreenReady(maxAttempts = 40, delayMs = 100): Promise<void> {
  for (let i = 0; i < maxAttempts; i += 1) {
    try {
      const res = (await chrome.runtime.sendMessage({ type: 'PING_OFFSCREEN' })) as
        | { ready?: boolean }
        | undefined;
      if (res?.ready) return;
    } catch {
      // Offscreen document script is still evaluating
    }
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }
}

async function inferInOffscreen(payload: AnalysisPayload): Promise<RiskAssessment> {
  await ensureOffscreenDocument();
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const assessment = (await chrome.runtime.sendMessage({
        type: 'OFFSCREEN_INFER',
        payload,
      })) as RiskAssessment | undefined;
      if (assessment) return assessment;
    } catch {
      await waitForOffscreenReady(15, 100);
    }
  }
  throw new Error('Offscreen document did not respond to OFFSCREEN_INFER');
}

async function updateTabBadge(tabId: number | undefined, assessment: RiskAssessment): Promise<void> {
  if (tabId === undefined || tabId < 0) return;

  try {
    if (assessment.verdict === 'trusted') {
      await chrome.action.setBadgeText({ tabId, text: 'OK' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#0284c7' });
    } else if (assessment.riskScore >= RISK_THRESHOLD_PHISHING) {
      await chrome.action.setBadgeText({ tabId, text: 'HIGH' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
    } else if (assessment.riskScore >= RISK_THRESHOLD_SUSPICIOUS) {
      await chrome.action.setBadgeText({ tabId, text: 'WARN' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#d97706' });
    } else {
      await chrome.action.setBadgeText({ tabId, text: 'SAFE' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#059669' });
    }
  } catch {
    // Tab may have closed before badge update completed
  }
}

async function handleAnalyzePage(
  payload: AnalysisPayload,
  tabId: number | undefined,
): Promise<RiskAssessment> {
  const trusted = await isHostnameTrusted(payload.hostname);
  if (trusted) {
    const trustedAssessment: RiskAssessment = {
      url: payload.url,
      hostname: payload.hostname,
      riskScore: 0,
      stageAScore: 0,
      stageBScore: null,
      verdict: 'trusted',
      reasons: [
        {
          code: 'ALLOWLIST_TRUSTED',
          label: 'Trusted Site Override',
          detail: `${payload.hostname} is in your local PhishLens allowlist.`,
          severity: 'low',
        },
      ],
      metrics: {
        stageAMs: 0,
        stageBMs: null,
        totalMs: 0,
        executionProvider: 'allowlist',
        stageBInvoked: false,
      },
      timestamp: Date.now(),
      blockedByDefault: false,
    };

    if (tabId !== undefined && tabId >= 0) {
      await saveTabAssessment(tabId, trustedAssessment);
      await updateTabBadge(tabId, trustedAssessment);
    }
    return trustedAssessment;
  }

  const assessment = await inferInOffscreen(payload);

  if (tabId !== undefined && tabId >= 0) {
    await saveTabAssessment(tabId, assessment);
    await updateTabBadge(tabId, assessment);
  }

  return assessment;
}

chrome.runtime.onInstalled.addListener(() => {
  void ensureOffscreenDocument()
    .then(() => chrome.runtime.sendMessage({ type: 'OFFSCREEN_WARMUP' }))
    .catch(() => undefined);
});

chrome.runtime.onStartup.addListener(() => {
  void ensureOffscreenDocument()
    .then(() => chrome.runtime.sendMessage({ type: 'OFFSCREEN_WARMUP' }))
    .catch(() => undefined);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    void chrome.action.setBadgeText({ tabId, text: '' }).catch(() => undefined);
    void deleteTabAssessment(tabId).catch(() => undefined);
  }
});

chrome.runtime.onMessage.addListener((message: ExtensionMessage, sender, sendResponse) => {
  // Messages handled by the Offscreen Document must pass through unhandled here
  if (
    message.type === 'OFFSCREEN_INFER' ||
    message.type === 'OFFSCREEN_WARMUP' ||
    message.type === 'PING_OFFSCREEN'
  ) {
    return false;
  }

  if (message.type === 'ANALYZE_PAGE') {
    const tabId = sender.tab?.id;
    handleAnalyzePage(message.payload, tabId)
      .then(sendResponse)
      .catch((err: unknown) => {
        console.error('[PhishLens SW] ANALYZE_PAGE error:', err);
        sendResponse(undefined);
      });
    return true;
  }

  if (message.type === 'SCAN_URL') {
    handleAnalyzePage(message.payload, undefined)
      .then(sendResponse)
      .catch((err: unknown) => {
        console.error('[PhishLens SW] SCAN_URL error:', err);
        sendResponse(undefined);
      });
    return true;
  }

  if (message.type === 'TRUST_SITE') {
    addTrustedHostname(message.hostname, message.note)
      .then(async (list) => {
        const tabId = sender.tab?.id;
        if (tabId !== undefined && tabId >= 0) {
          const prev = await getTabAssessment(tabId);
          if (prev) {
            const updated: RiskAssessment = {
              ...prev,
              verdict: 'trusted',
              riskScore: 0,
              blockedByDefault: false,
            };
            await saveTabAssessment(tabId, updated);
            await updateTabBadge(tabId, updated);
          }
        }
        sendResponse({ ok: true, allowlist: list });
      })
      .catch((err: unknown) => {
        console.error('[PhishLens SW] TRUST_SITE error:', err);
        sendResponse({ ok: false });
      });
    return true;
  }

  if (message.type === 'REMOVE_TRUSTED_SITE') {
    removeTrustedHostname(message.hostname)
      .then((list) => sendResponse({ ok: true, allowlist: list }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === 'GET_ALLOWLIST') {
    getAllowlist()
      .then((list) => sendResponse({ allowlist: list }))
      .catch(() => sendResponse({ allowlist: [] }));
    return true;
  }

  if (message.type === 'GET_TAB_ASSESSMENT') {
    const resolveTabId = async (): Promise<number | undefined> => {
      if (typeof message.tabId === 'number') return message.tabId;
      const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
      return active?.id;
    };

    resolveTabId()
      .then(async (tabId) => {
        if (tabId === undefined) return sendResponse({ assessment: null });
        const assessment = await getTabAssessment(tabId);
        return sendResponse({ assessment });
      })
      .catch(() => sendResponse({ assessment: null }));
    return true;
  }

  return false;
});
