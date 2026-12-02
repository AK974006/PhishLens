import { extractLexicalFeatures } from '../content/lexical';
import { vectorizeFeatureMap } from '../shared/features_spec';
import type { AllowlistEntry, AnalysisPayload, RiskAssessment } from '../shared/types';

const statusPill = document.getElementById('status-pill') as HTMLElement;
const hostValue = document.getElementById('host-value') as HTMLElement;
const scoreValue = document.getElementById('score-value') as HTMLElement;
const latencyValue = document.getElementById('latency-value') as HTMLElement;
const stagesValue = document.getElementById('stages-value') as HTMLElement;
const reasonsBox = document.getElementById('reasons-box') as HTMLElement;
const reasonsList = document.getElementById('reasons-list') as HTMLUListElement;
const trustToggleBtn = document.getElementById('trust-toggle-btn') as HTMLButtonElement;
const allowlistCount = document.getElementById('allowlist-count') as HTMLElement;
const allowlistItems = document.getElementById('allowlist-items') as HTMLUListElement;
const urlScanForm = document.getElementById('url-scan-form') as HTMLFormElement;
const urlScanInput = document.getElementById('url-scan-input') as HTMLInputElement;
const alertBox = document.getElementById('alert-box') as HTMLElement;

let activeHostname = '';
let isActiveTrusted = false;

function renderAssessment(assessment: RiskAssessment | null, fallbackHost: string): void {
  activeHostname = assessment?.hostname || fallbackHost;
  hostValue.textContent = activeHostname || 'Internal / Non-HTTP tab';

  if (!assessment) {
    statusPill.textContent = 'Idle';
    statusPill.className = 'pill neutral';
    scoreValue.textContent = 'Not scanned yet';
    latencyValue.textContent = '—';
    stagesValue.textContent = '—';
    alertBox.className = 'alert-box hidden';
    alertBox.textContent = '';
    reasonsBox.classList.add('hidden');
    trustToggleBtn.disabled = !activeHostname;
    return;
  }

  if (assessment.verdict === 'phishing') {
    alertBox.className = 'alert-box phishing';
    alertBox.textContent = `ALERT: Fraud / Phishing link detected on ${assessment.hostname}! Avoid entering credentials.`;
  } else if (assessment.verdict === 'suspicious') {
    alertBox.className = 'alert-box suspicious';
    alertBox.textContent = `WARNING: Suspicious link detected on ${assessment.hostname}. Proceed with caution.`;
  } else {
    alertBox.className = 'alert-box hidden';
    alertBox.textContent = '';
  }

  statusPill.textContent = assessment.verdict.toUpperCase();
  statusPill.className = `pill ${assessment.verdict}`;

  const pct = Math.round(assessment.riskScore * 100);
  scoreValue.textContent = `${pct}% (${assessment.verdict})`;
  latencyValue.textContent = `${assessment.metrics.totalMs.toFixed(1)} ms (${assessment.metrics.executionProvider})`;

  const stageA = `A: ${Math.round(assessment.stageAScore * 100)}%`;
  const stageB =
    assessment.stageBScore !== null
      ? ` | B: ${Math.round(assessment.stageBScore * 100)}%`
      : ' | B: skipped';
  stagesValue.textContent = `${stageA}${stageB}`;

  reasonsList.innerHTML = '';
  if (assessment.reasons.length > 0) {
    reasonsBox.classList.remove('hidden');
    for (const r of assessment.reasons) {
      const li = document.createElement('li');
      li.textContent = r.label;
      reasonsList.appendChild(li);
    }
  } else {
    reasonsBox.classList.add('hidden');
  }

  isActiveTrusted = assessment.verdict === 'trusted';
  trustToggleBtn.disabled = !activeHostname;
  trustToggleBtn.textContent = isActiveTrusted ? 'Untrust this site' : 'Trust this site';
}

function renderAllowlist(entries: AllowlistEntry[]): void {
  allowlistCount.textContent = String(entries.length);
  allowlistItems.innerHTML = '';

  if (entries.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'empty-state';
    empty.textContent = 'No locally trusted sites yet.';
    allowlistItems.appendChild(empty);
    return;
  }

  for (const entry of entries) {
    const li = document.createElement('li');
    li.className = 'allowlist-item';

    const name = document.createElement('span');
    name.className = 'mono';
    name.textContent = entry.hostname;

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'remove-btn';
    removeBtn.textContent = 'Remove';
    removeBtn.addEventListener('click', async () => {
      const resp = (await chrome.runtime.sendMessage({
        type: 'REMOVE_TRUSTED_SITE',
        hostname: entry.hostname,
      })) as { allowlist?: AllowlistEntry[] } | undefined;
      renderAllowlist(resp?.allowlist ?? []);
      if (activeHostname.replace(/^www\./, '') === entry.hostname) {
        isActiveTrusted = false;
        trustToggleBtn.textContent = 'Trust this site';
      }
    });

    li.append(name, removeBtn);
    allowlistItems.appendChild(li);
  }
}

async function runUrlScan(rawUrl: string): Promise<RiskAssessment | null> {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  const targetUrl = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
  let parsedHost = '';
  try {
    parsedHost = new URL(targetUrl).hostname.toLowerCase();
  } catch {
    return null;
  }

  const lexical = extractLexicalFeatures(targetUrl);
  const featureMap: Record<string, number> = { ...lexical };
  const payload: AnalysisPayload = {
    url: targetUrl,
    hostname: parsedHost,
    title: '',
    features: vectorizeFeatureMap(featureMap),
    featureMap,
    visibleText: '',
    triggerReason: 'manual',
    timestamp: Date.now(),
  };

  statusPill.textContent = 'SCANNING';
  statusPill.className = 'pill neutral';

  const assessment = (await chrome.runtime.sendMessage({
    type: 'SCAN_URL',
    payload,
  })) as RiskAssessment | undefined;

  if (assessment) {
    renderAssessment(assessment, parsedHost);
    return assessment;
  }
  return null;
}

async function initPopup(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let tabHost = '';
  const tabUrl = tab?.url ?? '';
  if (tabUrl.startsWith('http')) {
    try {
      tabHost = new URL(tabUrl).hostname.toLowerCase();
      urlScanInput.value = tabUrl;
    } catch {
      tabHost = '';
    }
  }

  const [assessResp, allowResp] = await Promise.all([
    chrome.runtime.sendMessage({ type: 'GET_TAB_ASSESSMENT', tabId: tab?.id }) as Promise<{
      assessment?: RiskAssessment | null;
    }>,
    chrome.runtime.sendMessage({ type: 'GET_ALLOWLIST' }) as Promise<{
      allowlist?: AllowlistEntry[];
    }>,
  ]);

  const allowlist = allowResp?.allowlist ?? [];
  renderAllowlist(allowlist);

  if (assessResp?.assessment) {
    renderAssessment(assessResp.assessment, tabHost);
  } else if (tabUrl.startsWith('http')) {
    renderAssessment(null, tabHost);
    await runUrlScan(tabUrl);
  } else {
    renderAssessment(null, tabHost);
  }

  const normalizedActive = activeHostname.replace(/^www\./, '');
  if (allowlist.some((e) => e.hostname === normalizedActive)) {
    isActiveTrusted = true;
    trustToggleBtn.textContent = 'Untrust this site';
  }

  trustToggleBtn.addEventListener('click', async () => {
    if (!activeHostname) return;
    if (isActiveTrusted) {
      const resp = (await chrome.runtime.sendMessage({
        type: 'REMOVE_TRUSTED_SITE',
        hostname: activeHostname,
      })) as { allowlist?: AllowlistEntry[] };
      isActiveTrusted = false;
      trustToggleBtn.textContent = 'Trust this site';
      renderAllowlist(resp?.allowlist ?? []);
    } else {
      const resp = (await chrome.runtime.sendMessage({
        type: 'TRUST_SITE',
        hostname: activeHostname,
        note: 'Trusted from popup status view',
      })) as { allowlist?: AllowlistEntry[] };
      isActiveTrusted = true;
      trustToggleBtn.textContent = 'Untrust this site';
      renderAllowlist(resp?.allowlist ?? []);
      statusPill.textContent = 'TRUSTED';
      statusPill.className = 'pill trusted';
      alertBox.className = 'alert-box hidden';
    }
  });

  urlScanForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    await runUrlScan(urlScanInput.value);
  });
}

void initPopup();
