import { STORAGE_KEYS } from './constants';
import type { AllowlistEntry, RiskAssessment } from './types';

function normalizeHostname(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/^www\./, '');
}

export async function getAllowlist(): Promise<AllowlistEntry[]> {
  const data = await chrome.storage.local.get(STORAGE_KEYS.ALLOWLIST);
  const raw = data[STORAGE_KEYS.ALLOWLIST];
  return Array.isArray(raw) ? (raw as AllowlistEntry[]) : [];
}

export async function isHostnameTrusted(hostname: string): Promise<boolean> {
  const normalized = normalizeHostname(hostname);
  if (!normalized) return false;
  const list = await getAllowlist();
  return list.some((entry) => normalizeHostname(entry.hostname) === normalized);
}

export async function addTrustedHostname(
  hostname: string,
  note?: string,
): Promise<AllowlistEntry[]> {
  const normalized = normalizeHostname(hostname);
  if (!normalized) return getAllowlist();
  const list = await getAllowlist();
  const filtered = list.filter((e) => normalizeHostname(e.hostname) !== normalized);
  const updated: AllowlistEntry[] = [
    { hostname: normalized, addedAt: Date.now(), note },
    ...filtered,
  ];
  await chrome.storage.local.set({ [STORAGE_KEYS.ALLOWLIST]: updated });
  return updated;
}

export async function removeTrustedHostname(hostname: string): Promise<AllowlistEntry[]> {
  const normalized = normalizeHostname(hostname);
  const list = await getAllowlist();
  const updated = list.filter((e) => normalizeHostname(e.hostname) !== normalized);
  await chrome.storage.local.set({ [STORAGE_KEYS.ALLOWLIST]: updated });
  return updated;
}

export async function saveTabAssessment(
  tabId: number,
  assessment: RiskAssessment,
): Promise<void> {
  const data = await chrome.storage.local.get(STORAGE_KEYS.TAB_ASSESSMENTS);
  const existing = (data[STORAGE_KEYS.TAB_ASSESSMENTS] as Record<string, RiskAssessment>) ?? {};
  existing[String(tabId)] = assessment;
  // Prune if cache grows overly large
  const keys = Object.keys(existing);
  if (keys.length > 60) {
    keys
      .sort((a, b) => (existing[a]?.timestamp ?? 0) - (existing[b]?.timestamp ?? 0))
      .slice(0, keys.length - 50)
      .forEach((k) => delete existing[k]);
  }
  await chrome.storage.local.set({ [STORAGE_KEYS.TAB_ASSESSMENTS]: existing });
}

export async function getTabAssessment(tabId: number): Promise<RiskAssessment | null> {
  const data = await chrome.storage.local.get(STORAGE_KEYS.TAB_ASSESSMENTS);
  const existing = (data[STORAGE_KEYS.TAB_ASSESSMENTS] as Record<string, RiskAssessment>) ?? {};
  return existing[String(tabId)] ?? null;
}

export async function deleteTabAssessment(tabId: number): Promise<void> {
  const data = await chrome.storage.local.get(STORAGE_KEYS.TAB_ASSESSMENTS);
  const existing = (data[STORAGE_KEYS.TAB_ASSESSMENTS] as Record<string, RiskAssessment>) ?? {};
  if (String(tabId) in existing) {
    delete existing[String(tabId)];
    await chrome.storage.local.set({ [STORAGE_KEYS.TAB_ASSESSMENTS]: existing });
  }
}
