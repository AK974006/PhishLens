/**
 * Canonical 38-feature schema synchronized 1:1 with `ml_pipeline/src/features.py`.
 * Any change here MUST be mirrored in Python before re-exporting ONNX models.
 */

export const FEATURE_NAMES = [
  // Group 1: URL & Lexical (0..15)
  'url_length',
  'hostname_length',
  'path_length',
  'query_length',
  'num_subdomains',
  'num_dots',
  'num_hyphens_host',
  'num_digits_host',
  'digit_ratio_host',
  'has_ip_host',
  'has_at_symbol',
  'has_punycode',
  'is_https',
  'hostname_entropy',
  'suspicious_tld',
  'brand_in_subdomain_or_path',
  // Group 2: DOM Structure (16..29)
  'num_forms',
  'num_password_inputs',
  'num_hidden_inputs',
  'cross_origin_form_action',
  'empty_or_js_form_action',
  'external_script_ratio',
  'external_link_ratio',
  'null_or_hash_links_ratio',
  'num_iframes',
  'hidden_iframe_count',
  'favicon_cross_origin',
  'title_brand_mismatch',
  'has_meta_refresh',
  'inline_script_obfuscation_score',
  // Group 3: Behavioral & Dynamic Runtime (30..37)
  'late_injected_form_count',
  'late_dom_mutation_burst',
  'has_hidden_overlay_modal',
  'keypress_listener_count',
  'clipboard_or_contextmenu_block',
  'submit_hijack_detected',
  'credential_keyword_density',
  'urgency_countdown_present',
] as const;

export type FeatureName = (typeof FEATURE_NAMES)[number];

export const NUM_FEATURES = FEATURE_NAMES.length;

export const SUSPICIOUS_TLDS = new Set<string>([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'club',
  'click',
  'work',
  'zip',
  'mov',
  'cam',
  'icu',
  'buzz',
  'rest',
  'surf',
  'support',
  'monster',
  'cfd',
  'sbs',
  'quest',
]);

export const PROTECTED_BRANDS: Record<string, readonly string[]> = {
  paypal: ['paypal.com'],
  microsoft: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'],
  office365: ['office.com', 'microsoft.com', 'microsoftonline.com'],
  apple: ['apple.com', 'icloud.com'],
  icloud: ['icloud.com', 'apple.com'],
  google: ['google.com', 'accounts.google.com', 'gmail.com'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.de'],
  netflix: ['netflix.com'],
  chase: ['chase.com', 'jpmorganchase.com'],
  bankofamerica: ['bankofamerica.com'],
  wellsfargo: ['wellsfargo.com'],
  coinbase: ['coinbase.com'],
  binance: ['binance.com'],
  metamask: ['metamask.io'],
  docusign: ['docusign.com', 'docusign.net'],
  dropbox: ['dropbox.com'],
  linkedin: ['linkedin.com'],
  instagram: ['instagram.com'],
  facebook: ['facebook.com', 'fb.com'],
  github: ['github.com'],
  stripe: ['stripe.com'],
};

export const URGENCY_PHRASES: readonly string[] = [
  'verify your account',
  'account suspended',
  'unauthorized login',
  'unusual sign-in',
  'confirm your identity',
  'password expired',
  'within 24 hours',
  'security alert',
  'unlock your account',
  'update your billing',
  'seed phrase',
  'recovery phrase',
  'immediately verify',
  'action required',
  'limited access',
];

const MULTI_PART_SUFFIXES = new Set<string>([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'co.in',
  'com.br',
]);

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function isIpHostname(hostname: string): boolean {
  const clean = hostname.trim().replace(/^\[|\]$/g, '');
  return IPV4_REGEX.test(clean) || clean.includes(':');
}

export function getRegistrableDomain(hostname: string): string {
  const host = hostname.trim().toLowerCase().split(':')[0];
  if (!host) return '';
  if (isIpHostname(host) || !host.includes('.')) return host;
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function getSubdomainLabels(hostname: string): string[] {
  const host = hostname.trim().toLowerCase().split(':')[0];
  const reg = getRegistrableDomain(host);
  if (!host || !reg || host === reg) return [];
  const prefix = host.slice(0, host.length - reg.length).replace(/\.$/, '');
  return prefix ? prefix.split('.').filter(Boolean) : [];
}

export function shannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function vectorizeFeatureMap(featureMap: Record<string, number>): number[] {
  return FEATURE_NAMES.map((name) => {
    const val = featureMap[name];
    return Number.isFinite(val) ? val : 0;
  });
}
