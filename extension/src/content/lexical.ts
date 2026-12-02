import {
  PROTECTED_BRANDS,
  SUSPICIOUS_TLDS,
  getRegistrableDomain,
  getSubdomainLabels,
  isIpHostname,
  shannonEntropy,
} from '../shared/features_spec';

export interface LexicalFeatures {
  url_length: number;
  hostname_length: number;
  path_length: number;
  query_length: number;
  num_subdomains: number;
  num_dots: number;
  num_hyphens_host: number;
  num_digits_host: number;
  digit_ratio_host: number;
  has_ip_host: number;
  has_at_symbol: number;
  has_punycode: number;
  is_https: number;
  hostname_entropy: number;
  suspicious_tld: number;
  brand_in_subdomain_or_path: number;
}

export function extractLexicalFeatures(rawUrl: string): LexicalFeatures {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    parsed = new URL(`http://${rawUrl}`);
  }

  const hostname = parsed.hostname.toLowerCase();
  const path = parsed.pathname || '';
  const query = parsed.search ? parsed.search.slice(1) : '';
  const regDomain = getRegistrableDomain(hostname);
  const subdomains = getSubdomainLabels(hostname);

  const hostParts = hostname.split('.').filter(Boolean);
  const tld = hostParts.length > 0 ? hostParts[hostParts.length - 1] : '';

  let numDigitsHost = 0;
  let numDots = 0;
  let numHyphensHost = 0;
  for (const ch of hostname) {
    if (ch >= '0' && ch <= '9') numDigitsHost += 1;
    else if (ch === '.') numDots += 1;
    else if (ch === '-') numHyphensHost += 1;
  }

  const hostLen = hostname.length;
  const urlWithoutFragment = rawUrl.split('#', 1)[0];

  const nonRegSurface = `${subdomains.join('.')} ${path} ${query}`.toLowerCase();
  const normalizedSurface = nonRegSurface
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's');
  const normalizedRegDomain = regDomain
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's');

  let brandMismatch = 0;
  for (const [brand, allowedDomains] of Object.entries(PROTECTED_BRANDS)) {
    const isAllowed = allowedDomains.includes(regDomain);
    const brandLeetAlt = brand.replace(/i/g, 'l');
    const inSurface =
      nonRegSurface.includes(brand) ||
      normalizedSurface.includes(brand) ||
      normalizedSurface.includes(brandLeetAlt);
    const inRegDomain =
      regDomain.includes(brand) ||
      normalizedRegDomain.includes(brand) ||
      normalizedRegDomain.includes(brandLeetAlt);

    if (!isAllowed && (inSurface || inRegDomain)) {
      brandMismatch = 1;
      break;
    }
  }

  return {
    url_length: Math.min(rawUrl.length, 512),
    hostname_length: Math.min(hostLen, 255),
    path_length: Math.min(path.length, 512),
    query_length: Math.min(query.length, 512),
    num_subdomains: subdomains.length,
    num_dots: numDots,
    num_hyphens_host: numHyphensHost,
    num_digits_host: numDigitsHost,
    digit_ratio_host: hostLen > 0 ? numDigitsHost / hostLen : 0,
    has_ip_host: isIpHostname(hostname) ? 1 : 0,
    has_at_symbol: urlWithoutFragment.includes('@') ? 1 : 0,
    has_punycode: hostname.includes('xn--') ? 1 : 0,
    is_https: parsed.protocol === 'https:' ? 1 : 0,
    hostname_entropy: shannonEntropy(hostname),
    suspicious_tld: SUSPICIOUS_TLDS.has(tld) ? 1 : 0,
    brand_in_subdomain_or_path: brandMismatch,
  };
}
