import { describe, expect, it } from 'vitest';
import { extractLexicalFeatures } from '../../src/content/lexical';
import { FEATURE_NAMES, NUM_FEATURES, getRegistrableDomain } from '../../src/shared/features_spec';

describe('Feature schema & lexical extractor', () => {
  it('defines at least 35 canonical features with zero duplicates', () => {
    expect(NUM_FEATURES).toBe(38);
    expect(new Set(FEATURE_NAMES).size).toBe(38);
  });

  it('extracts registrable domains accurately including ccSLDs', () => {
    expect(getRegistrableDomain('login.verify.paypal.evil.xyz')).toBe('evil.xyz');
    expect(getRegistrableDomain('portal.bank.co.uk')).toBe('bank.co.uk');
    expect(getRegistrableDomain('192.168.1.10')).toBe('192.168.1.10');
  });

  it('flags brand impersonation, punycode, and suspicious TLDs', () => {
    const feats = extractLexicalFeatures(
      'http://paypal.verify-account.xn--pple-43d.xyz/signin?token=123',
    );
    expect(feats.is_https).toBe(0);
    expect(feats.has_punycode).toBe(1);
    expect(feats.suspicious_tld).toBe(1);
    expect(feats.brand_in_subdomain_or_path).toBe(1);
    expect(feats.num_subdomains).toBeGreaterThanOrEqual(2);
  });

  it('treats legitimate brand login URL cleanly', () => {
    const feats = extractLexicalFeatures('https://accounts.google.com/signin/v2');
    expect(feats.is_https).toBe(1);
    expect(feats.has_punycode).toBe(0);
    expect(feats.suspicious_tld).toBe(0);
    expect(feats.brand_in_subdomain_or_path).toBe(0);
  });
});
