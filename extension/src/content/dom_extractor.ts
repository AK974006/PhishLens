import { MAX_VISIBLE_TEXT_CHARS } from '../shared/constants';
import {
  PROTECTED_BRANDS,
  URGENCY_PHRASES,
  getRegistrableDomain,
} from '../shared/features_spec';

export const BANNER_HOST_ID = 'phishlens-banner-host';

export interface DomFeatures {
  num_forms: number;
  num_password_inputs: number;
  num_hidden_inputs: number;
  cross_origin_form_action: number;
  empty_or_js_form_action: number;
  external_script_ratio: number;
  external_link_ratio: number;
  null_or_hash_links_ratio: number;
  num_iframes: number;
  hidden_iframe_count: number;
  favicon_cross_origin: number;
  title_brand_mismatch: number;
  has_meta_refresh: number;
  inline_script_obfuscation_score: number;
  credential_keyword_density: number;
  urgency_countdown_present: number;
  inline_keypress_hints: number;
  inline_clipboard_block_hints: number;
  visible_text: string;
}

const COUNTDOWN_REGEX =
  /(?:\b\d{1,2}:\d{2}(?::\d{2})?\b|expires?\s+in\s+\d+|minutes?\s+remaining|hours?\s+left)/i;

const OBFUSCATION_PATTERNS: readonly RegExp[] = [
  /\batob\s*\(/g,
  /\beval\s*\(/g,
  /String\.fromCharCode/g,
  /\bnew\s+Function\s*\(/g,
  /\bunescape\s*\(/g,
  /(?:\\x[0-9a-fA-F]{2}){4,}/g,
];

function isOwnOverlayNode(el: Element | null): boolean {
  return Boolean(el && (el.id === BANNER_HOST_ID || el.closest(`#${BANNER_HOST_ID}`)));
}

export function extractVisibleText(doc: Document): string {
  const body = doc.body;
  if (!body) return '';
  const parts: string[] = [];
  const walker = doc.createTreeWalker(body, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      const parent = node.parentElement;
      if (!parent) return NodeFilter.FILTER_REJECT;
      if (isOwnOverlayNode(parent)) return NodeFilter.FILTER_REJECT;
      const tag = parent.tagName.toLowerCase();
      if (tag === 'script' || tag === 'style' || tag === 'noscript') {
        return NodeFilter.FILTER_REJECT;
      }
      return NodeFilter.FILTER_ACCEPT;
    },
  });

  let total = 0;
  let current = walker.nextNode();
  while (current && total < MAX_VISIBLE_TEXT_CHARS) {
    const text = (current.nodeValue ?? '').replace(/\s+/g, ' ').trim();
    if (text.length > 0) {
      parts.push(text);
      total += text.length + 1;
    }
    current = walker.nextNode();
  }
  return parts.join(' ').slice(0, MAX_VISIBLE_TEXT_CHARS);
}

export function extractDomFeatures(doc: Document, pageUrl: string): DomFeatures {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(pageUrl);
  } catch {
    parsedUrl = new URL('http://localhost/');
  }
  const pageRegDomain = getRegistrableDomain(parsedUrl.hostname);

  const forms = Array.from(doc.querySelectorAll('form')).filter((el) => !isOwnOverlayNode(el));
  const passwordInputs = Array.from(doc.querySelectorAll('input[type="password"]')).filter(
    (el) => !isOwnOverlayNode(el),
  );
  const hiddenInputs = Array.from(doc.querySelectorAll('input[type="hidden"]')).filter(
    (el) => !isOwnOverlayNode(el),
  );

  let crossOriginForm = 0;
  let emptyOrJsForm = 0;
  for (const form of forms) {
    const rawAction = (form.getAttribute('action') ?? '').trim();
    const hasSensitiveInput =
      Boolean(form.querySelector('input[type="password"], input[type="email"]')) ||
      passwordInputs.length > 0;

    if (!rawAction || rawAction === '#' || rawAction.toLowerCase().startsWith('javascript:')) {
      if (hasSensitiveInput) {
        emptyOrJsForm = 1;
      }
    } else {
      try {
        const actionUrl = new URL(rawAction, parsedUrl.href);
        const actionReg = getRegistrableDomain(actionUrl.hostname);
        if (actionReg && pageRegDomain && actionReg !== pageRegDomain) {
          crossOriginForm = 1;
        }
      } catch {
        // Ignore malformed relative action URLs
      }
    }
  }

  const allScripts = Array.from(doc.querySelectorAll('script'));
  const scriptsWithSrc = allScripts.filter((s) => Boolean(s.getAttribute('src')));
  let extScripts = 0;
  for (const s of scriptsWithSrc) {
    const src = (s.getAttribute('src') ?? '').trim();
    try {
      const srcUrl = new URL(src, parsedUrl.href);
      if (getRegistrableDomain(srcUrl.hostname) !== pageRegDomain) {
        extScripts += 1;
      }
    } catch {
      // Ignore invalid URL
    }
  }

  const anchors = Array.from(doc.querySelectorAll('a')).filter((el) => !isOwnOverlayNode(el));
  let extLinks = 0;
  let nullLinks = 0;
  for (const a of anchors) {
    const href = (a.getAttribute('href') ?? '').trim().toLowerCase();
    if (!href || href === '#' || href.startsWith('javascript:')) {
      nullLinks += 1;
    } else {
      try {
        const linkUrl = new URL(href, parsedUrl.href);
        if (getRegistrableDomain(linkUrl.hostname) !== pageRegDomain) {
          extLinks += 1;
        }
      } catch {
        // Ignore malformed URL
      }
    }
  }

  const iframes = Array.from(doc.querySelectorAll('iframe')).filter((el) => !isOwnOverlayNode(el));
  let hiddenIframes = 0;
  for (const frame of iframes) {
    const styleAttr = (frame.getAttribute('style') ?? '').toLowerCase().replace(/\s+/g, '');
    const w = (frame.getAttribute('width') ?? '').trim();
    const h = (frame.getAttribute('height') ?? '').trim();
    const computed = doc.defaultView?.getComputedStyle(frame);
    if (
      styleAttr.includes('display:none') ||
      styleAttr.includes('visibility:hidden') ||
      styleAttr.includes('opacity:0') ||
      w === '0' ||
      w === '1' ||
      h === '0' ||
      h === '1' ||
      computed?.display === 'none' ||
      computed?.visibility === 'hidden'
    ) {
      hiddenIframes += 1;
    }
  }

  let faviconCrossOrigin = 0;
  const iconLinks = Array.from(doc.querySelectorAll('link[rel]'));
  for (const link of iconLinks) {
    const rel = (link.getAttribute('rel') ?? '').toLowerCase();
    if (rel.includes('icon')) {
      const href = (link.getAttribute('href') ?? '').trim();
      if (href) {
        try {
          const favUrl = new URL(href, parsedUrl.href);
          if (getRegistrableDomain(favUrl.hostname) !== pageRegDomain) {
            faviconCrossOrigin = 1;
            break;
          }
        } catch {
          // Ignore malformed favicon URL
        }
      }
    }
  }

  const h1Text = Array.from(doc.querySelectorAll('h1'))
    .slice(0, 2)
    .filter((el) => !isOwnOverlayNode(el))
    .map((el) => el.textContent ?? '')
    .join(' ');
  const titleSurface = `${doc.title || ''} ${h1Text}`.toLowerCase();
  let titleBrandMismatch = 0;
  for (const [brand, allowedDomains] of Object.entries(PROTECTED_BRANDS)) {
    if (titleSurface.includes(brand) && !allowedDomains.includes(pageRegDomain)) {
      titleBrandMismatch = 1;
      break;
    }
  }

  const hasMetaRefresh = doc.querySelector('meta[http-equiv="refresh" i]') ? 1 : 0;

  const inlineScriptText = allScripts
    .filter((s) => !s.getAttribute('src'))
    .map((s) => s.textContent ?? '')
    .join('\n');

  let obfHits = 0;
  for (const pat of OBFUSCATION_PATTERNS) {
    const matches = inlineScriptText.match(pat);
    if (matches) obfHits += matches.length;
  }

  // Detect keylogger / clipboard-blocking patterns in inline attributes or scripts
  const keyHints =
    (inlineScriptText.match(/addEventListener\s*\(\s*['"](?:keydown|keyup|keypress)['"]/gi)?.length ?? 0) +
    doc.querySelectorAll('[onkeydown], [onkeyup], [onkeypress]').length;

  const clipboardBlockHints =
    /addEventListener\s*\(\s*['"](?:contextmenu|copy|paste|selectstart)['"]/i.test(inlineScriptText) ||
    Boolean(doc.querySelector('[oncontextmenu], [oncopy], [onpaste]'))
      ? 1
      : 0;

  const visibleText = extractVisibleText(doc);
  const lowerVis = visibleText.toLowerCase();
  let urgencyHits = 0;
  for (const phrase of URGENCY_PHRASES) {
    if (lowerVis.includes(phrase)) urgencyHits += 1;
  }

  return {
    num_forms: Math.min(forms.length, 20),
    num_password_inputs: Math.min(passwordInputs.length, 10),
    num_hidden_inputs: Math.min(hiddenInputs.length, 30),
    cross_origin_form_action: crossOriginForm,
    empty_or_js_form_action: emptyOrJsForm,
    external_script_ratio: scriptsWithSrc.length > 0 ? extScripts / scriptsWithSrc.length : 0,
    external_link_ratio: anchors.length > 0 ? extLinks / anchors.length : 0,
    null_or_hash_links_ratio: anchors.length > 0 ? nullLinks / anchors.length : 0,
    num_iframes: Math.min(iframes.length, 20),
    hidden_iframe_count: Math.min(hiddenIframes, 10),
    favicon_cross_origin: faviconCrossOrigin,
    title_brand_mismatch: titleBrandMismatch,
    has_meta_refresh: hasMetaRefresh,
    inline_script_obfuscation_score: Math.min(obfHits / 5, 1),
    credential_keyword_density: Math.min(urgencyHits / 4, 1),
    urgency_countdown_present: COUNTDOWN_REGEX.test(visibleText) ? 1 : 0,
    inline_keypress_hints: keyHints,
    inline_clipboard_block_hints: clipboardBlockHints,
    visible_text: visibleText,
  };
}
