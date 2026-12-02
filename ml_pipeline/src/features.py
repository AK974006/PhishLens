"""Canonical 38-feature schema and extractor shared with the browser extension.

The feature indices [0..37] MUST stay 1:1 synchronized with
`extension/src/shared/features_spec.ts` so `tabular_model.onnx` receives the exact
same feature ordering during training and in-browser inference.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import tldextract
from bs4 import BeautifulSoup

FEATURE_NAMES: tuple[str, ...] = (
    # Group 1: URL & Lexical (0..15)
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_subdomains",
    "num_dots",
    "num_hyphens_host",
    "num_digits_host",
    "digit_ratio_host",
    "has_ip_host",
    "has_at_symbol",
    "has_punycode",
    "is_https",
    "hostname_entropy",
    "suspicious_tld",
    "brand_in_subdomain_or_path",
    # Group 2: DOM Structure (16..29)
    "num_forms",
    "num_password_inputs",
    "num_hidden_inputs",
    "cross_origin_form_action",
    "empty_or_js_form_action",
    "external_script_ratio",
    "external_link_ratio",
    "null_or_hash_links_ratio",
    "num_iframes",
    "hidden_iframe_count",
    "favicon_cross_origin",
    "title_brand_mismatch",
    "has_meta_refresh",
    "inline_script_obfuscation_score",
    # Group 3: Behavioral & Dynamic Runtime (30..37)
    "late_injected_form_count",
    "late_dom_mutation_burst",
    "has_hidden_overlay_modal",
    "keypress_listener_count",
    "clipboard_or_contextmenu_block",
    "submit_hijack_detected",
    "credential_keyword_density",
    "urgency_countdown_present",
)

NUM_FEATURES: int = len(FEATURE_NAMES)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "click",
        "work", "zip", "mov", "cam", "icu", "buzz", "rest", "surf",
        "support", "monster", "cfd", "sbs", "quest",
    }
)

# Brand token -> canonical registrable domain stems
PROTECTED_BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"),
    "office365": ("office.com", "microsoft.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "icloud": ("icloud.com", "apple.com"),
    "google": ("google.com", "accounts.google.com", "gmail.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de"),
    "netflix": ("netflix.com",),
    "chase": ("chase.com", "jpmorganchase.com"),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "metamask": ("metamask.io",),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",),
    "linkedin": ("linkedin.com",),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com", "fb.com"),
    "github": ("github.com",),
    "stripe": ("stripe.com",),
}

URGENCY_PHRASES: tuple[str, ...] = (
    "verify your account",
    "account suspended",
    "unauthorized login",
    "unusual sign-in",
    "confirm your identity",
    "password expired",
    "within 24 hours",
    "security alert",
    "unlock your account",
    "update your billing",
    "seed phrase",
    "recovery phrase",
    "immediately verify",
    "action required",
    "limited access",
)

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_COUNTDOWN_RE = re.compile(
    r"(?:\b\d{1,2}:\d{2}(?::\d{2})?\b|expires?\s+in\s+\d+|minutes?\s+remaining|hours?\s+left)",
    re.IGNORECASE,
)
_OBFUSCATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\batob\s*\("),
    re.compile(r"\beval\s*\("),
    re.compile(r"String\.fromCharCode"),
    re.compile(r"\bnew\s+Function\s*\("),
    re.compile(r"\bunescape\s*\("),
    re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}"),
)

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def get_registrable_domain(hostname: str) -> str:
    """Extract eTLD+1 (registrable domain) without making network requests."""
    host = hostname.strip().lower().split(":")[0]
    if not host:
        return ""
    if _IPV4_RE.match(host) or host.startswith("["):
        return host
    ext = _TLD_EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


@dataclass
class BehavioralTelemetry:
    """Runtime behavioral signals collected post-hydration in browser or crawler."""

    late_injected_form_count: int = 0
    late_dom_mutation_burst: float = 0.0
    has_hidden_overlay_modal: int = 0
    keypress_listener_count: int = 0
    clipboard_or_contextmenu_block: int = 0
    submit_hijack_detected: int = 0
    visible_text: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def extract_lexical_features(url: str) -> dict[str, float]:
    """Extract the 16 URL/lexical features from a URL string."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    reg_domain = get_registrable_domain(hostname)

    ext = _TLD_EXTRACTOR(hostname)
    subdomain_parts = [p for p in ext.subdomain.split(".") if p] if ext.subdomain else []
    tld = ext.suffix.split(".")[-1].lower() if ext.suffix else ""

    num_digits_host = sum(ch.isdigit() for ch in hostname)
    host_len = len(hostname)
    has_ip = 1.0 if (_IPV4_RE.match(hostname) or ":" in hostname) else 0.0

    # Check if any protected brand appears outside its legitimate domain
    non_reg_surface = f"{ext.subdomain} {path} {query}".lower()
    brand_mismatch = 0.0
    for brand, allowed_domains in PROTECTED_BRANDS.items():
        if brand in non_reg_surface and reg_domain not in allowed_domains:
            brand_mismatch = 1.0
            break
        # Also detect brand typosquatting/combosquatting in registrable domain itself (e.g. paypal-verify.com)
        if brand in reg_domain and reg_domain not in allowed_domains:
            brand_mismatch = 1.0
            break

    url_without_fragment = url.split("#", 1)[0]

    return {
        "url_length": float(min(len(url), 512)),
        "hostname_length": float(min(host_len, 255)),
        "path_length": float(min(len(path), 512)),
        "query_length": float(min(len(query), 512)),
        "num_subdomains": float(len(subdomain_parts)),
        "num_dots": float(hostname.count(".")),
        "num_hyphens_host": float(hostname.count("-")),
        "num_digits_host": float(num_digits_host),
        "digit_ratio_host": float(num_digits_host / host_len) if host_len > 0 else 0.0,
        "has_ip_host": has_ip,
        "has_at_symbol": 1.0 if "@" in url_without_fragment else 0.0,
        "has_punycode": 1.0 if "xn--" in hostname else 0.0,
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "hostname_entropy": float(shannon_entropy(hostname)),
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "brand_in_subdomain_or_path": brand_mismatch,
    }


def extract_dom_and_behavioral_features(
    url: str,
    html: str,
    behavior: BehavioralTelemetry | None = None,
) -> dict[str, float]:
    """Extract all 38 lexical, DOM, and behavioral features for a page."""
    behavior = behavior or BehavioralTelemetry()
    lexical = extract_lexical_features(url)

    parsed = urlparse(url if "://" in url else f"http://{url}")
    page_host = (parsed.hostname or "").lower()
    page_reg_domain = get_registrable_domain(page_host)

    soup = BeautifulSoup(html or "", "html.parser")

    forms = soup.find_all("form")
    password_inputs = soup.find_all("input", attrs={"type": re.compile(r"^password$", re.I)})
    hidden_inputs = soup.find_all("input", attrs={"type": re.compile(r"^hidden$", re.I)})

    cross_origin_form = 0.0
    empty_js_form = 0.0
    for form in forms:
        action = (form.get("action") or "").strip()
        if not action or action == "#" or action.lower().startswith("javascript:"):
            if form.find("input", attrs={"type": re.compile(r"^(password|email)$", re.I)}) or password_inputs:
                empty_js_form = 1.0
        else:
            resolved = urlparse(action if "://" in action else f"{parsed.scheme}://{page_host}{action if action.startswith('/') else '/' + action}")
            action_reg = get_registrable_domain(resolved.hostname or "")
            if action_reg and page_reg_domain and action_reg != page_reg_domain:
                cross_origin_form = 1.0

    scripts_with_src = [s for s in soup.find_all("script") if s.get("src")]
    ext_scripts = 0
    for s in scripts_with_src:
        src = (s.get("src") or "").strip()
        if src.startswith(("http://", "https://", "//")):
            src_host = urlparse(f"https:{src}" if src.startswith("//") else src).hostname or ""
            if get_registrable_domain(src_host) != page_reg_domain:
                ext_scripts += 1
    external_script_ratio = ext_scripts / len(scripts_with_src) if scripts_with_src else 0.0

    anchors = soup.find_all("a")
    ext_links = 0
    null_links = 0
    for a in anchors:
        href = (a.get("href") or "").strip().lower()
        if not href or href == "#" or href.startswith("javascript:"):
            null_links += 1
        elif href.startswith(("http://", "https://", "//")):
            link_host = urlparse(f"https:{href}" if href.startswith("//") else href).hostname or ""
            if get_registrable_domain(link_host) != page_reg_domain:
                ext_links += 1
    total_links = len(anchors)
    external_link_ratio = ext_links / total_links if total_links else 0.0
    null_or_hash_links_ratio = null_links / total_links if total_links else 0.0

    iframes = soup.find_all("iframe")
    hidden_iframes = 0
    for frame in iframes:
        style = (frame.get("style") or "").lower().replace(" ", "")
        width = str(frame.get("width") or "").strip()
        height = str(frame.get("height") or "").strip()
        if (
            "display:none" in style
            or "visibility:hidden" in style
            or "opacity:0" in style
            or width in {"0", "1", "2", "0px", "1px"}
            or height in {"0", "1", "2", "0px", "1px"}
        ):
            hidden_iframes += 1

    favicon_cross_origin = 0.0
    for link in soup.find_all("link"):
        rels = [r.lower() for r in (link.get("rel") or [])]
        if any("icon" in r for r in rels):
            href = (link.get("href") or "").strip()
            if href.startswith(("http://", "https://", "//")):
                fav_host = urlparse(f"https:{href}" if href.startswith("//") else href).hostname or ""
                if get_registrable_domain(fav_host) != page_reg_domain:
                    favicon_cross_origin = 1.0
                    break

    title_text = (soup.title.string if soup.title and soup.title.string else "")
    h1_text = " ".join(h.get_text(" ", strip=True) for h in soup.find_all("h1")[:2])
    title_surface = f"{title_text} {h1_text}".lower()
    title_brand_mismatch = 0.0
    for brand, allowed_domains in PROTECTED_BRANDS.items():
        if brand in title_surface and page_reg_domain not in allowed_domains:
            title_brand_mismatch = 1.0
            break

    has_meta_refresh = 1.0 if soup.find("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)}) else 0.0

    inline_script_text = "\n".join(s.get_text() for s in soup.find_all("script") if not s.get("src"))
    obf_hits = sum(len(pat.findall(inline_script_text)) for pat in _OBFUSCATION_PATTERNS)
    inline_script_obfuscation_score = float(min(obf_hits / 5.0, 1.0))

    # Visible text for credential keyword density & countdown detection
    visible_text = behavior.visible_text.strip()
    if not visible_text:
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        visible_text = soup.get_text(" ", strip=True)

    lower_vis = visible_text.lower()
    phrase_hits = sum(1 for phrase in URGENCY_PHRASES if phrase in lower_vis)
    credential_keyword_density = float(min(phrase_hits / 4.0, 1.0))
    urgency_countdown_present = 1.0 if _COUNTDOWN_RE.search(visible_text) else 0.0

    # Heuristic fallback if HTML itself contains inline keylogger/contextmenu blocks
    clipboard_block = float(behavior.clipboard_or_contextmenu_block)
    if clipboard_block == 0.0 and ("oncontextmenu" in html.lower() or "preventdefault()" in inline_script_text.lower()):
        if "contextmenu" in inline_script_text.lower() or "oncontextmenu" in html.lower():
            clipboard_block = 1.0

    features = {
        **lexical,
        "num_forms": float(min(len(forms), 20)),
        "num_password_inputs": float(min(len(password_inputs), 10)),
        "num_hidden_inputs": float(min(len(hidden_inputs), 30)),
        "cross_origin_form_action": cross_origin_form,
        "empty_or_js_form_action": empty_js_form,
        "external_script_ratio": float(external_script_ratio),
        "external_link_ratio": float(external_link_ratio),
        "null_or_hash_links_ratio": float(null_or_hash_links_ratio),
        "num_iframes": float(min(len(iframes), 20)),
        "hidden_iframe_count": float(min(hidden_iframes, 10)),
        "favicon_cross_origin": favicon_cross_origin,
        "title_brand_mismatch": title_brand_mismatch,
        "has_meta_refresh": has_meta_refresh,
        "inline_script_obfuscation_score": inline_script_obfuscation_score,
        "late_injected_form_count": float(min(behavior.late_injected_form_count, 10)),
        "late_dom_mutation_burst": float(min(behavior.late_dom_mutation_burst, 1.0)),
        "has_hidden_overlay_modal": float(behavior.has_hidden_overlay_modal),
        "keypress_listener_count": float(min(behavior.keypress_listener_count, 10)),
        "clipboard_or_contextmenu_block": clipboard_block,
        "submit_hijack_detected": float(behavior.submit_hijack_detected),
        "credential_keyword_density": credential_keyword_density,
        "urgency_countdown_present": urgency_countdown_present,
    }
    return features


def vectorize_features(feature_dict: dict[str, float]) -> list[float]:
    """Convert feature mapping to ordered float32 vector matching FEATURE_NAMES."""
    return [float(feature_dict.get(name, 0.0)) for name in FEATURE_NAMES]
