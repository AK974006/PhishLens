"""Headless Playwright crawler for collecting post-JavaScript rendered DOM snapshots.

Collects live samples from phishing feeds (PhishTank, OpenPhish) and benign sites
(Tranco Top-1M), simulating human interaction (mousemove, scroll, timed dwell)
to trigger dynamic JS-cloaked phishing modals before extracting all 38 features.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import logging
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

import httpx
from playwright.async_api import BrowserContext, Page, async_playwright

from src.features import (
    BehavioralTelemetry,
    extract_dom_and_behavioral_features,
)

logger = logging.getLogger(__name__)

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
PHISHTANK_FEED_URL = "https://data.phishtank.com/data/online-valid.csv"
TRANCO_FEED_URL = "https://tranco-list.eu/top-1m.csv.zip"

# Injected before any page script executes to defeat crawler cloaking and observe
# dynamic DOM mutations, late-injected forms, keystroke listeners, and submit hijacks.
RUNTIME_INSTRUMENTATION_JS = """
(() => {
  const telemetry = {
    initialReady: false,
    lateInjectedForms: 0,
    lateMutationCount: 0,
    hasHiddenOverlayModal: 0,
    keypressListeners: 0,
    clipboardOrContextmenuBlock: 0,
    submitHijackDetected: 0,
  };

  window.__phishlensTelemetry = telemetry;

  const origAddEventListener = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function(type, listener, options) {
    const t = String(type || '').toLowerCase();
    if (t === 'keydown' || t === 'keyup' || t === 'keypress') {
      telemetry.keypressListeners += 1;
    } else if (t === 'contextmenu' || t === 'copy' || t === 'paste' || t === 'selectstart') {
      telemetry.clipboardOrContextmenuBlock = 1;
    } else if (t === 'submit') {
      telemetry.submitHijackDetected = 1;
    }
    return origAddEventListener.call(this, type, listener, options);
  };

  const inspectElement = (el) => {
    if (!el || el.nodeType !== 1) return;
    const tag = el.tagName ? el.tagName.toLowerCase() : '';
    const hasFormOrPwd =
      tag === 'form' ||
      (tag === 'input' && (el.getAttribute('type') || '').toLowerCase() === 'password') ||
      Boolean(el.querySelector && el.querySelector('form, input[type="password"]'));

    if (telemetry.initialReady && hasFormOrPwd) {
      telemetry.lateInjectedForms += 1;
    }

    if (el.querySelectorAll) {
      const style = window.getComputedStyle ? window.getComputedStyle(el) : null;
      if (style && (style.position === 'fixed' || style.position === 'absolute')) {
        const z = parseInt(style.zIndex || '0', 10);
        if (z >= 50 && el.querySelector('input[type="password"], input[type="email"]')) {
          telemetry.hasHiddenOverlayModal = 1;
        }
      }
    }
  };

  const startObserver = () => {
    const root = document.documentElement || document.body;
    if (!root) return;
    const observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        if (telemetry.initialReady) {
          telemetry.lateMutationCount += m.addedNodes.length;
        }
        m.addedNodes.forEach(inspectElement);
      }
    });
    observer.observe(root, { childList: true, subtree: true });
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      startObserver();
      setTimeout(() => { telemetry.initialReady = true; }, 120);
    });
  } else {
    startObserver();
    setTimeout(() => { telemetry.initialReady = true; }, 120);
  }
})();
"""


async def fetch_openphish_urls(limit: int = 100) -> list[str]:
    """Fetch recent phishing URLs from OpenPhish community feed."""
    async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
        resp = await client.get(OPENPHISH_FEED_URL)
        resp.raise_for_status()
        urls = [line.strip() for line in resp.text.splitlines() if line.strip().startswith("http")]
        return urls[:limit]


async def fetch_phishtank_urls(limit: int = 100) -> list[str]:
    """Fetch verified online phishing URLs from PhishTank CSV feed."""
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(PHISHTANK_FEED_URL)
        resp.raise_for_status()
        reader = csv.DictReader(io.StringIO(resp.text))
        urls: list[str] = []
        for row in reader:
            url = (row.get("url") or "").strip()
            if url.startswith("http"):
                urls.append(url)
                if len(urls) >= limit:
                    break
        return urls


async def fetch_tranco_urls(limit: int = 100) -> list[str]:
    """Fetch top benign domains from Tranco Top-1M archive."""
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(TRANCO_FEED_URL)
        resp.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            first_name = zf.namelist()[0]
            with zf.open(first_name) as fh:
                text_stream = io.TextIOWrapper(fh, encoding="utf-8")
                reader = csv.reader(text_stream)
                urls: list[str] = []
                for row in reader:
                    if len(row) >= 2:
                        urls.append(f"https://{row[1].strip()}")
                        if len(urls) >= limit:
                            break
                return urls


async def crawl_single_url(
    context: BrowserContext,
    url: str,
    label: int,
    dwell_ms: int = 2000,
    timeout_ms: int = 15000,
) -> dict[str, Any] | None:
    """Render a URL in Chromium, trigger cloaking heuristics, and extract features."""
    page: Page | None = None
    try:
        page = await context.new_page()
        await page.add_init_script(RUNTIME_INSTRUMENTATION_JS)
        await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)

        # Simulate realistic user activity to coax anti-bot/time-delayed cloaking scripts
        try:
            await page.mouse.move(180, 220)
            await page.mouse.move(420, 310)
            await page.evaluate("window.scrollTo(0, Math.min(300, document.body ? document.body.scrollHeight : 0))")
        except Exception:
            pass

        await page.wait_for_timeout(dwell_ms)

        html = await page.content()
        visible_text = await page.evaluate(
            "() => (document.body && document.body.innerText) ? document.body.innerText.slice(0, 4000) : ''"
        )
        raw_tel = await page.evaluate("() => window.__phishlensTelemetry || {}")
        final_url = page.url

        behavior = BehavioralTelemetry(
            late_injected_form_count=int(raw_tel.get("lateInjectedForms", 0)),
            late_dom_mutation_burst=min(float(raw_tel.get("lateMutationCount", 0)) / 25.0, 1.0),
            has_hidden_overlay_modal=int(raw_tel.get("hasHiddenOverlayModal", 0)),
            keypress_listener_count=int(raw_tel.get("keypressListeners", 0)),
            clipboard_or_contextmenu_block=int(raw_tel.get("clipboardOrContextmenuBlock", 0)),
            submit_hijack_detected=int(raw_tel.get("submitHijackDetected", 0)),
            visible_text=visible_text,
        )
        features = extract_dom_and_behavioral_features(final_url, html, behavior)

        return {
            "url": final_url,
            "source_url": url,
            "label": label,
            "visible_text": visible_text[:2000],
            "features": features,
            "behavior": asdict(behavior),
        }
    except Exception as exc:
        logger.warning("Failed to crawl %s: %s", url, exc)
        return None
    finally:
        if page is not None:
            await page.close()


async def crawl_urls(
    targets: list[tuple[str, int]],
    output_path: Path,
    concurrency: int = 4,
    dwell_ms: int = 2000,
) -> list[dict[str, Any]]:
    """Crawl a list of (url, label) pairs concurrently and save JSONL snapshots."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    semaphore = asyncio.Semaphore(concurrency)
    results: list[dict[str, Any]] = []

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context(
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            viewport={"width": 1280, "height": 800},
            ignore_https_errors=True,
        )

        async def _worker(url: str, label: int) -> dict[str, Any] | None:
            async with semaphore:
                return await crawl_single_url(context, url, label, dwell_ms=dwell_ms)

        records = await asyncio.gather(*(_worker(u, lbl) for u, lbl in targets))
        for rec in records:
            if rec is not None:
                results.append(rec)

        await context.close()
        await browser.close()

    with output_path.open("w", encoding="utf-8") as fh:
        for rec in results:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    logger.info("Saved %d crawled records to %s", len(results), output_path)
    return results


def load_manifest_targets(manifest_path: Path) -> list[tuple[str, int]]:
    """Load (url, label) tuples from a CSV with columns `url,label`."""
    targets: list[tuple[str, int]] = []
    with manifest_path.open("r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            url = (row.get("url") or "").strip()
            if url:
                targets.append((url, int(row.get("label", 0))))
    return targets


async def _async_main(args: argparse.Namespace) -> None:
    targets: list[tuple[str, int]] = []
    if args.manifest:
        targets.extend(load_manifest_targets(Path(args.manifest)))
    else:
        if args.openphish > 0:
            for u in await fetch_openphish_urls(args.openphish):
                targets.append((u, 1))
        if args.phishtank > 0:
            for u in await fetch_phishtank_urls(args.phishtank):
                targets.append((u, 1))
        if args.tranco > 0:
            for u in await fetch_tranco_urls(args.tranco):
                targets.append((u, 0))

    if not targets:
        logger.warning("No URLs selected to crawl.")
        return

    await crawl_urls(
        targets=targets,
        output_path=Path(args.output),
        concurrency=args.concurrency,
        dwell_ms=args.dwell_ms,
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Playwright post-JS phishing & benign DOM crawler")
    parser.add_argument("--manifest", type=str, default="", help="Optional CSV file with url,label columns")
    parser.add_argument("--openphish", type=int, default=50, help="Number of OpenPhish URLs to fetch")
    parser.add_argument("--phishtank", type=int, default=0, help="Number of PhishTank URLs to fetch")
    parser.add_argument("--tranco", type=int, default=50, help="Number of Tranco Top-1M URLs to fetch")
    parser.add_argument("--concurrency", type=int, default=4, help="Concurrent browser pages")
    parser.add_argument("--dwell-ms", type=int, default=2000, help="Post-load wait ms to reveal cloaked modals")
    parser.add_argument("--output", type=str, default="data/crawled.jsonl", help="Output JSONL path")
    args = parser.parse_args()
    asyncio.run(_async_main(args))


if __name__ == "__main__":
    main()
