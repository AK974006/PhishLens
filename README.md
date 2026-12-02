# PhishLens — AI-Augmented Browser Anti-Phishing Extension

AI-augmented Chrome Manifest V3 anti-phishing extension that detects zero-day domains, JavaScript-assembled DOMs, and crawler-cloaked login modals in real time using a two-stage on-device ONNX inference cascade inside an MV3 Offscreen Document.

## Architecture

```
Content Script (src/content/)
  ├── lexical.ts            16 URL & lexical signals (entropy, punycode, IP host, brand tokens)
  ├── dom_extractor.ts      14 DOM signals (hidden inputs, cross-origin form action, hotlinked favicon, title mismatch)
  └── behavior_monitor.ts   MutationObserver (late-injected modals), keyup/submit guard
          │
          ▼  chrome.runtime.sendMessage (ANALYZE_PAGE)
Service Worker (src/background/service_worker.ts)
  ├── Checks local allowlist in chrome.storage.local
  ├── Ensures Offscreen Document stays warm
  └── Routes payload -> Offscreen Document -> saves tab assessment & updates badge
          │
          ▼  chrome.runtime.sendMessage (OFFSCREEN_INFER)
Offscreen Document (src/offscreen/)
  ├── Stage A (tabular_runner.ts): ONNX Runtime Web (WebGPU -> WASM fallback) + LightGBM 38-feature model (~5 ms)
  └── Stage B (semantic_runner.ts): Transformers.js INT8-quantized Transformer for ambiguous/credential pages (~45 ms)
          │
          ▼
Warning UI (src/ui/)
  ├── warning_banner.ts     Isolated Shadow DOM alert, blocks form submission by default, plain-language reasons, "Trust this site"
  └── popup.html / popup.ts Active tab score, stage latencies, URL scanner, allowlist manager
```

## Project Structure

- `ml_pipeline/` — Playwright post-JS crawler, 38-feature schema, LightGBM Stage A trainer, INT8 Transformer Stage B trainer, and ONNX export CLI.
- `extension/` — Chrome Manifest V3 TypeScript + Vite + CRXJS extension, Offscreen Document inference engine, Shadow DOM warning UI, Vitest unit tests, and Playwright E2E tests.

## Prerequisites

- **Node.js** 20+ (verified on v24) and **npm**
- **Python** 3.11+ (verified on 3.12)
- **Google Chrome / Chromium** (Playwright installs Chromium for E2E & crawler)

## Quick Start (One-Click Windows Launcher)

Run the entire project (Python ML verification, extension build, unit + E2E tests, and Chromium launch with PhishLens pre-loaded):

```bat
run_phishlens.bat
```

Optional flags:
- `run_phishlens.bat --test-only` — Build and run all tests (`pytest`, Vitest, Playwright E2E) without opening a browser window.
- `run_phishlens.bat --train` — Force re-training and ONNX export of Stage A + Stage B models before building and testing.
- `run_phishlens.bat --crawl` — Crawl live OpenPhish + Tranco sites with Playwright, retrain/export models, build, and launch.

## 1. Train & Export ONNX Models (`ml_pipeline/`)

```powershell
cd ml_pipeline
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
playwright install chromium

# (Optional) Crawl live PhishTank / OpenPhish + Tranco Top-1M post-JS DOM snapshots:
python -m src.crawler --openphish 50 --tranco 50 --output data/crawled.jsonl

# Train Stage A (LightGBM -> tabular_model.onnx) & Stage B (INT8 Transformer -> semantic/onnx/model_quantized.onnx):
python -m src.export_all --output-dir ../extension/public/models

# Run Python ML pipeline tests:
pytest
```

## 2. Build the Chrome Extension (`extension/`)

```powershell
cd extension
npm install
npm run build
```

This copies `onnxruntime-web` WASM runtime files into `extension/public/ort-wasm/`, type-checks with `tsc --noEmit`, and bundles the MV3 extension into `extension/dist/`.

## 3. Load Unpacked in Chrome (or Install from GitHub Release)

### From Source Build
1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select `extension/dist/`.
4. Click the **PhishLens** toolbar icon to inspect the active tab's risk status, paste any URL to scan, or manage your local allowlist.

### From Public Release `.zip` (Free Distribution)
1. Download `phishlens-v1.0.0.zip` from **GitHub Releases** and extract it to a folder (e.g. `phishlens/`).
2. Open `chrome://extensions` in Chrome and enable **Developer mode**.
3. Click **Load unpacked** and select the extracted folder (the one containing `manifest.json`).

## 4. Run Tests

```powershell
cd extension

# Unit tests (lexical extractor + two-stage cascade logic):
npm run test:unit

# Playwright E2E suite (loads extension/dist in Chromium and tests dynamic JS-cloaked phishing):
npx playwright install chromium
npm run test:e2e
```
