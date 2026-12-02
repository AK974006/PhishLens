import type { ExtensionMessage } from '../shared/types';
import { TwoStageInferenceEngine } from './pipeline';

const engine = new TwoStageInferenceEngine();

// Warm models immediately when the offscreen document mounts
void engine.warmup().catch((err) => {
  console.error('[PhishLens Offscreen] Initial warmup failed:', err);
});

chrome.runtime.onMessage.addListener((message: ExtensionMessage, _sender, sendResponse) => {
  if (message.type === 'PING_OFFSCREEN') {
    sendResponse({ ready: true });
    return false;
  }

  if (message.type === 'OFFSCREEN_WARMUP') {
    engine
      .warmup()
      .then(() => sendResponse({ warmed: true }))
      .catch((err: unknown) => {
        console.error('[PhishLens Offscreen] Warmup error:', err);
        sendResponse({ warmed: false, error: String(err) });
      });
    return true;
  }

  if (message.type === 'OFFSCREEN_INFER') {
    engine
      .evaluate(message.payload)
      .then(sendResponse)
      .catch((err: unknown) => {
        console.error('[PhishLens Offscreen] Inference error:', err);
        sendResponse(undefined);
      });
    return true;
  }

  return false;
});
