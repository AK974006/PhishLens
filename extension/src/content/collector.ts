import { vectorizeFeatureMap } from '../shared/features_spec';
import type { AnalysisPayload, TriggerReason } from '../shared/types';
import type { BehaviorMonitor } from './behavior_monitor';
import { extractDomFeatures } from './dom_extractor';
import { extractLexicalFeatures } from './lexical';

export function collectAnalysisPayload(
  monitor: BehaviorMonitor,
  triggerReason: TriggerReason,
  overrideUrl?: string,
): AnalysisPayload {
  const targetUrl = overrideUrl || window.location.href;
  const lexical = extractLexicalFeatures(targetUrl);
  const dom = extractDomFeatures(document, targetUrl);
  const behavior = monitor.getState();

  const featureMap: Record<string, number> = {
    ...lexical,
    num_forms: dom.num_forms,
    num_password_inputs: dom.num_password_inputs,
    num_hidden_inputs: dom.num_hidden_inputs,
    cross_origin_form_action: dom.cross_origin_form_action,
    empty_or_js_form_action: dom.empty_or_js_form_action,
    external_script_ratio: dom.external_script_ratio,
    external_link_ratio: dom.external_link_ratio,
    null_or_hash_links_ratio: dom.null_or_hash_links_ratio,
    num_iframes: dom.num_iframes,
    hidden_iframe_count: dom.hidden_iframe_count,
    favicon_cross_origin: dom.favicon_cross_origin,
    title_brand_mismatch: dom.title_brand_mismatch,
    has_meta_refresh: dom.has_meta_refresh,
    inline_script_obfuscation_score: dom.inline_script_obfuscation_score,
    late_injected_form_count: behavior.late_injected_form_count,
    late_dom_mutation_burst: behavior.late_dom_mutation_burst,
    has_hidden_overlay_modal: behavior.has_hidden_overlay_modal,
    keypress_listener_count: Math.min(
      behavior.keypress_listener_count + dom.inline_keypress_hints,
      10,
    ),
    clipboard_or_contextmenu_block:
      behavior.clipboard_or_contextmenu_block || dom.inline_clipboard_block_hints ? 1 : 0,
    submit_hijack_detected:
      behavior.submit_hijack_detected ||
      (dom.empty_or_js_form_action === 1 && dom.num_password_inputs > 0)
        ? 1
        : 0,
    credential_keyword_density: dom.credential_keyword_density,
    urgency_countdown_present: dom.urgency_countdown_present,
  };

  let hostname = '';
  try {
    hostname = new URL(targetUrl).hostname.toLowerCase();
  } catch {
    hostname = window.location.hostname.toLowerCase();
  }

  return {
    url: targetUrl,
    hostname,
    title: document.title || '',
    features: vectorizeFeatureMap(featureMap),
    featureMap,
    visibleText: dom.visible_text,
    triggerReason,
    timestamp: Date.now(),
  };
}
