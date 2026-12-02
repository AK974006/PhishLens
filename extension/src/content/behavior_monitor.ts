import type { TriggerReason } from '../shared/types';
import { BANNER_HOST_ID } from './dom_extractor';

export interface BehavioralState {
  late_injected_form_count: number;
  late_dom_mutation_burst: number;
  has_hidden_overlay_modal: number;
  keypress_listener_count: number;
  clipboard_or_contextmenu_block: number;
  submit_hijack_detected: number;
}

export class BehaviorMonitor {
  private observer: MutationObserver | null = null;
  private initialReady = false;
  private lateInjectedForms = 0;
  private lateMutations = 0;
  private hasHiddenOverlayModal = 0;
  private interactionKeyCount = 0;
  private submitBlocked = false;
  private siteTrustedOverride = false;
  private onTrigger: (reason: TriggerReason) => void;
  private debounceTimer: number | null = null;

  constructor(onTrigger: (reason: TriggerReason) => void) {
    this.onTrigger = onTrigger;
  }

  public start(): void {
    this.attachDomObserver();
    this.attachInteractionListeners();
    this.attachSubmitGuard();

    if (document.readyState === 'loading') {
      document.addEventListener(
        'DOMContentLoaded',
        () => {
          window.setTimeout(() => {
            this.initialReady = true;
            this.scanForOverlayModals();
          }, 150);
        },
        { once: true },
      );
    } else {
      window.setTimeout(() => {
        this.initialReady = true;
        this.scanForOverlayModals();
      }, 150);
    }
  }

  public setSubmissionBlocked(blocked: boolean): void {
    this.submitBlocked = blocked;
  }

  public setTrustedOverride(trusted: boolean): void {
    this.siteTrustedOverride = trusted;
    if (trusted) {
      this.submitBlocked = false;
    }
  }

  public getState(): BehavioralState {
    return {
      late_injected_form_count: Math.min(this.lateInjectedForms, 10),
      late_dom_mutation_burst: Math.min(this.lateMutations / 25, 1),
      has_hidden_overlay_modal: this.hasHiddenOverlayModal,
      keypress_listener_count: Math.min(this.interactionKeyCount, 10),
      clipboard_or_contextmenu_block: 0,
      submit_hijack_detected: this.submitBlocked ? 1 : 0,
    };
  }

  public stop(): void {
    if (this.observer) {
      this.observer.disconnect();
      this.observer = null;
    }
    if (this.debounceTimer !== null) {
      window.clearTimeout(this.debounceTimer);
    }
  }

  private scheduleTrigger(reason: TriggerReason, delayMs = 80): void {
    if (this.debounceTimer !== null) {
      window.clearTimeout(this.debounceTimer);
    }
    this.debounceTimer = window.setTimeout(() => {
      this.onTrigger(reason);
    }, delayMs);
  }

  private attachDomObserver(): void {
    const root = document.documentElement;
    if (!root || this.observer) return;

    this.observer = new MutationObserver((mutations) => {
      let sawSensitiveInjection = false;
      for (const m of mutations) {
        for (const node of Array.from(m.addedNodes)) {
          if (!(node instanceof Element)) continue;
          if (node.id === BANNER_HOST_ID || node.closest(`#${BANNER_HOST_ID}`)) {
            continue;
          }
          if (this.initialReady) {
            this.lateMutations += 1;
          }
          const tag = node.tagName.toLowerCase();
          const hasFormOrPwd =
            tag === 'form' ||
            (tag === 'input' && (node.getAttribute('type') ?? '').toLowerCase() === 'password') ||
            Boolean(node.querySelector('form, input[type="password"]'));

          if (this.initialReady && hasFormOrPwd) {
            this.lateInjectedForms += 1;
            sawSensitiveInjection = true;
          }
          if (this.checkOverlayModalElement(node)) {
            this.hasHiddenOverlayModal = 1;
            sawSensitiveInjection = true;
          }
        }

        if (m.type === 'attributes' && m.target instanceof Element) {
          if (m.target.id === BANNER_HOST_ID || m.target.closest(`#${BANNER_HOST_ID}`)) {
            continue;
          }
          if (this.initialReady && this.checkOverlayModalElement(m.target)) {
            this.hasHiddenOverlayModal = 1;
            sawSensitiveInjection = true;
          }
        }
      }

      if (sawSensitiveInjection) {
        this.scheduleTrigger('mutation', 60);
      }
    });

    this.observer.observe(root, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['style', 'class', 'hidden', 'aria-hidden'],
    });
  }

  private scanForOverlayModals(): void {
    const candidates = document.querySelectorAll('div, section, dialog, aside');
    for (const el of Array.from(candidates)) {
      if (el.id === BANNER_HOST_ID || el.closest(`#${BANNER_HOST_ID}`)) continue;
      if (this.checkOverlayModalElement(el)) {
        this.hasHiddenOverlayModal = 1;
        break;
      }
    }
  }

  private checkOverlayModalElement(el: Element): boolean {
    if (!el.querySelector('input[type="password"], input[type="email"]')) {
      return false;
    }
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
      return false;
    }
    const zIndex = Number.parseInt(style.zIndex || '0', 10);
    const isPositionedOverlay =
      (style.position === 'fixed' || style.position === 'absolute') && zIndex >= 40;
    return isPositionedOverlay || el.tagName.toLowerCase() === 'dialog';
  }

  private attachInteractionListeners(): void {
    document.addEventListener(
      'keyup',
      (event) => {
        const target = event.target;
        if (!(target instanceof HTMLInputElement)) return;
        const type = (target.type || '').toLowerCase();
        if (type === 'password' || type === 'email' || type === 'text') {
          this.interactionKeyCount += 1;
          if (this.interactionKeyCount === 1) {
            this.scheduleTrigger('interaction', 120);
          }
        }
      },
      true,
    );
  }

  private attachSubmitGuard(): void {
    document.addEventListener(
      'submit',
      (event) => {
        if (this.submitBlocked && !this.siteTrustedOverride) {
          event.preventDefault();
          event.stopImmediatePropagation();
          window.dispatchEvent(new CustomEvent('phishlens:submit-blocked'));
        }
      },
      true,
    );
  }
}
