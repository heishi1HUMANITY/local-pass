import { createNativeDomAccess, getDeepActiveElement, isTrulyVisible } from "./content/dom-safe.js";
import { handleSaveContentMessage, initSaveContentListeners } from "./content-save.js";
import {
  recordPasswordGesture,
  matchesPasswordGesture,
  type GestureProof,
  findPasswordInputs,
  injectCredentialsIntoDom,
  isPendingFillTargetValid,
  prepareInlineFillTarget,
  preparePopupFillTarget,
  resolveContentInjectOptions,
  shouldInvalidatePendingFillOnFocus,
  type PendingContentFillState,
} from "./content-core.js";
import type {
  BackgroundResponse,
  InjectCredentialsMessage,
  PrepareFillTargetMessage,
  ReleaseFillTargetMessage,
} from "./shared/protocol.js";
import { clearTimer, scheduleUiTimeout, type TimerHandle } from "./shared/timers.js";

const OVERLAY_HOST_ID = "localpass-overlay-host";

let activePasswordInput: HTMLInputElement | null = null;
let gestureProof: GestureProof = null;
const documentHasFocus = Document.prototype.hasFocus;

function recordTrustedFieldGesture(event: Event): void {
  const target = event.target instanceof HTMLInputElement ? event.target : null;
  gestureProof = recordPasswordGesture(target, event.isTrusted, performance.now(), createNativeDomAccess(document));
}

let pendingFill: PendingContentFillState | null = null;
let overlayHost: HTMLDivElement | null = null;
let shadowRoot: ShadowRoot | null = null;
const triggers = new Map<HTMLInputElement, HTMLButtonElement>();
let statusToast: HTMLDivElement | null = null;
let toastTimer: TimerHandle | null = null;
let syncScheduled = false;
let syncFrame: number | null = null;
let generation = 0;
let state: "starting" | "active" | "suspended" | "disposed" = "starting";
let observer: MutationObserver | null = null;
let saveCleanup: (() => void) | null = null;

function ensureOverlay(): ShadowRoot | null {
  if (shadowRoot && overlayHost?.isConnected) {
    return shadowRoot;
  }

  const rootTarget = document.documentElement ?? document.body;
  if (!rootTarget) return null;

  overlayHost = document.createElement("div");
  overlayHost.id = OVERLAY_HOST_ID;
  overlayHost.style.cssText =
    "position:fixed;top:0;left:0;width:0;height:0;z-index:2147483647;pointer-events:none;";

  shadowRoot = overlayHost.attachShadow({ mode: "closed" });

  const style = document.createElement("style");
  style.textContent = `
    .lp-trigger {
      position: fixed;
      pointer-events: auto;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      height: 26px;
      padding: 0 8px;
      border: 1px solid #3C3C3C;
      border-radius: 7px;
      background: #1E1E1E;
      color: #F4F4F4;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      font-size: 11px;
      font-weight: 600;
      line-height: 1;
      cursor: pointer;
      transition: transform 0.12s ease, background 0.12s ease, border-color 0.12s ease;
    }
    .lp-trigger:hover {
      background: #2A2A2A;
      border-color: #A0ACD0;
      color: #F4F4F4;
    }
    .lp-trigger:active {
      transform: scale(0.96);
    }
    .lp-trigger[data-loading="true"] {
      opacity: 0.72;
      cursor: wait;
    }
    .lp-icon {
      width: 15px;
      height: 15px;
      flex-shrink: 0;
    }
    .lp-toast {
      position: fixed;
      right: 16px;
      bottom: 16px;
      pointer-events: auto;
      max-width: 320px;
      padding: 10px 14px;
      border-radius: 12px;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      font-size: 12px;
      font-weight: 500;
      color: #F4F4F4;
      background: #1E1E1E;
      border: 1px solid #3C3C3C;
      opacity: 0;
      transform: translateY(6px);
      transition: opacity 0.16s ease, transform 0.16s ease;
    }
    .lp-toast[data-visible="true"] {
      opacity: 1;
      transform: translateY(0);
    }
    .lp-toast[data-kind="error"] {
      background: #452329;
      border-color: #FFB4AC;
      color: #FFDAD6;
    }
    .lp-toast[data-kind="success"] {
      background: #1E1E1E;
      border-color: #A0ACD0;
      color: #F4F4F4;
    }
  `;

  statusToast = document.createElement("div");
  statusToast.className = "lp-toast";
  statusToast.setAttribute("role", "status");
  statusToast.setAttribute("aria-live", "polite");

  shadowRoot.appendChild(style);
  shadowRoot.appendChild(statusToast);
  rootTarget.appendChild(overlayHost);
  return shadowRoot;
}

function showToast(text: string, kind: "info" | "success" | "error"): void {
  if (state !== "active") return;
  ensureOverlay();
  if (!statusToast) return;
  statusToast.textContent = text;
  statusToast.dataset.kind = kind;
  statusToast.dataset.visible = "true";

  toastTimer = clearTimer(toastTimer);
  toastTimer = scheduleUiTimeout(() => {
    if (statusToast) {
      statusToast.dataset.visible = "false";
    }
    toastTimer = null;
  }, 3500);
}

function createTriggerButton(input: HTMLInputElement): HTMLButtonElement {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "lp-trigger";
  btn.title = "Fill credentials via LocalPass (Phone approval)";
  btn.setAttribute("aria-label", "Fill with LocalPass");

  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 108 108");
  svg.setAttribute("class", "lp-icon");
  svg.setAttribute("aria-hidden", "true");

  const frame = document.createElementNS("http://www.w3.org/2000/svg", "path");
  frame.setAttribute("stroke", "#F4F4F4");
  frame.setAttribute("stroke-width", "6");
  frame.setAttribute("stroke-linecap", "round");
  frame.setAttribute("fill", "none");
  frame.setAttribute("d", "M80,41 V39 Q80,28 69,28 H39 Q28,28 28,39 V69 Q28,80 39,80 H69 Q80,80 80,69 V55");

  const keyhole = document.createElementNS("http://www.w3.org/2000/svg", "path");
  keyhole.setAttribute("fill", "#F4F4F4");
  keyhole.setAttribute("d", "M54,42 A8,8 0,0 1,58 57 V66 H50 V57 A8,8 0,0 1,54 42 Z");

  const bar = document.createElementNS("http://www.w3.org/2000/svg", "path");
  bar.setAttribute("stroke", "#A0ACD0");
  bar.setAttribute("stroke-width", "6");
  bar.setAttribute("stroke-linecap", "round");
  bar.setAttribute("d", "M76,48 H84");

  svg.appendChild(frame);
  svg.appendChild(keyhole);
  svg.appendChild(bar);

  const label = document.createElement("span");
  label.textContent = "LocalPass";

  btn.appendChild(svg);
  btn.appendChild(label);

  btn.addEventListener("mousedown", (e) => {
    e.preventDefault();
  });

  btn.addEventListener("click", (event) => {
    if (!event.isTrusted) return;
    activePasswordInput = input;
    void requestFill(btn, input);
  });

  return btn;
}

function createRequestToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function sendCancelFill(requestToken?: string): void {
  try {
    void chrome.runtime
      .sendMessage({
        type: "LOCALPASS_CANCEL_FILL",
        ...(requestToken ? { requestToken } : {}),
      })
      ?.catch?.(() => undefined);
  } catch {
    // Ignore invalidated extension context during page teardown.
  }
}

function checkPendingFillValidity(dom = createNativeDomAccess(document)): void {
  if (!pendingFill || pendingFill.invalidated) return;
  if (!isPendingFillTargetValid(document, pendingFill, dom)) {
    pendingFill.invalidated = true;
    sendCancelFill(pendingFill.token);
  }
}

async function requestFill(
  btn: HTMLButtonElement,
  input: HTMLInputElement
): Promise<void> {
  if (state !== "active") return;
  const requestGeneration = generation;
  if (pendingFill !== null && !pendingFill.invalidated) {
    if (pendingFill.input === input) return;
    pendingFill.invalidated = true;
    sendCancelFill(pendingFill.token);
    showToast("Previous fill request cancelled.", "info");
    return;
  }
  if (btn.dataset.loading === "true") return;

  const dom = createNativeDomAccess(document);
  if (!dom) return;
  const targetReady = prepareInlineFillTarget(document, input, (target) => {
    HTMLElement.prototype.focus.call(target, { preventScroll: true });
  }, dom);
  if (!targetReady) {
    showToast("Target password field is no longer active.", "error");
    return;
  }

  let initialActiveElement: Element | null = null;
  try {
    initialActiveElement = getDeepActiveElement(document, dom);
  } catch {
    showToast("Target password field is no longer active.", "error");
    return;
  }

  const token = createRequestToken();
  pendingFill = { token, action: "login", input, initialActiveElement, invalidated: false };
  btn.dataset.loading = "true";
  showToast("Waiting for LocalPass approval on phone...", "info");

  try {
    const response = (await chrome.runtime.sendMessage({
      type: "LOCALPASS_REQUEST_FILL",
      action: "login",
      requestToken: token,
    })) as BackgroundResponse<{ filledFields: number; origin: string }> | undefined;

    if (generation !== requestGeneration || state !== "active") return;
    if (!response || !response.ok) {
      showToast(
        response?.error ?? "LocalPass fill request was rejected.",
        "error"
      );
      return;
    }

    showToast("Credentials filled via LocalPass.", "success");
  } catch (err) {
    if (generation !== requestGeneration || state !== "active") return;
    showToast(
      err instanceof Error ? err.message : "Failed to reach LocalPass.",
      "error"
    );
  } finally {
    delete btn.dataset.loading;
    if (pendingFill?.token === token) {
      pendingFill = null;
    }
  }
}

function positionTrigger(input: HTMLInputElement, btn: HTMLButtonElement): void {
  const dom = createNativeDomAccess(document);
  if (!dom || !isTrulyVisible(input, dom)) {
    btn.style.display = "none";
    return;
  }

  const rect = dom.rect(input);
  if (
    rect.bottom < 0 ||
    rect.top > window.innerHeight ||
    rect.right < 0 ||
    rect.left > window.innerWidth
  ) {
    btn.style.display = "none";
    return;
  }

  btn.style.display = "inline-flex";
  const btnWidth = btn.offsetWidth || 82;
  const top = Math.max(4, Math.round(rect.top + (rect.height - 24) / 2));
  const left = Math.max(4, Math.round(rect.right - btnWidth - 6));
  btn.style.top = `${top}px`;
  btn.style.left = `${left}px`;
}

function syncPasswordTriggers(): void {
  syncScheduled = false;
  const dom = createNativeDomAccess(document);
  if (!dom) return;
  const passwordInputs = findPasswordInputs(document, dom);
  const currentSet = new Set(passwordInputs);

  for (const [input, btn] of triggers.entries()) {
    if (!currentSet.has(input) || !dom.connected(input)) {
      btn.remove();
      triggers.delete(input);
    }
  }

  checkPendingFillValidity(dom);

  if (passwordInputs.length === 0) return;
  const shadow = ensureOverlay();
  if (!shadow) return;

  for (const input of passwordInputs) {
    let btn = triggers.get(input);
    if (!btn) {
      btn = createTriggerButton(input);
      triggers.set(input, btn);
      shadow.appendChild(btn);
    }
    positionTrigger(input, btn);
  }
}

function scheduleSync(): void {
  if (syncScheduled) return;
  syncScheduled = true;
  syncFrame = window.requestAnimationFrame(() => {
    syncFrame = null;
    if (state === "active") syncPasswordTriggers();
  });
}

function handleFieldFocus(event: FocusEvent): void {
    const proof = gestureProof;
    gestureProof = null;
    const target = event.target;
    const dom = createNativeDomAccess(document);
    if (target instanceof HTMLInputElement && dom) {
      const targetType = dom.type(target).toLowerCase();
      if (targetType === "password") {
        if (matchesPasswordGesture(proof, target, event.isTrusted, documentHasFocus.call(document), performance.now())) {
          activePasswordInput = target;
        }
      }
    }
    if (target instanceof Element && shouldInvalidatePendingFillOnFocus(pendingFill, target, document, dom)) {
      pendingFill!.invalidated = true;
      sendCancelFill(pendingFill!.token);
    }
    scheduleSync();
}

function cancelPendingFillOnUnload(): void {
  if (pendingFill && !pendingFill.invalidated) {
    pendingFill.invalidated = true;
    sendCancelFill(pendingFill.token);
  }
}

function isBackgroundSender(sender: chrome.runtime.MessageSender): boolean {
  return sender.id === chrome.runtime.id && sender.tab === undefined &&
    (sender.url === undefined || sender.url === chrome.runtime.getURL("background.js"));
}

function onAutofillMessage(message: unknown, sender: chrome.runtime.MessageSender, sendResponse: (response?: unknown) => void): boolean {
  if (!isBackgroundSender(sender) || state !== "active") return false;
  const saveResult = window.location.protocol === "https:" ? handleSaveContentMessage(message) : null;
  if (saveResult) { sendResponse(saveResult); return false; }
  if (!message || typeof message !== "object") {
    return false;
  }
  const msgType = (message as { type?: unknown }).type;

  if (msgType === "LOCALPASS_RELEASE_FILL_TARGET") {
    const releaseMsg = message as ReleaseFillTargetMessage;
    if (typeof releaseMsg.requestToken === "string" && pendingFill?.token === releaseMsg.requestToken) {
      pendingFill.invalidated = true;
      pendingFill = null;
    }
    sendResponse({ ok: true });
    return false;
  }

  if (msgType === "LOCALPASS_PREPARE_FILL_TARGET") {
    const prepMsg = message as PrepareFillTargetMessage;
    if (prepMsg.action !== "login" && prepMsg.action !== "totp") {
      sendResponse({ ok: false, errorCode: "INVALID_REQUEST", error: "Invalid fill action." });
      return false;
    }
    if (typeof prepMsg.expectedOrigin !== "string") {
      sendResponse({ ok: false, errorCode: "ORIGIN_MISMATCH", error: "Missing expected origin." });
      return false;
    }
    const prepared = preparePopupFillTarget({
      doc: document,
      currentOrigin: window.location.origin,
      expectedOrigin: prepMsg.expectedOrigin,
      action: prepMsg.action,
      activePasswordInput,
      dom: createNativeDomAccess(document),
    });
    if (!prepared.ok) {
      sendResponse(prepared);
      return false;
    }
    if (pendingFill) {
      pendingFill.invalidated = true;
    }
    const token = createRequestToken();
    pendingFill = {
      token,
      action: prepMsg.action,
      input: prepared.input,
      initialActiveElement: prepared.initialActiveElement,
      invalidated: false,
    };
    sendResponse({ ok: true, requestToken: token });
    return false;
  }

  if (msgType !== "LOCALPASS_INJECT_CREDENTIALS") {
    return false;
  }

  const injectMsg = message as InjectCredentialsMessage;
  if (pendingFill && pendingFill.token === injectMsg.requestToken && !pendingFill.invalidated) {
    if (!isPendingFillTargetValid(document, pendingFill, createNativeDomAccess(document))) {
      pendingFill.invalidated = true;
    }
  }
  const injectOpts = resolveContentInjectOptions({
    requestToken: injectMsg.requestToken,
    action: injectMsg.action,
    pendingFill,
  });
  let ack;
  try {
    ack = injectCredentialsIntoDom({
      doc: document,
      currentOrigin: window.location.origin,
      message: injectMsg,
      preferredTargetInput: injectOpts.preferredTargetInput,
      initialActiveElement: injectOpts.initialActiveElement,
      strictTargetBinding: injectOpts.strictTargetBinding,
    });
  } finally {
    if (injectOpts.clearPendingFill && pendingFill?.token === injectMsg.requestToken) {
      pendingFill = null;
    }
  }

  if (ack.ok) {
    showToast("Credentials filled via LocalPass.", "success");
  } else if (ack.error) {
    showToast(ack.error, "error");
  }

  sendResponse(ack);
  return false;
}

function activateAutofill(): void {
  if (state === "active" || state === "disposed") return;
  state = "active";
  document.addEventListener("pointerdown", recordTrustedFieldGesture, true);
  document.addEventListener("keydown", recordTrustedFieldGesture, true);
  document.addEventListener("focusin", handleFieldFocus, true);
  window.addEventListener("scroll", scheduleSync, true);
  window.addEventListener("resize", scheduleSync, true);
  chrome.runtime.onMessage.addListener(onAutofillMessage);
  observer = new MutationObserver((mutations) => {
    if (mutations.some((mutation) => mutation.target !== overlayHost)) {
      checkPendingFillValidity();
      scheduleSync();
    }
  });
  const target = document.documentElement ?? document.body;
  if (target) observer.observe(target, { childList: true, subtree: true, attributes: true,
    attributeFilter: ["type", "style", "class", "disabled", "readonly", "hidden", "inert", "autocomplete", "name", "id", "placeholder", "role"] });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", scheduleSync, { once: true });
  else scheduleSync();
}

function suspendAutofill(): void {
  generation++;
  cancelPendingFillOnUnload();
  pendingFill = null;
  activePasswordInput = null;
  gestureProof = null;
  document.removeEventListener("pointerdown", recordTrustedFieldGesture, true);
  document.removeEventListener("keydown", recordTrustedFieldGesture, true);
  document.removeEventListener("focusin", handleFieldFocus, true);
  document.removeEventListener("DOMContentLoaded", scheduleSync);
  window.removeEventListener("scroll", scheduleSync, true);
  window.removeEventListener("resize", scheduleSync, true);
  chrome.runtime.onMessage.removeListener(onAutofillMessage);
  observer?.disconnect(); observer = null;
  if (syncFrame !== null) window.cancelAnimationFrame(syncFrame);
  syncFrame = null; syncScheduled = false;
  toastTimer = clearTimer(toastTimer);
  overlayHost?.remove(); overlayHost = null; shadowRoot = null; statusToast = null;
  triggers.clear();
  if (state !== "disposed") state = "suspended";
}

function disposeContent(): void {
  if (state === "disposed") return;
  state = "disposed";
  suspendAutofill();
  saveCleanup?.(); saveCleanup = null;
  chrome.runtime.onMessage.removeListener(onControlMessage);
}

async function requestAdmission(): Promise<void> {
  const epoch = ++generation;
  try {
    const reply = await chrome.runtime.sendMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }) as BackgroundResponse<{ admitted: true }>;
    if (generation === epoch && state !== "disposed" && reply?.ok && reply.data?.admitted === true) activateAutofill();
    else if (generation === epoch && state !== "disposed") suspendAutofill();
  } catch { if (generation === epoch && state !== "disposed") suspendAutofill(); }
}

function onControlMessage(message: unknown, sender: chrome.runtime.MessageSender, sendResponse: (response?: unknown) => void): boolean {
  if (!isBackgroundSender(sender) || !message || typeof message !== "object") return false;
  const type = (message as { type?: unknown }).type;
  if (type === "LOCALPASS_RECEIVER_CHECK") { sendResponse({ ready: state === "active" }); return false; }
  if (type === "LOCALPASS_LOCALHOST_SUSPEND") { suspendAutofill(); return false; }
  if (type === "LOCALPASS_LOCALHOST_RECHECK" && state !== "disposed") { void requestAdmission(); return false; }
  return false;
}

async function bootstrapContent(): Promise<void> {
  const url = window.location;
  const https = url.protocol === "https:";
  const loopback = url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
  if (!https && !loopback) { state = "disposed"; return; }
  chrome.runtime.onMessage.addListener(onControlMessage);
  window.addEventListener("beforeunload", cancelPendingFillOnUnload);
  window.addEventListener("pagehide", (event: PageTransitionEvent) => {
    if (!event.persisted) { disposeContent(); return; }
    suspendAutofill();
    saveCleanup?.(); saveCleanup = null;
  });
  window.addEventListener("pageshow", (event: PageTransitionEvent) => {
    if (!event.persisted || state === "disposed") return;
    if (https) { saveCleanup ??= initSaveContentListeners(); activateAutofill(); }
    else void requestAdmission();
  });
  if (https) { saveCleanup = initSaveContentListeners(); activateAutofill(); }
  else await requestAdmission();
}

void bootstrapContent();
