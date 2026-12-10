import { handleSaveContentMessage } from "./content-save.js";
import {
  findAssociatedUsernameInput,
  findPasswordInputs,
  injectCredentialsIntoDom,
  prepareInlineFillTarget,
  resolveContentInjectOptions,
  type PendingContentFillState,
} from "./content-core.js";
import type {
  BackgroundResponse,
  InjectCredentialsMessage,
} from "./shared/protocol.js";
import { clearTimer, scheduleUiTimeout, type TimerHandle } from "./shared/timers.js";

const OVERLAY_HOST_ID = "localpass-overlay-host";

let activePasswordInput: HTMLInputElement | null = null;
let pendingFill: PendingContentFillState | null = null;
let overlayHost: HTMLDivElement | null = null;
let shadowRoot: ShadowRoot | null = null;
const triggers = new Map<HTMLInputElement, HTMLButtonElement>();
let statusToast: HTMLDivElement | null = null;
let toastTimer: TimerHandle | null = null;
let syncScheduled = false;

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

  btn.addEventListener("click", () => {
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

function sendCancelFill(): void {
  try {
    void chrome.runtime
      .sendMessage({ type: "LOCALPASS_CANCEL_FILL" })
      ?.catch?.(() => undefined);
  } catch {
    // Ignore invalidated extension context during page teardown.
  }
}

const NON_FIELD_INPUT_TYPES = new Set([
  "checkbox",
  "radio",
  "button",
  "submit",
  "reset",
  "hidden",
  "file",
  "image",
]);

async function requestFill(
  btn: HTMLButtonElement,
  input: HTMLInputElement
): Promise<void> {
  if (pendingFill !== null) {
    if (pendingFill.input === input) return;
    pendingFill.invalidated = true;
    sendCancelFill();
    showToast("Previous fill request cancelled.", "info");
    return;
  }
  if (btn.dataset.loading === "true") return;

  const targetReady = prepareInlineFillTarget(document, input, (target) => {
    HTMLElement.prototype.focus.call(target, { preventScroll: true });
  });
  if (!targetReady) {
    showToast("Target password field is no longer active.", "error");
    return;
  }

  const token = createRequestToken();
  pendingFill = { token, input, invalidated: false };
  btn.dataset.loading = "true";
  showToast("Waiting for LocalPass approval on phone...", "info");

  try {
    const response = (await chrome.runtime.sendMessage({
      type: "LOCALPASS_REQUEST_FILL",
      action: "login",
      requestToken: token,
    })) as BackgroundResponse<{ filledFields: number; origin: string }> | undefined;

    if (!response || !response.ok) {
      showToast(
        response?.error ?? "LocalPass fill request was rejected.",
        "error"
      );
      return;
    }

    showToast("Credentials filled via LocalPass.", "success");
  } catch (err) {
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

function isElementVisible(el: HTMLElement): boolean {
  const rect = el.getBoundingClientRect();
  if (rect.width < 24 || rect.height < 12) return false;
  const style = window.getComputedStyle(el);
  return (
    style.display !== "none" &&
    style.visibility !== "hidden" &&
    style.opacity !== "0"
  );
}

function positionTrigger(input: HTMLInputElement, btn: HTMLButtonElement): void {
  if (!isElementVisible(input)) {
    btn.style.display = "none";
    return;
  }

  const rect = input.getBoundingClientRect();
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
  const passwordInputs = findPasswordInputs(document);
  const currentSet = new Set(passwordInputs);

  for (const [input, btn] of triggers.entries()) {
    if (!currentSet.has(input) || !input.isConnected) {
      btn.remove();
      triggers.delete(input);
    }
  }

  if (
    pendingFill &&
    !pendingFill.invalidated &&
    (!currentSet.has(pendingFill.input) || !pendingFill.input.isConnected)
  ) {
    pendingFill.invalidated = true;
    sendCancelFill();
  }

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
  window.requestAnimationFrame(syncPasswordTriggers);
}

document.addEventListener(
  "focusin",
  (event) => {
    const target = event.target;
    if (target instanceof HTMLInputElement) {
      const targetType = (target.getAttribute("type") ?? target.type ?? "text").toLowerCase();
      if (targetType === "password") {
        activePasswordInput = target;
      }
      if (
        pendingFill &&
        !pendingFill.invalidated &&
        target !== pendingFill.input &&
        !NON_FIELD_INPUT_TYPES.has(targetType)
      ) {
        const associatedUser = findAssociatedUsernameInput(pendingFill.input);
        if (targetType === "password" || target !== associatedUser) {
          pendingFill.invalidated = true;
          sendCancelFill();
        }
      }
    }
    scheduleSync();
  },
  true
);

function cancelPendingFillOnUnload(): void {
  if (pendingFill && !pendingFill.invalidated) {
    pendingFill.invalidated = true;
    sendCancelFill();
  }
}

window.addEventListener("pagehide", cancelPendingFillOnUnload);
window.addEventListener("beforeunload", cancelPendingFillOnUnload);

window.addEventListener("scroll", scheduleSync, true);
window.addEventListener("resize", scheduleSync, true);

const observer = new MutationObserver((mutations) => {
  for (const m of mutations) {
    if (m.target === overlayHost) continue;
    scheduleSync();
    break;
  }
});

const observeTarget = document.documentElement ?? document.body;
if (observeTarget) {
  observer.observe(observeTarget, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["type", "style", "class", "disabled", "readonly"],
  });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  const saveResult = handleSaveContentMessage(message);
  if (saveResult) { sendResponse(saveResult); return false; }
  if (
    !message ||
    typeof message !== "object" ||
    (message as { type?: unknown }).type !== "LOCALPASS_INJECT_CREDENTIALS"
  ) {
    return false;
  }

  const injectMsg = message as InjectCredentialsMessage;
  const injectOpts = resolveContentInjectOptions({
    requestToken: injectMsg.requestToken,
    pendingFill,
    activePasswordInput,
  });
  let ack;
  try {
    ack = injectCredentialsIntoDom({
      doc: document,
      currentOrigin: window.location.origin,
      message: injectMsg,
      preferredPasswordInput: injectOpts.preferredPasswordInput,
      strictTargetBinding: injectOpts.strictTargetBinding,
    });
  } finally {
    if (injectOpts.clearPendingFill) {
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
});

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", scheduleSync, { once: true });
} else {
  scheduleSync();
}
