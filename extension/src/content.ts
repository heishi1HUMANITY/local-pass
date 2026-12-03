import { handleSaveContentMessage } from "./content-save.js";
import {
  findPasswordInputs,
  injectCredentialsIntoDom,
} from "./content-core.js";
import type {
  BackgroundResponse,
  InjectCredentialsMessage,
} from "./shared/protocol.js";
import { clearTimer, scheduleUiTimeout, type TimerHandle } from "./shared/timers.js";

const OVERLAY_HOST_ID = "localpass-overlay-host";

let activePasswordInput: HTMLInputElement | null = null;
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
      gap: 4px;
      height: 24px;
      padding: 0 7px;
      border: 1px solid rgba(37, 99, 235, 0.35);
      border-radius: 6px;
      background: rgba(15, 23, 42, 0.92);
      color: #e2e8f0;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      font-size: 11px;
      font-weight: 600;
      line-height: 1;
      cursor: pointer;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.25);
      transition: transform 0.12s ease, background 0.12s ease, border-color 0.12s ease;
    }
    .lp-trigger:hover {
      background: #1d4ed8;
      border-color: #60a5fa;
      color: #ffffff;
    }
    .lp-trigger:active {
      transform: scale(0.96);
    }
    .lp-trigger[data-loading="true"] {
      opacity: 0.75;
      cursor: wait;
    }
    .lp-icon {
      width: 12px;
      height: 12px;
      flex-shrink: 0;
    }
    .lp-toast {
      position: fixed;
      right: 16px;
      bottom: 16px;
      pointer-events: auto;
      max-width: 320px;
      padding: 10px 14px;
      border-radius: 8px;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      font-size: 12px;
      font-weight: 500;
      color: #f8fafc;
      background: #0f172a;
      border: 1px solid #334155;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
      opacity: 0;
      transform: translateY(6px);
      transition: opacity 0.16s ease, transform 0.16s ease;
    }
    .lp-toast[data-visible="true"] {
      opacity: 1;
      transform: translateY(0);
    }
    .lp-toast[data-kind="error"] {
      background: #7f1d1d;
      border-color: #ef4444;
    }
    .lp-toast[data-kind="success"] {
      background: #064e3b;
      border-color: #10b981;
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
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2.2");
  svg.setAttribute("class", "lp-icon");

  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute(
    "d",
    "M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"
  );
  svg.appendChild(path);

  const label = document.createElement("span");
  label.textContent = "LocalPass";

  btn.appendChild(svg);
  btn.appendChild(label);

  btn.addEventListener("mousedown", (e) => {
    e.preventDefault();
  });

  btn.addEventListener("click", () => {
    activePasswordInput = input;
    void requestFill(btn);
  });

  return btn;
}

async function requestFill(btn: HTMLButtonElement): Promise<void> {
  if (btn.dataset.loading === "true") return;
  btn.dataset.loading = "true";
  showToast("Waiting for LocalPass approval on phone...", "info");

  try {
    const response = (await chrome.runtime.sendMessage({
      type: "LOCALPASS_REQUEST_FILL",
      action: "login",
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
    if (
      target instanceof HTMLInputElement &&
      (target.getAttribute("type") ?? target.type).toLowerCase() === "password"
    ) {
      activePasswordInput = target;
    }
    scheduleSync();
  },
  true
);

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
  const ack = injectCredentialsIntoDom({
    doc: document,
    currentOrigin: window.location.origin,
    message: injectMsg,
    preferredPasswordInput: activePasswordInput,
  });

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
