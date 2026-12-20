import { LocalhostRegistrationController, LOCALHOST_SCRIPT_ID, LOCALHOST_REGISTRATION } from "./background-localhost.js";
import { SAVE_COMMAND_POLICY, SaveBroker } from "./background-save.js";
import type { SaveMessage } from "./shared/save-protocol.js";
import { BackgroundController } from "./background-core.js";
import {
  toMessageSenderInfo,
  verifyContentChromeSender,
  verifyPopupChromeSender,
} from "./background-sender.js";
import { ensureWasmReady } from "./shared/wasm-runtime.js";
import type {
  BackgroundRequest,
  InjectCredentialsAck,
  InjectCredentialsMessage,
  NativeCommand,
  NativeResponse,
  PrepareFillTargetAck,
  PrepareFillTargetMessage,
  ReleaseFillTargetMessage,
} from "./shared/protocol.js";

const controller = new BackgroundController({
  extensionId: chrome.runtime.id,
  onLocalhostDenied: () => {
    void localhostRegistration.reconcileLocalhostRegistration("status", undefined, true);
  },
  sendNativeMessage: <T>(hostName: string, message: NativeCommand) =>
    new Promise<NativeResponse<T>>((resolve, reject) => {
      chrome.runtime.sendNativeMessage(hostName, message, (response) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) {
          reject(new Error(lastError.message ?? "Native messaging error"));
          return;
        }
        resolve(response as NativeResponse<T>);
      });
    }),

  queryActiveTab: async () => {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const active = tabs[0];
    if (!active) return null;
    return { id: active.id, url: active.url, active: active.active, windowId: active.windowId };
  },

  getTab: async (tabId: number) => {
    try {
      const tab = await chrome.tabs.get(tabId);
      return { id: tab.id, url: tab.url, active: tab.active, windowId: tab.windowId };
    } catch {
      return null;
    }
  },

  getWindow: async (windowId: number) => {
    try {
      const browserWin = await chrome.windows.get(windowId);
      return { id: browserWin.id, focused: browserWin.focused };
    } catch {
      return null;
    }
  },

  getFrame: async (tabId: number, frameId: number) => {
    if (!chrome.webNavigation?.getFrame) return undefined;
    try {
      const frame = await chrome.webNavigation.getFrame({ tabId, frameId });
      return frame ? { url: frame.url, documentId: frame.documentId } : null;
    } catch {
      return null;
    }
  },

  checkTabReceiver: async (tabId, options) => {
    try {
      const response: unknown = await chrome.tabs.sendMessage(tabId, { type: "LOCALPASS_RECEIVER_CHECK" }, options);
      return typeof response === "object" && response !== null &&
        (response as { ready?: unknown }).ready === true;
    } catch { return false; }
  },

  prepareFillTarget: (
    tabId: number,
    message: PrepareFillTargetMessage,
    options: { frameId: number; documentId?: string }
  ) =>
    new Promise<PrepareFillTargetAck | undefined>((resolve, reject) => {
      chrome.tabs.sendMessage(tabId, message, options, (response) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) {
          reject(new Error(lastError.message ?? "Failed to bind target frame"));
          return;
        }
        resolve(response as PrepareFillTargetAck | undefined);
      });
    }),

  releaseFillTarget: (
    tabId: number,
    message: ReleaseFillTargetMessage,
    options: { frameId: number; documentId?: string }
  ) =>
    new Promise<void>((resolve) => {
      chrome.tabs.sendMessage(tabId, message, options, () => {
        void chrome.runtime.lastError;
        resolve();
      });
    }),

  sendTabMessage: (
    tabId: number,
    message: InjectCredentialsMessage,
    options: { frameId: number; documentId?: string }
  ) =>
    new Promise<InjectCredentialsAck | undefined>((resolve, reject) => {
      chrome.tabs.sendMessage(tabId, message, options, (response) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) {
          reject(new Error(lastError.message ?? "Failed to reach target frame"));
          return;
        }
        resolve(response as InjectCredentialsAck | undefined);
      });
    }),
});

function localhostNative(command: NativeCommand): Promise<boolean> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendNativeMessage("com.localpass.helper", command, (response: NativeResponse<{ allow_dev_localhost?: boolean }> | undefined) => {
      if (chrome.runtime.lastError || response?.ok !== true || typeof response.data?.allow_dev_localhost !== "boolean") {
        reject(new Error("Localhost policy unavailable."));
      } else resolve(response.data.allow_dev_localhost);
    });
  });
}

function notifyLocalhost(kind: "suspend" | "recheck"): void {
  void chrome.tabs.query({ url: ["http://localhost/*", "http://127.0.0.1/*"] }).then((tabs) => {
    for (const tab of tabs) {
      if (typeof tab.id === "number") void chrome.tabs.sendMessage(tab.id, {
        type: kind === "suspend" ? "LOCALPASS_LOCALHOST_SUSPEND" : "LOCALPASS_LOCALHOST_RECHECK",
      }).catch(() => undefined);
    }
  }).catch(() => undefined);
}

const localhostRegistration = new LocalhostRegistrationController({
  status: () => localhostNative({ cmd: "status" }),
  setEnabled: (enabled) => localhostNative({ cmd: "set_preferences", allow_dev_localhost: enabled }),
  registered: async () => (await chrome.scripting.getRegisteredContentScripts({ ids: [LOCALHOST_SCRIPT_ID] })).length > 0,
  register: () => chrome.scripting.registerContentScripts([LOCALHOST_REGISTRATION]),
  unregister: () => chrome.scripting.unregisterContentScripts({ ids: [LOCALHOST_SCRIPT_ID] }),
  cancel: () => { controller.cancelLocalhostFill(); },
  notify: notifyLocalhost,
});
chrome.runtime.onInstalled?.addListener(() => { void localhostRegistration.reconcileLocalhostRegistration("installed"); });
void localhostRegistration.reconcileLocalhostRegistration("wake");

const saveBroker = new SaveBroker();
let beforeNavigation: typeof chrome.webNavigation.onBeforeNavigate | null = null;
let committedNavigation: typeof chrome.webNavigation.onCommitted | null = null;
let historyNavigation: typeof chrome.webNavigation.onHistoryStateUpdated | null = null;
let fragmentNavigation: typeof chrome.webNavigation.onReferenceFragmentUpdated | null = null;
const onBeforeNavigate = ({ tabId, frameId, url }: chrome.webNavigation.WebNavigationFramedCallbackDetails) => {
  if (frameId === 0) saveBroker.beforeNavigate(tabId, url);
  controller.onFrameNavigated(tabId, frameId);
};
const onCommitted = ({ tabId, frameId, documentId, url }: chrome.webNavigation.WebNavigationTransitionCallbackDetails) => {
  if (frameId === 0) saveBroker.committed(tabId, documentId, url);
  controller.onFrameNavigated(tabId, frameId);
};
const onSameDocumentNavigation = ({ tabId, frameId }: chrome.webNavigation.WebNavigationTransitionCallbackDetails) => {
  if (frameId === 0) saveBroker.sameDocumentNavigation(tabId);
};
function installNavigationListener(): void {
  if (beforeNavigation || !chrome.webNavigation?.onBeforeNavigate) return;
  beforeNavigation = chrome.webNavigation.onBeforeNavigate;
  committedNavigation = chrome.webNavigation.onCommitted;
  historyNavigation = chrome.webNavigation.onHistoryStateUpdated;
  fragmentNavigation = chrome.webNavigation.onReferenceFragmentUpdated;
  beforeNavigation.addListener(onBeforeNavigate);
  committedNavigation.addListener(onCommitted);
  historyNavigation.addListener(onSameDocumentNavigation);
  fragmentNavigation.addListener(onSameDocumentNavigation);
}
function removeNavigationListener(): void {
  beforeNavigation?.removeListener(onBeforeNavigate);
  committedNavigation?.removeListener(onCommitted);
  historyNavigation?.removeListener(onSameDocumentNavigation);
  fragmentNavigation?.removeListener(onSameDocumentNavigation);
  beforeNavigation = null;
  committedNavigation = null;
  historyNavigation = null;
  fragmentNavigation = null;
}
chrome.permissions.onRemoved.addListener((permissions) => {
  if (permissions.permissions?.includes("webNavigation")) { void saveBroker.invalidate(true); removeNavigationListener(); }
});
chrome.tabs.onRemoved.addListener((tabId) => {
  saveBroker.invalidateTab(tabId);
  controller.onTabRemoved(tabId);
});
chrome.tabs.onActivated.addListener(({ tabId }) => {
  saveBroker.activateTab(tabId);
  controller.onTabActivated(tabId);
});
chrome.tabs.onUpdated?.addListener((tabId, changeInfo) => {
  controller.onTabUpdated(tabId, changeInfo);
});
chrome.windows.onFocusChanged.addListener((windowId) => {
  saveBroker.focusWindow(windowId);
  controller.onWindowFocusChanged(windowId);
});
chrome.permissions.onAdded.addListener((permissions) => {
  if (permissions.permissions?.includes("webNavigation")) installNavigationListener();
});
installNavigationListener();
void ensureWasmReady().catch(() => undefined);
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object" || typeof (message as { type?: unknown }).type !== "string") {
    return false;
  }

  const type = (message as { type: string }).type;
  if (Object.prototype.hasOwnProperty.call(SAVE_COMMAND_POLICY, type)) {
    void ensureWasmReady()
      .then(() => saveBroker.handle(message as SaveMessage, sender))
      .then(sendResponse)
      .catch(() => sendResponse({ ok: false, error: "Save unavailable." }));
    return true;
  }
  const req = message as BackgroundRequest;
  const verifiedPopup = verifyPopupChromeSender(sender);
  if (req.type === "LOCALPASS_SET_PREFERENCES" && verifiedPopup !== null) {
    void localhostRegistration.setEnabled(req.allowDevLocalhost === true).then((ok) => {
      sendResponse(ok ? { ok: true, data: { allowDevLocalhost: req.allowDevLocalhost === true } }
        : { ok: false, errorCode: "LOCALHOST_REGISTRATION_FAILED", error: "Could not update localhost access." });
    });
    return true;
  }
  if (!req.type.startsWith("LOCALPASS_")) {
    return false;
  }

  void ensureWasmReady()
    .then(async () => {
      if (req.type === "LOCALPASS_ADMIT_LOCALHOST") {
        if (verifyContentChromeSender(sender) === null) {
          return { ok: false, errorCode: "FORBIDDEN_SENDER", error: "Localhost admission requires a content sender." };
        }
        const enabled = await localhostRegistration.reconcileLocalhostRegistration("admission");
        if (!enabled) return { ok: false, errorCode: "LOCALHOST_DISABLED", error: "Localhost access is disabled." };
      }
      const statusEpoch = localhostRegistration.currentEpoch();
      const response = await controller.handleMessage(
        req,
        toMessageSenderInfo(sender),
        req.type === "LOCALPASS_ADMIT_LOCALHOST" ? true : undefined
      );
      if (verifiedPopup !== null && (req.type === "LOCALPASS_GET_PREFERENCES" || req.type === "LOCALPASS_GET_STATUS")) {
        const data = response.data as { allowDevLocalhost?: unknown; allow_dev_localhost?: unknown } | undefined;
        const enabled = response.ok && (req.type === "LOCALPASS_GET_STATUS"
          ? data?.allow_dev_localhost === true : data?.allowDevLocalhost === true);
        await localhostRegistration.reconcileLocalhostRegistration("status", enabled, false, statusEpoch);
      }
      if (req.type === "LOCALPASS_ADMIT_LOCALHOST" && !localhostRegistration.isAdmissionAllowed()) {
        return { ok: false, errorCode: "LOCALHOST_DISABLED", error: "Localhost access changed before admission." };
      }
      return response;
    })
    .then((res) => sendResponse(res))
    .catch((err) => {
      sendResponse({
        ok: false,
        errorCode: "INTERNAL_ERROR",
        error: err instanceof Error ? err.message : "Unexpected error",
      });
    });

  return true;
});
