import { SaveBroker } from "./background-save.js";
import type { SaveMessage } from "./shared/save-protocol.js";
import { BackgroundController } from "./background-core.js";
import { ensureWasmReady } from "./shared/wasm-runtime.js";
import type {
  BackgroundRequest,
  InjectCredentialsAck,
  InjectCredentialsMessage,
  NativeCommand,
  NativeResponse,
} from "./shared/protocol.js";

const controller = new BackgroundController({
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
  if (type === "LOCALPASS_SAVE_PREPARE" || type === "LOCALPASS_GEN_PREPARE_AND_FILL" ||
      type === "LOCALPASS_SAVE_CANDIDATE" ||
      type === "LOCALPASS_SAVE_CANCEL" || type === "LOCALPASS_SAVE_STATUS" || type === "LOCALPASS_SAVE_DISMISS" ||
      type === "LOCALPASS_SAVE_VIEW" || type === "LOCALPASS_SAVE_ABORT") {
    void ensureWasmReady()
      .then(() => saveBroker.handle(message as SaveMessage, sender))
      .then(sendResponse)
      .catch(() => sendResponse({ ok: false, error: "Save unavailable." }));
    return true;
  }
  const req = message as BackgroundRequest;
  if (!req.type.startsWith("LOCALPASS_")) {
    return false;
  }

  void ensureWasmReady()
    .then(() =>
      controller.handleMessage(req, {
        id: sender.id,
        isPopupContext:
          sender.id === chrome.runtime.id &&
          sender.tab === undefined &&
          sender.url === chrome.runtime.getURL("popup.html"),
        tab: sender.tab
          ? {
              id: sender.tab.id,
              url: sender.tab.url,
              active: sender.tab.active,
              windowId: sender.tab.windowId,
            }
          : undefined,
        frameId: sender.frameId,
        documentId: sender.documentId,
        origin: sender.origin,
        url: sender.url,
      })
    )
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
