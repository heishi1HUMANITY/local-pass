import { BackgroundController } from "./background-core.js";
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
    return { id: active.id, url: active.url };
  },

  getTab: async (tabId: number) => {
    try {
      const tab = await chrome.tabs.get(tabId);
      return { id: tab.id, url: tab.url };
    } catch {
      return null;
    }
  },

  sendTabMessage: (
    tabId: number,
    message: InjectCredentialsMessage,
    options: { frameId: number }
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

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object" || typeof (message as { type?: unknown }).type !== "string") {
    return false;
  }

  const req = message as BackgroundRequest;
  if (!req.type.startsWith("LOCALPASS_")) {
    return false;
  }

  void controller
    .handleMessage(req, {
      id: sender.id,
      isPopupContext:
        sender.id === chrome.runtime.id &&
        sender.tab === undefined &&
        sender.url === chrome.runtime.getURL("popup.html"),
      tab: sender.tab ? { id: sender.tab.id, url: sender.tab.url } : undefined,
      frameId: sender.frameId,
      origin: sender.origin,
      url: sender.url,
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
