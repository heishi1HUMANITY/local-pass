import { scheduleDeadline, type TimerHandle } from "./shared/timers.js";
import { NATIVE_HOST_NAME } from "./shared/protocol.js";
import { utf8Length, type SaveArm, type SaveCandidate, type SaveMessage, type SaveMode, type SaveStatus } from "./shared/save-protocol.js";

type Reply = { ok: boolean; cmd?: string; data?: Record<string, unknown> | null; error?: string | null };
type Arm = { tabId: number; windowId: number; documentId: string; origin: string; phoneId: string; mode: SaveMode;
  account: string; operationId: string; expiresAt: number; port: chrome.runtime.Port; timer: TimerHandle | null;
  handoff: boolean; receiving: boolean; expectedDestination: string | null;
  navigationUrl: string | null; navigationTimer: TimerHandle | null };
type Receipt = { phoneId: string; operationId: string; status: SaveStatus; cancelRequested: boolean };

function exchange(port: chrome.runtime.Port, request: object): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const onMessage = (value: unknown) => {
      cleanup();
      resolve(value && typeof value === "object" ? value as Reply : { ok: false });
    };
    const onDisconnect = () => { cleanup(); reject(new Error("Native connection closed")); };
    const cleanup = () => { port.onMessage.removeListener(onMessage); port.onDisconnect.removeListener(onDisconnect); };
    port.onMessage.addListener(onMessage);
    port.onDisconnect.addListener(onDisconnect);
    try { port.postMessage(request); } catch (error) { cleanup(); reject(error); }
  });
}

function utf8Bounded(value: string, max: number): boolean {
  const length = utf8Length(value);
  return length !== null && length > 0 && length <= max;
}
function validAccount(account: string): boolean {
  return typeof account === "string" && utf8Bounded(account, 512) && !/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u.test(account);
}
function httpsOrigin(url: string | undefined): string | null {
  try {
    const parsed = new URL(url ?? "");
    return parsed.protocol === "https:" && !parsed.username && !parsed.password ? parsed.origin : null;
  } catch { return null; }
}
function validStatus(value: unknown): value is SaveStatus {
  return value === "PENDING" || value === "DONE" || value === "NOT_SAVED" || value === "UNKNOWN";
}

export class SaveBroker {
  private arm: Arm | null = null;
  private receipt: Receipt | null = null;
  private opening: chrome.runtime.Port | null = null;
  private openingToken: object | null = null;
  private openingTab: number | null = null;
  private openingWindow: number | null = null;

  async handle(message: SaveMessage, sender: chrome.runtime.MessageSender): Promise<object> {
    const popup = sender.id === chrome.runtime.id && !sender.tab && sender.url === chrome.runtime.getURL("popup.html");
    if (message.type === "LOCALPASS_SAVE_CANDIDATE") return this.candidate(message, sender);
    if (message.type === "LOCALPASS_SAVE_ABORT") {
      const arm = this.arm;
      if (arm && sender.id === chrome.runtime.id && sender.frameId === 0 && sender.tab?.id === arm.tabId &&
          sender.documentId === arm.documentId && message.operationId === arm.operationId) {
        this.invalidate(true); return { ok: true };
      }
      return { ok: false };
    }
    if (!popup) return { ok: false, error: "Save unavailable." };
    if (message.type === "LOCALPASS_SAVE_PREPARE") return this.prepare(message.phoneId, message.mode, message.account);
    if (message.type === "LOCALPASS_SAVE_VIEW") {
      if (this.arm && !this.arm.handoff) return { ok: true, data: { status: "READY", expiresAt: this.arm.expiresAt } };
      return { ok: true, data: { status: this.receipt?.status ?? "UNAVAILABLE" } };
    }
    if (message.type === "LOCALPASS_SAVE_CANCEL") { this.invalidate(true); return { ok: true }; }
    if (message.type === "LOCALPASS_SAVE_DISMISS") {
      if (this.arm || this.openingToken) return { ok: false, error: "Save still active." };
      this.receipt = null; return { ok: true };
    }
    return this.status();
  }

  private async prepare(phoneId: string, mode: SaveMode, account: string): Promise<object> {
    if (this.arm || this.openingToken || this.receipt || typeof phoneId !== "string" || !phoneId || typeof account !== "string" || (mode !== "create" && mode !== "replace") ||
        (mode === "replace" ? !validAccount(account) : account !== "")) return { ok: false, error: "Save unavailable." };
    const token = {};
    this.openingToken = token;
    let tab: chrome.tabs.Tab | undefined;
    let origin: string | null = null;
    let frame: chrome.webNavigation.GetFrameResultDetails | null = null;
    let ready = false;
    try {
      if (!await chrome.permissions.contains({ permissions: ["webNavigation"] }) || this.openingToken !== token) {
        return { ok: false, error: "Enable save permission first." };
      }
      tab = (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
      origin = httpsOrigin(tab?.url);
      if (this.openingToken !== token || tab?.id === undefined || !origin) return { ok: false, error: "Save requires an HTTPS page." };
      this.openingTab = tab.id;
      this.openingWindow = tab.windowId;
      const browserWindow = await chrome.windows.get(tab.windowId);
      if (!browserWindow.focused || this.openingToken !== token) return { ok: false, error: "Page changed." };
      frame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
      if (this.openingToken !== token || !frame?.documentId || httpsOrigin(frame.url) !== origin) return { ok: false, error: "Page changed." };
      ready = true;
    } catch {
      return { ok: false, error: "Save unavailable." };
    } finally {
      if (!ready && this.openingToken === token) {
        this.openingToken = null; this.openingTab = null; this.openingWindow = null;
      }
    }
    let port: chrome.runtime.Port;
    try { port = chrome.runtime.connectNative(NATIVE_HOST_NAME); } catch {
      if (this.openingToken === token) { this.openingToken = null; this.openingTab = null; this.openingWindow = null; }
      return { ok: false, error: "Save quote unavailable." };
    }
    this.opening = port;
    const openingDeadline = scheduleDeadline(() => { if (this.opening === port) this.invalidate(true); }, Date.now() + 120000);
    try {
      const reply = await exchange(port, { cmd: "save_quote", phone_id: phoneId });
      const data = reply.data;
      if (this.opening !== port || !reply.ok || data?.status !== "READY" ||
          typeof data.operation_id !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(data.operation_id) ||
          typeof data.ttl_ms !== "number" || !Number.isFinite(data.ttl_ms) || data.ttl_ms <= 0 || data.ttl_ms > 120000) {
        port.disconnect(); return { ok: false, error: "Save quote unavailable." };
      }
      const currentTab = await chrome.tabs.get(tab.id);
      const currentFrame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
      const currentWindow = await chrome.windows.get(tab.windowId);
      if (this.opening !== port || !currentTab.active || !currentWindow.focused || httpsOrigin(currentTab.url) !== origin ||
          currentFrame?.documentId !== frame.documentId || httpsOrigin(currentFrame.url) !== origin) {
        port.disconnect(); return { ok: false, error: "Page changed." };
      }
      const arm: Arm = { tabId: tab.id, windowId: tab.windowId, documentId: frame.documentId, origin, phoneId, mode, account,
        operationId: data.operation_id, expiresAt: Date.now() + data.ttl_ms, port, timer: null, handoff: false,
        receiving: false, expectedDestination: null, navigationUrl: null, navigationTimer: null };
      this.opening = null;
      this.openingToken = null;
      this.openingTab = null;
      this.openingWindow = null;
      this.arm = arm;
      port.onDisconnect.addListener(() => { if (this.arm === arm) this.closeArm(arm); });
      arm.timer = scheduleDeadline(() => { if (this.arm === arm) this.invalidate(true); }, arm.expiresAt);
      const request: SaveArm = { type: "LOCALPASS_SAVE_ARM", operationId: arm.operationId, origin, mode, account,
        expiresAt: arm.expiresAt };
      const accepted = await chrome.tabs.sendMessage(arm.tabId, request, { documentId: arm.documentId }) as { ok?: boolean } | undefined;
      if (this.arm !== arm || !accepted?.ok || Date.now() >= arm.expiresAt) {
        if (this.arm === arm) this.invalidate(true);
        return { ok: false, error: "No supported form was found." };
      }
      return { ok: true, data: { expiresAt: arm.expiresAt, operationId: arm.operationId } };
    } catch {
      try { port.disconnect(); } catch { /* already closed */ }
      if (this.arm?.port === port) this.invalidate(false);
      return { ok: false, error: "Save quote unavailable." };
    } finally {
      openingDeadline.cancel();
      if (this.opening === port) this.opening = null;
      if (this.openingToken === token) { this.openingToken = null; this.openingTab = null; this.openingWindow = null; }
    }
  }

  private async candidate(message: SaveCandidate, sender: chrome.runtime.MessageSender): Promise<object> {
    const arm = this.arm;
    let secret = message.password;
    message.password = "";
    if (!arm || sender.id !== chrome.runtime.id || sender.frameId !== 0 || sender.tab?.id !== arm.tabId ||
        sender.documentId !== arm.documentId || sender.origin !== arm.origin ||
        httpsOrigin(sender.url) !== arm.origin || message.operationId !== arm.operationId) {
      secret = "";
      return { ok: false, error: "Save unavailable." };
    }
    if (arm.handoff || arm.receiving) {
      secret = "";
      return { ok: false, error: "Save unavailable." };
    }
    if (Date.now() >= arm.expiresAt || typeof message.username !== "string" || !validAccount(message.username) ||
        (arm.mode === "replace" && message.username !== arm.account) || typeof secret !== "string" ||
        !utf8Bounded(secret, 1024) || typeof message.destination !== "string" ||
        httpsOrigin(message.destination) !== arm.origin ||
        !Number.isSafeInteger(message.deadlineMs) || message.deadlineMs <= Date.now() || message.deadlineMs > Date.now() + 5000) {
      if (arm) this.invalidate(true);
      return { ok: false, error: "Save unavailable." };
    }
    let destination: string;
    try {
      const parsed = new URL(message.destination);
      if (parsed.href !== message.destination || parsed.username || parsed.password ||
          (arm.navigationUrl !== null && arm.navigationUrl !== parsed.href)) throw new Error();
      destination = parsed.href;
    } catch {
      secret = ""; this.invalidate(true); return { ok: false, error: "Save unavailable." };
    }
    arm.receiving = true;
    arm.expectedDestination = destination;
    arm.navigationTimer?.cancel();
    arm.navigationTimer = null;
    const secretExpiry = scheduleDeadline(() => { secret = ""; }, message.deadlineMs);
    const [tab, frame] = await Promise.all([
      chrome.tabs.get(arm.tabId).catch(() => null),
      chrome.webNavigation.getFrame({ tabId: arm.tabId, frameId: 0 }).catch(() => null),
    ]);
    const focused = tab ? (await chrome.windows.get(tab.windowId).catch(() => null))?.focused === true : false;
    if (this.arm !== arm || !tab?.active || !focused || httpsOrigin(tab.url) !== arm.origin ||
        frame?.documentId !== arm.documentId || httpsOrigin(frame.url) !== arm.origin ||
        Date.now() >= message.deadlineMs || !secret) {
      secret = "";
      secretExpiry.cancel();
      if (this.arm === arm) this.invalidate(true);
      return { ok: false, error: "Save unavailable." };
    }
    arm.handoff = true;
    this.receipt = { phoneId: arm.phoneId, operationId: arm.operationId, status: "UNKNOWN", cancelRequested: false };
    try {
      const request = { cmd: "save_password", origin: arm.origin, top_level_origin: arm.origin,
        mode: arm.mode, username: message.username, new_password: secret, deadline_ms: message.deadlineMs };
      const response = exchange(arm.port, request);
      request.new_password = "";
      secret = "";
      secretExpiry.cancel();
      const reply = await response;
      if (!reply.ok || !validStatus(reply.data?.status) || reply.data?.operation_id !== arm.operationId) throw new Error();
      if (this.receipt?.operationId === arm.operationId) this.receipt.status = reply.data.status;
      if (this.arm === arm) this.closeArm(arm);
      return { ok: true, data: { status: reply.data.status } };
    } catch {
      secret = "";
      secretExpiry.cancel();
      if (this.arm === arm) this.closeArm(arm);
      return { ok: false, error: "Save status unknown." };
    }
  }

  beforeNavigate(tabId: number, url: string): void {
    if (this.openingTab === tabId) { this.invalidate(true); return; }
    const arm = this.arm;
    if (!arm || arm.tabId !== tabId) return;
    if (httpsOrigin(url) !== arm.origin) { this.invalidate(true); return; }
    if (arm.receiving || arm.handoff) {
      if (arm.expectedDestination !== url) this.invalidate(true);
      else arm.navigationUrl = url;
      return;
    }
    arm.navigationTimer?.cancel();
    arm.navigationUrl = url;
    arm.navigationTimer = scheduleDeadline(() => {
      if (this.arm === arm && !arm.receiving && !arm.handoff) this.invalidate(true);
    }, Date.now() + 250);
  }
  sameDocumentNavigation(tabId: number): void {
    const arm = this.arm;
    if (!arm || arm.tabId !== tabId || arm.receiving || arm.handoff) return;
    arm.navigationTimer?.cancel();
    arm.navigationTimer = scheduleDeadline(() => {
      if (this.arm === arm && !arm.receiving && !arm.handoff) this.invalidate(true);
    }, Date.now() + 250);
  }
  committed(tabId: number, documentId: string | undefined, url: string): void {
    const arm = this.arm;
    if (!arm || arm.tabId !== tabId || documentId === arm.documentId) return;
    if (!(arm.handoff && arm.expectedDestination === url)) this.invalidate(true);
  }

  invalidateTab(tabId: number): void {
    if (this.arm?.tabId === tabId || this.openingTab === tabId) this.invalidate(true);
  }
  activateTab(tabId: number): void {
    if ((this.arm && this.arm.tabId !== tabId) || (this.openingTab !== null && this.openingTab !== tabId)) this.invalidate(true);
  }

  focusWindow(windowId: number): void {
    if ((this.arm && this.arm.windowId !== windowId) ||
        (this.openingWindow !== null && this.openingWindow !== windowId)) this.invalidate(true);
  }

  private closeArm(arm: Arm): void {
    if (this.arm === arm) this.arm = null;
    void chrome.runtime.sendMessage({ type: "LOCALPASS_SAVE_EVENT" }).catch(() => undefined);
    arm.timer?.cancel();
    arm.navigationTimer?.cancel();
    void chrome.tabs.sendMessage(arm.tabId, { type: "LOCALPASS_SAVE_DISARM", operationId: arm.operationId },
      { documentId: arm.documentId }).catch(() => undefined);
    try { arm.port.disconnect(); } catch { /* already closed */ }
  }
  invalidate(requestCancel: boolean): void {
    this.openingToken = null;
    this.openingTab = null;
    this.openingWindow = null;
    if (this.opening) { const port = this.opening; this.opening = null; try { port.disconnect(); } catch { /* closed */ } }
    const arm = this.arm;
    if (arm) this.closeArm(arm);
    const receipt = this.receipt;
    if (requestCancel && receipt && (receipt.status === "PENDING" || receipt.status === "UNKNOWN") && !receipt.cancelRequested) {
      receipt.cancelRequested = true;
      void this.control("save_cancel", receipt.phoneId, receipt.operationId).then((status) => {
        if (this.receipt !== receipt) return;
        if (status === "NOT_SAVED" || status === "DONE") receipt.status = status;
        else receipt.cancelRequested = false;
      });
    }
  }
  private async control(cmd: "save_cancel" | "save_status", phoneId: string, operationId: string): Promise<SaveStatus> {
    let port: chrome.runtime.Port;
    try { port = chrome.runtime.connectNative(NATIVE_HOST_NAME); } catch { return "UNKNOWN"; }
    try {
      const reply = await exchange(port, { cmd, phone_id: phoneId, operation_id: operationId });
      return reply.ok && validStatus(reply.data?.status) ? reply.data.status : "UNKNOWN";
    } catch { return "UNKNOWN"; } finally { try { port.disconnect(); } catch { /* closed */ } }
  }
  private async status(): Promise<object> {
    const arm = this.arm;
    if (arm && !arm.handoff) return { ok: true, data: { status: "READY", expiresAt: arm.expiresAt } };
    const receipt = this.receipt;
    if (!receipt) return { ok: true, data: { status: "UNKNOWN" } };
    if (receipt.status === "DONE" || receipt.status === "NOT_SAVED") return { ok: true, data: { status: receipt.status } };
    const status = await this.control("save_status", receipt.phoneId, receipt.operationId);
    if (this.receipt === receipt) receipt.status = status;
    return { ok: true, data: { status } };
  }
}
