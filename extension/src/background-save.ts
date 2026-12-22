import { extractCanonicalOrigin, validateOriginString } from "./shared/origin.js";
import { generatePassword, validatePasswordPolicy } from "./shared/password-generator.js";
import { scheduleDeadline, type TimerHandle } from "./shared/timers.js";
import { NATIVE_HOST_NAME } from "./shared/protocol.js";
import { sanitizeOriginTag, type ExtensionTransitionObserver } from "./shared/runtime-observer.js";
import { ensureWasmReady, getWasmBindings, isWasmReady } from "./shared/wasm-runtime.js";
import {
  verifyPopupChromeSender,
  verifyTopFrameContentChromeSender,
  type VerifiedPopupSender,
  type VerifiedTopFrameContentSender,
} from "./background-sender.js";
import {
  utf8Length,
  type GenDisarmMessage,
  type GenFillAck,
  type GenPlaceMessage,
  type GenPreflightMessage,
  type GenPrepareAndFillMessage,
  type SaveArm,
  type SaveCandidate,
  type SaveMessage,
  type SaveMode,
  type SaveStatus,
} from "./shared/save-protocol.js";

type Reply = { ok: boolean; cmd?: string; data?: Record<string, unknown> | null; error?: string | null };
type Arm = { tabId: number; windowId: number; documentId: string; origin: string; phoneId: string; mode: SaveMode;
  account: string; operationId: string; expiresAt: number; port: chrome.runtime.Port; timer: TimerHandle | null;
  persisting: boolean; handoff: boolean; receiving: boolean; expectedDestination: string | null;
  navigationUrl: string | null; navigationTimer: TimerHandle | null; isGeneration: boolean };
type Receipt = {
  phoneId: string;
  operationId: string;
  status: SaveStatus;
  persistedStatus: SaveStatus | null;
  confirmedUnknown: boolean;
  cancelRequested: boolean;
};
type ControlResult =
  | { readonly reachable: true; readonly status: SaveStatus }
  | { readonly reachable: false; readonly status: "UNKNOWN" };
export type PersistedReceipt = { readonly phoneId: string; readonly operationId: string; readonly status: SaveStatus };

export const SAVE_CANCEL_ACK_TIMEOUT_MS = 2000;
export const SAVE_RECEIPT_STORAGE_KEY = "localpass_save_receipt_v1";
export const PERSISTED_RECEIPT_KEYS = Object.freeze(["phoneId", "operationId", "status"] as const);
const PERSISTED_RECEIPT_KEY_SET: ReadonlySet<string> = new Set(PERSISTED_RECEIPT_KEYS);

export const SAVE_COMMAND_POLICY: Readonly<Record<SaveMessage["type"], "popup" | "content-top-frame">> = Object.freeze({
  LOCALPASS_SAVE_PREPARE: "popup",
  LOCALPASS_GEN_PREPARE_AND_FILL: "popup",
  LOCALPASS_SAVE_VIEW: "popup",
  LOCALPASS_SAVE_CANCEL: "popup",
  LOCALPASS_SAVE_DISMISS: "popup",
  LOCALPASS_SAVE_STATUS: "popup",
  LOCALPASS_SAVE_CANDIDATE: "content-top-frame",
  LOCALPASS_SAVE_ABORT: "content-top-frame",
});

type SessionStorageArea = {
  get(keys: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string): Promise<void>;
};

function isTerminalSaveStatus(status: SaveStatus): boolean {
  return status === "DONE" || status === "NOT_SAVED";
}

function assertExactReceiptKeySet(value: unknown): asserts value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Persisted save receipt must be a plain object.");
  }
  const ownNames = Object.getOwnPropertyNames(value);
  const ownSymbols = Object.getOwnPropertySymbols(value);
  if (
    ownSymbols.length !== 0 ||
    ownNames.length !== PERSISTED_RECEIPT_KEYS.length ||
    !ownNames.every((key) => PERSISTED_RECEIPT_KEY_SET.has(key))
  ) {
    throw new Error(
      `Persisted save receipt must contain strictly { ${PERSISTED_RECEIPT_KEYS.join(", ")} }.`
    );
  }
}

export function serializePersistedReceipt(candidate: PersistedReceipt): Readonly<PersistedReceipt> {
  assertExactReceiptKeySet(candidate);
  const phoneId = candidate.phoneId;
  const operationId = candidate.operationId;
  const status = candidate.status;
  if (typeof phoneId !== "string" || phoneId.length === 0 || phoneId.length > 256 || /[\u0000-\u001f\u007f]/.test(phoneId)) {
    throw new Error("Persisted save receipt has an invalid phoneId.");
  }
  if (typeof operationId !== "string" || !getWasmBindings().validate_save_operation_id(operationId)) {
    throw new Error("Persisted save receipt has an invalid operationId.");
  }
  if (!validStatus(status)) {
    throw new Error("Persisted save receipt has an invalid status.");
  }
  const serialized: PersistedReceipt = Object.freeze({
    phoneId,
    operationId,
    status,
  });
  assertExactReceiptKeySet(serialized);
  return serialized;
}

function parsePersistedReceipt(raw: unknown): Receipt | null {
  try {
    const validated = serializePersistedReceipt(raw as PersistedReceipt);
    return {
      phoneId: validated.phoneId,
      operationId: validated.operationId,
      status: validated.status,
      persistedStatus: validated.status,
      confirmedUnknown: false,
      cancelRequested: false,
    };
  } catch {
    return null;
  }
}

const portCancelInFlight = new WeakMap<chrome.runtime.Port, Promise<void>>();

function cancelAndDisconnectPort(
  port: chrome.runtime.Port,
  timeoutMs = SAVE_CANCEL_ACK_TIMEOUT_MS
): Promise<void> {
  const existing = portCancelInFlight.get(port);
  if (existing) return existing;
  const pending = new Promise<void>((resolve) => {
    let settled = false;
    let timer: TimerHandle | null = null;
    const onMessage = () => finish();
    const onDisconnect = () => finish();
    const finish = () => {
      if (settled) return;
      settled = true;
      timer?.cancel();
      timer = null;
      port.onMessage.removeListener(onMessage);
      port.onDisconnect.removeListener(onDisconnect);
      try { port.disconnect(); } catch { /* already closed */ }
      resolve();
    };
    port.onMessage.addListener(onMessage);
    port.onDisconnect.addListener(onDisconnect);
    timer = scheduleDeadline(finish, Date.now() + Math.max(0, timeoutMs));
    try {
      port.postMessage({ cmd: "save_cancel" });
    } catch {
      finish();
    }
  });
  portCancelInFlight.set(port, pending);
  return pending;
}

export type GenerationState = "READY" | "FILLED" | "PARTIALLY_FILLED";

export interface GenerationBinding {
  readonly operationId: string;
  readonly phoneId: string;
  readonly mode: SaveMode;
  readonly confirmedAccount: string;
  readonly tabId: number;
  readonly windowId: number;
  readonly documentId: string;
  readonly origin: string;
  readonly navigationGeneration: number;
  readonly expiresAt: number;
  readonly state: GenerationState;
}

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

function validAccount(account: string): boolean {
  return typeof account === "string" && utf8Length(account) !== null &&
    getWasmBindings().validate_save_account(account);
}
function validPassword(password: string): boolean {
  return typeof password === "string" && utf8Length(password) !== null &&
    getWasmBindings().validate_save_password(password);
}
function canonicalHttpsOrigin(url: string | undefined): string | null {
  const res = extractCanonicalOrigin(url, { allowDevLocalhost: false });
  return res.ok && res.scheme === "https" ? res.origin : null;
}
function canonicalOriginField(origin: string | undefined): string | null {
  const res = validateOriginString(origin, { allowDevLocalhost: false });
  return res.ok && res.scheme === "https" ? res.origin : null;
}
function validStatus(value: unknown): value is SaveStatus {
  return value === "PENDING" || value === "DONE" || value === "NOT_SAVED" || value === "UNKNOWN";
}

export class SaveBroker {
  private arm: Arm | null = null;
  private genBinding: GenerationBinding | null = null;
  private genOutcome: "PARTIALLY_FILLED" | null = null;
  private receipt: Receipt | null = null;
  private receiptHydrated = false;
  private receiptHydrationPromise: Promise<void> | null = null;
  private receiptEpoch = 0;
  private storageQueue: Promise<void> = Promise.resolve();
  private pendingPortCancel: Promise<void> = Promise.resolve();
  private opening: chrome.runtime.Port | null = null;
  private openingQuoteReady = false;
  private openingToken: object | null = null;
  private openingTab: number | null = null;
  private openingWindow: number | null = null;
  private readonly navigationGenerations = new Map<number, number>();
  private readonly onTransition?: ExtensionTransitionObserver;

  constructor(options?: { onTransition?: ExtensionTransitionObserver }) {
    this.onTransition = options?.onTransition;
  }

  getGenerationBinding(): GenerationBinding | null {
    return this.genBinding;
  }

  getNavigationGeneration(tabId: number): number {
    return this.navigationGenerations.get(tabId) ?? 0;
  }

  private bumpNavigationGeneration(tabId: number): number {
    const next = this.getNavigationGeneration(tabId) + 1;
    this.navigationGenerations.set(tabId, next);
    return next;
  }

  private trackPortCancel(cancelPromise: Promise<void>): Promise<void> {
    const tracked = cancelPromise.catch(() => undefined);
    this.pendingPortCancel = this.pendingPortCancel.then(() => tracked, () => tracked);
    return tracked;
  }

  private getSessionStorage(): SessionStorageArea | null {
    return typeof chrome !== "undefined" ? (chrome.storage?.session ?? null) as SessionStorageArea | null : null;
  }

  private enqueueStorageWrite(
    epoch: number,
    op: (sessionArea: SessionStorageArea) => Promise<void>
  ): Promise<void> {
    const run = this.storageQueue.then(async () => {
      if (this.receiptEpoch !== epoch) {
        throw new Error("Save receipt write superseded.");
      }
      const sessionArea = this.getSessionStorage();
      if (!sessionArea) {
        throw new Error("Session storage unavailable.");
      }
      await op(sessionArea);
    });
    this.storageQueue = run.then(() => undefined, () => undefined);
    return run;
  }

  private ensureReceiptHydrated(): Promise<void> {
    if (this.receiptHydrated) return Promise.resolve();
    if (this.receiptHydrationPromise) return this.receiptHydrationPromise;
    const sessionArea = this.getSessionStorage();
    if (!sessionArea) {
      return Promise.resolve();
    }
    const startEpoch = this.receiptEpoch;
    const hydration = (async () => {
      try {
        if (!isWasmReady()) await ensureWasmReady();
        const stored = await sessionArea.get(SAVE_RECEIPT_STORAGE_KEY);
        if (this.receiptEpoch !== startEpoch) {
          this.receiptHydrated = true;
          return;
        }
        const raw = stored?.[SAVE_RECEIPT_STORAGE_KEY];
        if (raw === undefined) {
          this.receiptHydrated = true;
          return;
        }
        const parsed = parsePersistedReceipt(raw);
        if (parsed) {
          this.receipt = parsed;
        } else if (this.receiptEpoch === startEpoch) {
          void this.enqueueStorageWrite(startEpoch, (s) => s.remove(SAVE_RECEIPT_STORAGE_KEY)).catch(() => undefined);
        }
        this.receiptHydrated = true;
      } catch {
        // Transient WASM or session storage error: preserve stored receipt and allow retry.
        this.receiptHydrationPromise = null;
      }
    })();
    this.receiptHydrationPromise = hydration;
    return hydration;
  }

  private persistReceipt(epoch: number, receipt: Receipt, verify = false): Promise<void> {
    const persisted = serializePersistedReceipt({
      phoneId: receipt.phoneId,
      operationId: receipt.operationId,
      status: receipt.status,
    });
    return this.enqueueStorageWrite(epoch, async (s) => {
      await s.set({ [SAVE_RECEIPT_STORAGE_KEY]: persisted });
      if (!verify) return;
      const stored = await s.get(SAVE_RECEIPT_STORAGE_KEY);
      const readBack = parsePersistedReceipt(stored?.[SAVE_RECEIPT_STORAGE_KEY]);
      if (
        !readBack ||
        readBack.phoneId !== persisted.phoneId ||
        readBack.operationId !== persisted.operationId ||
        readBack.status !== persisted.status
      ) {
        throw new Error("Persisted save receipt verification failed.");
      }
    });
  }

  private removeStagedReceipt(stagedEpoch: number): Promise<void> {
    if (this.receiptEpoch !== stagedEpoch) return Promise.resolve();
    const cleanupEpoch = ++this.receiptEpoch;
    return this.enqueueStorageWrite(cleanupEpoch, (s) => s.remove(SAVE_RECEIPT_STORAGE_KEY)).catch(() => undefined);
  }

  private async updateReceiptStatus(receipt: Receipt, nextStatus: SaveStatus): Promise<boolean> {
    if (this.receipt !== receipt) return false;
    if (isTerminalSaveStatus(receipt.status) && !isTerminalSaveStatus(nextStatus)) {
      return false;
    }
    if (receipt.status === nextStatus && receipt.persistedStatus === nextStatus) {
      return true;
    }
    receipt.status = nextStatus;
    const epoch = ++this.receiptEpoch;
    try {
      await this.persistReceipt(epoch, receipt, false);
      if (this.receipt === receipt && this.receiptEpoch === epoch) {
        receipt.persistedStatus = nextStatus;
      }
      return true;
    } catch {
      return false;
    }
  }

  private async clearReceipt(): Promise<void> {
    const prev = this.receipt;
    if (!prev) return;
    const epoch = ++this.receiptEpoch;
    this.receiptHydrated = true;
    await this.enqueueStorageWrite(epoch, (s) => s.remove(SAVE_RECEIPT_STORAGE_KEY));
    if (this.receipt === prev && this.receiptEpoch === epoch) {
      this.receipt = null;
    }
  }

  async handle(message: SaveMessage, sender: chrome.runtime.MessageSender): Promise<object> {
    if (!Object.prototype.hasOwnProperty.call(SAVE_COMMAND_POLICY, message.type)) {
      return { ok: false, error: "Save unavailable." };
    }
    const policy = SAVE_COMMAND_POLICY[message.type];
    if (policy === "content-top-frame") {
      if (message.type === "LOCALPASS_SAVE_CANDIDATE") {
        let secret = message.password;
        message.password = "";
        const verifiedContent = verifyTopFrameContentChromeSender(sender);
        if (!verifiedContent) {
          secret = "";
          return { ok: false, error: "Save unavailable." };
        }
        return this.candidate(message, secret, verifiedContent);
      }
      if (message.type === "LOCALPASS_SAVE_ABORT") {
        const verifiedContent = verifyTopFrameContentChromeSender(sender);
        if (!verifiedContent) {
          return { ok: false };
        }
        return this.handleContentAbort(message.operationId, verifiedContent);
      }
      return { ok: false, error: "Save unavailable." };
    }

    const verifiedPopup = verifyPopupChromeSender(sender);
    if (!verifiedPopup) return { ok: false, error: "Save unavailable." };
    return this.dispatchPopupSaveCommand(message, verifiedPopup);
  }

  private async handleContentAbort(
    operationId: string,
    sender: VerifiedTopFrameContentSender
  ): Promise<object> {
    const arm = this.arm;
    if (arm && sender.tab.id === arm.tabId && sender.documentId === arm.documentId && operationId === arm.operationId) {
      await this.invalidate(true);
      return { ok: true };
    }
    return { ok: false };
  }

  private async dispatchPopupSaveCommand(
    message: SaveMessage,
    _verifiedPopup: VerifiedPopupSender
  ): Promise<object> {
    const sessionArea = this.getSessionStorage();
    if (!this.receiptHydrated && sessionArea) {
      await this.ensureReceiptHydrated();
    }
    if (message.type === "LOCALPASS_SAVE_CANCEL") {
      await this.invalidate(true);
      return { ok: true };
    }
    if (!this.receiptHydrated) {
      if (message.type === "LOCALPASS_SAVE_PREPARE") {
        this.onTransition?.({ kind: "save_quote_result", accepted: false, mode: message.mode, originTag: "origin-redacted", isGeneration: false });
        return { ok: false, error: "Save unavailable." };
      }
      if (message.type === "LOCALPASS_GEN_PREPARE_AND_FILL") {
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Save unavailable." };
      }
      if (message.type === "LOCALPASS_SAVE_VIEW") {
        if (this.arm && !this.arm.handoff) {
          if (this.genBinding?.operationId === this.arm.operationId && this.genBinding.state === "FILLED") {
            return { ok: true, data: { status: "FILLED", expiresAt: this.arm.expiresAt, operationId: this.arm.operationId } };
          }
          return { ok: true, data: { status: "READY", expiresAt: this.arm.expiresAt } };
        }
        if (this.getSessionStorage()) return { ok: true, data: { status: "UNKNOWN" } };
        if (this.genOutcome === "PARTIALLY_FILLED") return { ok: true, data: { status: "PARTIALLY_FILLED" } };
        return { ok: true, data: { status: "UNAVAILABLE" } };
      }
      if (message.type === "LOCALPASS_SAVE_DISMISS") {
        if (this.arm || this.openingToken) return { ok: false, error: "Save still active." };
        if (this.getSessionStorage()) return { ok: false, error: "Save status unavailable." };
        this.genOutcome = null;
        this.onTransition?.({ kind: "save_dismissed" });
        return { ok: true };
      }
      return this.status(_verifiedPopup);
    }
    if (message.type === "LOCALPASS_SAVE_PREPARE") return this.prepare(message.phoneId, message.mode, message.account, _verifiedPopup);
    if (message.type === "LOCALPASS_GEN_PREPARE_AND_FILL") return this.prepareAndFill(message, _verifiedPopup);
    if (message.type === "LOCALPASS_SAVE_VIEW") {
      if (this.arm && !this.arm.handoff) {
        if (this.genBinding?.operationId === this.arm.operationId && this.genBinding.state === "FILLED") {
          return { ok: true, data: { status: "FILLED", expiresAt: this.arm.expiresAt, operationId: this.arm.operationId } };
        }
        return { ok: true, data: { status: "READY", expiresAt: this.arm.expiresAt } };
      }
      if (this.receipt) return { ok: true, data: { status: this.receipt.status } };
      if (this.genOutcome === "PARTIALLY_FILLED") return { ok: true, data: { status: "PARTIALLY_FILLED" } };
      return { ok: true, data: { status: "UNAVAILABLE" } };
    }
    if (message.type === "LOCALPASS_SAVE_DISMISS") return this.dismiss();
    return this.status(_verifiedPopup);
  }

  private async dismiss(): Promise<object> {
    if (this.arm || this.openingToken) return { ok: false, error: "Save still active." };
    const receipt = this.receipt;
    if (!receipt) {
      this.genOutcome = null;
      this.onTransition?.({ kind: "save_dismissed" });
      return { ok: true };
    }
    if (isTerminalSaveStatus(receipt.status)) {
      try {
        await this.clearReceipt();
      } catch {
        return { ok: false, error: "Could not clear save receipt." };
      }
      this.genOutcome = null;
      this.onTransition?.({ kind: "save_dismissed" });
      return { ok: true };
    }
    if (receipt.status === "PENDING") {
      return { ok: false, error: "Save is waiting for phone review. Check status or cancel first." };
    }
    if (receipt.confirmedUnknown) {
      try {
        await this.clearReceipt();
      } catch {
        return { ok: false, error: "Could not clear save receipt." };
      }
      this.genOutcome = null;
      this.onTransition?.({ kind: "save_dismissed" });
      return { ok: true };
    }
    const probe = await this.control("save_status", receipt.phoneId, receipt.operationId);
    if (this.arm || this.openingToken || this.receipt !== receipt) {
      return { ok: false, error: "Save is still active." };
    }
    if (!probe.reachable) {
      return { ok: false, error: "Could not verify save status with phone. Check status when phone is reachable." };
    }
    if (probe.status === "PENDING") {
      receipt.confirmedUnknown = false;
      await this.updateReceiptStatus(receipt, "PENDING");
      return { ok: false, error: "Save is waiting for phone review. Check status or cancel first." };
    }
    if (isTerminalSaveStatus(probe.status)) {
      receipt.confirmedUnknown = false;
      await this.updateReceiptStatus(receipt, probe.status);
      return {
        ok: false,
        data: { status: receipt.status },
        error: receipt.status === "DONE"
          ? "Saved after phone approval. Dismiss again to clear."
          : "Not saved. Check the password at the service, then dismiss again to clear.",
      };
    }
    const latestStatus: SaveStatus = this.receipt.status;
    if (latestStatus === "PENDING") {
      return { ok: false, error: "Save is waiting for phone review. Check status or cancel first." };
    }
    if (isTerminalSaveStatus(latestStatus)) {
      return {
        ok: false,
        data: { status: latestStatus },
        error: latestStatus === "DONE"
          ? "Saved after phone approval. Dismiss again to clear."
          : "Not saved. Check the password at the service, then dismiss again to clear.",
      };
    }
    receipt.confirmedUnknown = true;
    try {
      await this.clearReceipt();
    } catch {
      return { ok: false, error: "Could not clear save receipt." };
    }
    this.genOutcome = null;
    this.onTransition?.({ kind: "save_dismissed" });
    return { ok: true };
  }

  private async prepare(phoneId: string, mode: SaveMode, account: string, _verifiedPopup: VerifiedPopupSender): Promise<object> {
    if (!this.getSessionStorage() || this.arm || this.openingToken || this.receipt || this.genBinding || typeof phoneId !== "string" || !phoneId || typeof account !== "string" || (mode !== "create" && mode !== "replace") ||
        (mode === "replace" ? !validAccount(account) : account !== "")) {
      this.onTransition?.({ kind: "save_quote_result", accepted: false, mode, originTag: "origin-redacted", isGeneration: false });
      return { ok: false, error: "Save unavailable." };
    }
    this.genOutcome = null;
    const token = {};
    this.openingToken = token;
    let tab: chrome.tabs.Tab | undefined;
    let origin: string | null = null;
    let frame: chrome.webNavigation.GetFrameResultDetails | null = null;
    let ready = false;
    try {
      if (!await chrome.permissions.contains({ permissions: ["webNavigation"] }) || this.openingToken !== token) {
        this.onTransition?.({ kind: "save_quote_result", accepted: false, mode, originTag: "origin-redacted", isGeneration: false });
        return { ok: false, error: "Enable save permission first." };
      }
      tab = (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
      origin = canonicalHttpsOrigin(tab?.url);
      const noneWindowId = chrome.windows?.WINDOW_ID_NONE ?? -1;
      if (this.openingToken !== token || tab?.id === undefined || tab.windowId === noneWindowId || !origin) {
        this.onTransition?.({ kind: "save_quote_result", accepted: false, mode, originTag: sanitizeOriginTag(tab?.url), isGeneration: false });
        return { ok: false, error: "Save requires an HTTPS page." };
      }
      this.openingTab = tab.id;
      this.openingWindow = tab.windowId;
      const browserWindow = await chrome.windows.get(tab.windowId);
      if (!browserWindow.focused || this.openingToken !== token) {
        this.onTransition?.({ kind: "save_quote_result", accepted: false, mode, originTag: sanitizeOriginTag(origin), isGeneration: false });
        return { ok: false, error: "Page changed." };
      }
      frame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
      if (this.openingToken !== token || !frame?.documentId || canonicalHttpsOrigin(frame.url) !== origin) {
        this.onTransition?.({ kind: "save_quote_result", accepted: false, mode, originTag: sanitizeOriginTag(origin), isGeneration: false });
        return { ok: false, error: "Page changed." };
      }
      ready = true;
    } catch {
      return { ok: false, error: "Save unavailable." };
    } finally {
      if (!ready && this.openingToken === token) {
        this.openingToken = null; this.openingTab = null; this.openingWindow = null;
      }
    }
    await this.pendingPortCancel;
    if (this.openingToken !== token) {
      return { ok: false, error: "Save unavailable." };
    }
    let port: chrome.runtime.Port;
    try { port = chrome.runtime.connectNative(NATIVE_HOST_NAME); } catch {
      if (this.openingToken === token) { this.openingToken = null; this.openingTab = null; this.openingWindow = null; }
      return { ok: false, error: "Save quote unavailable." };
    }
    this.opening = port;
    this.openingQuoteReady = false;
    const openingDeadline = scheduleDeadline(() => { if (this.opening === port) void this.invalidate(true); }, Date.now() + 120000);
    let quoteReady = false;
    try {
      const reply = await exchange(port, { cmd: "save_quote", phone_id: phoneId });
      const data = reply.data;
      if (this.opening !== port || !reply.ok || data?.status !== "READY" ||
          typeof data.operation_id !== "string" ||
          !getWasmBindings().validate_save_operation_id(data.operation_id) ||
          typeof data.ttl_ms !== "number" ||
          !getWasmBindings().validate_save_quote_ttl_ms(data.ttl_ms)) {
        port.disconnect();
        this.onTransition?.({ kind: "save_quote_result", accepted: false, mode, originTag: sanitizeOriginTag(origin), isGeneration: false });
        return { ok: false, error: "Save quote unavailable." };
      }
      quoteReady = true;
      if (this.opening === port) this.openingQuoteReady = true;
      const currentTab = await chrome.tabs.get(tab.id);
      const currentFrame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
      const currentWindow = await chrome.windows.get(tab.windowId);
      if (this.opening !== port || !currentTab.active || !currentWindow.focused || canonicalHttpsOrigin(currentTab.url) !== origin ||
          currentFrame?.documentId !== frame.documentId || canonicalHttpsOrigin(currentFrame.url) !== origin) {
        await this.trackPortCancel(cancelAndDisconnectPort(port));
        this.onTransition?.({ kind: "save_quote_result", accepted: false, mode, originTag: sanitizeOriginTag(origin), isGeneration: false });
        return { ok: false, error: "Page changed." };
      }
      const arm: Arm = { tabId: tab.id, windowId: tab.windowId, documentId: frame.documentId, origin, phoneId, mode, account,
        operationId: data.operation_id, expiresAt: Date.now() + data.ttl_ms, port, timer: null, persisting: false, handoff: false,
        receiving: false, expectedDestination: null, navigationUrl: null, navigationTimer: null, isGeneration: false };
      this.opening = null;
      this.openingQuoteReady = false;
      this.openingToken = null;
      this.openingTab = null;
      this.openingWindow = null;
      this.arm = arm;
      port.onDisconnect.addListener(() => { if (this.arm === arm) void this.closeArm(arm, false); });
      arm.timer = scheduleDeadline(() => { if (this.arm === arm) void this.invalidate(true); }, arm.expiresAt);
      const request: SaveArm = { type: "LOCALPASS_SAVE_ARM", operationId: arm.operationId, origin, mode, account,
        expiresAt: arm.expiresAt };
      const accepted = await chrome.tabs.sendMessage(arm.tabId, request, { documentId: arm.documentId })
        .catch(() => undefined) as { ok?: boolean } | undefined;
      if (this.arm !== arm || !accepted?.ok || Date.now() >= arm.expiresAt) {
        if (this.arm === arm) await this.invalidate(true);
        this.onTransition?.({ kind: "save_quote_result", accepted: false, mode, originTag: sanitizeOriginTag(origin), isGeneration: false });
        return { ok: false, error: "No supported form was found." };
      }
      this.onTransition?.({ kind: "save_quote_result", accepted: true, mode, originTag: sanitizeOriginTag(origin), isGeneration: false });
      return { ok: true, data: { expiresAt: arm.expiresAt, operationId: arm.operationId } };
    } catch {
      if (this.arm?.port === port) await this.closeArm(this.arm, true);
      else if (quoteReady) await this.trackPortCancel(cancelAndDisconnectPort(port));
      else try { port.disconnect(); } catch { /* already closed */ }
      return { ok: false, error: "Save quote unavailable." };
    } finally {
      openingDeadline.cancel();
      if (this.opening === port) { this.opening = null; this.openingQuoteReady = false; }
      if (this.openingToken === token) { this.openingToken = null; this.openingTab = null; this.openingWindow = null; }
    }
  }

  private async prepareAndFill(
    message: GenPrepareAndFillMessage,
    _verifiedPopup: VerifiedPopupSender
  ): Promise<object> {
    if (!this.getSessionStorage()) {
      return { ok: false, errorCode: "INVALID_CONTEXT", error: "Save unavailable." };
    }
    if (this.arm || this.openingToken || this.receipt || this.genBinding) {
      return { ok: false, errorCode: "INVALID_CONTEXT", error: "Save or generation is already active." };
    }
    if (typeof message.phoneId !== "string" || !message.phoneId ||
        (message.mode !== "create" && message.mode !== "replace") ||
        message.targetModeConfirmed !== true ||
        message.recoveryConfirmed !== true ||
        !validAccount(message.account)) {
      return { ok: false, errorCode: "INVALID_CONTEXT", error: "Confirm phone, mode, exact account, target rules, and recovery access first." };
    }
    const policyCheck = validatePasswordPolicy(message.policy);
    if (!policyCheck.ok) {
      return { ok: false, errorCode: "GENERATION_FAILED", error: policyCheck.error };
    }

    this.genOutcome = null;
    const token = {};
    this.openingToken = token;
    const noneWindowId = chrome.windows?.WINDOW_ID_NONE ?? -1;
    let tab: chrome.tabs.Tab | undefined;
    let origin: string | null = null;
    let frame: chrome.webNavigation.GetFrameResultDetails | null = null;
    let navGen = 0;
    let ready = false;
    try {
      if (!await chrome.permissions.contains({ permissions: ["webNavigation"] }) || this.openingToken !== token) {
        return { ok: false, errorCode: "PERMISSION_REQUIRED", error: "Enable save permission first." };
      }
      tab = (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
      origin = canonicalHttpsOrigin(tab?.url);
      if (this.openingToken !== token || tab?.id === undefined || tab.windowId === noneWindowId || !origin) {
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Generation requires an active HTTPS page." };
      }
      this.openingTab = tab.id;
      this.openingWindow = tab.windowId;
      navGen = this.getNavigationGeneration(tab.id);
      const browserWindow = await chrome.windows.get(tab.windowId);
      if (!browserWindow.focused || this.openingToken !== token || this.getNavigationGeneration(tab.id) !== navGen) {
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Page changed." };
      }
      frame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
      if (this.openingToken !== token || !frame?.documentId || canonicalHttpsOrigin(frame.url) !== origin ||
          this.getNavigationGeneration(tab.id) !== navGen) {
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Page changed." };
      }
      ready = true;
    } catch {
      return { ok: false, errorCode: "INVALID_CONTEXT", error: "Generation unavailable." };
    } finally {
      if (!ready && this.openingToken === token) {
        this.openingToken = null; this.openingTab = null; this.openingWindow = null;
      }
    }

    await this.pendingPortCancel;
    if (this.openingToken !== token) {
      return { ok: false, errorCode: "INVALID_CONTEXT", error: "Generation unavailable." };
    }
    let port: chrome.runtime.Port;
    try { port = chrome.runtime.connectNative(NATIVE_HOST_NAME); } catch {
      if (this.openingToken === token) { this.openingToken = null; this.openingTab = null; this.openingWindow = null; }
      return { ok: false, errorCode: "INVALID_CONTEXT", error: "Save quote unavailable." };
    }
    this.opening = port;
    this.openingQuoteReady = false;
    const openingDeadline = scheduleDeadline(() => { if (this.opening === port) void this.invalidate(true); }, Date.now() + 120000);
    let quoteReady = false;
    try {
      const reply = await exchange(port, { cmd: "save_quote", phone_id: message.phoneId });
      const data = reply.data;
      if (this.opening !== port || !reply.ok || data?.status !== "READY" ||
          typeof data.operation_id !== "string" ||
          !getWasmBindings().validate_save_operation_id(data.operation_id) ||
          typeof data.ttl_ms !== "number" ||
          !getWasmBindings().validate_save_quote_ttl_ms(data.ttl_ms)) {
        port.disconnect();
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Save quote unavailable." };
      }
      quoteReady = true;
      if (this.opening === port) this.openingQuoteReady = true;
      const currentTab = await chrome.tabs.get(tab.id);
      const currentFrame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
      const currentWindow = await chrome.windows.get(tab.windowId);
      if (this.opening !== port || this.getNavigationGeneration(tab.id) !== navGen ||
          !currentTab.active || currentTab.windowId === noneWindowId || !currentWindow.focused ||
          canonicalHttpsOrigin(currentTab.url) !== origin || currentFrame?.documentId !== frame.documentId ||
          canonicalHttpsOrigin(currentFrame.url) !== origin) {
        await this.trackPortCancel(cancelAndDisconnectPort(port));
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Page changed." };
      }

      const expiresAt = Date.now() + data.ttl_ms;
      const arm: Arm = {
        tabId: tab.id, windowId: tab.windowId, documentId: frame.documentId, origin,
        phoneId: message.phoneId, mode: message.mode, account: message.account,
        operationId: data.operation_id, expiresAt, port, timer: null, persisting: false, handoff: false,
        receiving: false, expectedDestination: null, navigationUrl: null, navigationTimer: null,
        isGeneration: true,
      };
      const binding: GenerationBinding = Object.freeze({
        operationId: arm.operationId,
        phoneId: arm.phoneId,
        mode: arm.mode,
        confirmedAccount: arm.account,
        tabId: arm.tabId,
        windowId: arm.windowId,
        documentId: arm.documentId,
        origin: arm.origin,
        navigationGeneration: navGen,
        expiresAt,
        state: "READY",
      });

      this.opening = null;
      this.openingQuoteReady = false;
      this.openingToken = null;
      this.openingTab = null;
      this.openingWindow = null;
      this.arm = arm;
      this.genBinding = binding;

      port.onDisconnect.addListener(() => { if (this.arm === arm) void this.closeArm(arm, false); });
      arm.timer = scheduleDeadline(() => { if (this.arm === arm) void this.invalidate(true); }, arm.expiresAt);

      const fillDeadlineMs = Math.min(arm.expiresAt, Date.now() + 5000);
      const preflightRequest: GenPreflightMessage = {
        type: "LOCALPASS_GEN_PREFLIGHT",
        operationId: arm.operationId,
        origin: arm.origin,
        mode: arm.mode,
        account: arm.account,
        policyLength: policyCheck.policy.length,
        expiresAt: arm.expiresAt,
        fillDeadlineMs,
      };

      const preflightAck = await chrome.tabs.sendMessage(
        arm.tabId,
        preflightRequest,
        { documentId: arm.documentId }
      ).catch(() => undefined) as GenFillAck | undefined;

      if (this.arm !== arm || this.genBinding !== binding ||
          this.getNavigationGeneration(arm.tabId) !== navGen || Date.now() >= arm.expiresAt ||
          Date.now() >= fillDeadlineMs) {
        if (this.arm === arm) await this.invalidate(true);
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Page changed." };
      }

      if (!preflightAck?.ok) {
        this.onTransition?.({
          kind: "gen_preflight_result",
          ok: false,
          errorCode: preflightAck?.errorCode ?? "NO_ELIGIBLE_FORM",
        });
        await this.closeArm(arm, true);
        return {
          ok: false,
          errorCode: preflightAck?.errorCode ?? "NO_ELIGIBLE_FORM",
          ...(preflightAck?.maxLength !== undefined ? { maxLength: preflightAck.maxLength } : {}),
          error: preflightAck?.error ?? "No supported form was found.",
        };
      }
      this.onTransition?.({ kind: "gen_preflight_result", ok: true });

      // Re-verify tab, frame, window focus, and generation authority right before drawing from WASM.
      const [recheckTab, recheckFrame] = await Promise.all([
        chrome.tabs.get(arm.tabId).catch(() => null),
        chrome.webNavigation.getFrame({ tabId: arm.tabId, frameId: 0 }).catch(() => null),
      ]);
      const recheckWindow = recheckTab
        ? await chrome.windows.get(recheckTab.windowId).catch(() => null)
        : null;
      if (this.arm !== arm || this.genBinding !== binding ||
          this.getNavigationGeneration(arm.tabId) !== navGen ||
          !recheckTab?.active || recheckTab.windowId !== arm.windowId || !recheckWindow?.focused ||
          canonicalHttpsOrigin(recheckTab.url) !== arm.origin ||
          recheckFrame?.documentId !== arm.documentId ||
          canonicalHttpsOrigin(recheckFrame.url) !== arm.origin ||
          Date.now() >= arm.expiresAt || Date.now() >= fillDeadlineMs) {
        if (this.arm === arm) await this.invalidate(true);
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Page changed." };
      }

      let generated = "";
      try {
        generated = generatePassword(policyCheck.policy, { deadlineMs: fillDeadlineMs });
      } catch (err) {
        generated = "";
        this.onTransition?.({ kind: "gen_place_result", ok: false, partiallyFilled: false, errorCode: "GENERATION_FAILED" });
        await this.closeArm(arm, true);
        return {
          ok: false,
          errorCode: "GENERATION_FAILED",
          error: err instanceof Error ? err.message : "Password generation failed.",
        };
      }

      const placeRequest: GenPlaceMessage = {
        type: "LOCALPASS_GEN_PLACE",
        operationId: arm.operationId,
        origin: arm.origin,
        mode: arm.mode,
        account: arm.account,
        policyLength: policyCheck.policy.length,
        password: generated,
        expiresAt: arm.expiresAt,
        fillDeadlineMs,
      };
      let ackPromise: Promise<GenFillAck | undefined>;
      try {
        ackPromise = chrome.tabs.sendMessage(
          arm.tabId,
          placeRequest,
          { documentId: arm.documentId }
        ).catch(() => undefined) as Promise<GenFillAck | undefined>;
      } finally {
        placeRequest.password = "";
        generated = "";
      }
      const ack = await ackPromise;

      if (this.arm !== arm || this.genBinding !== binding ||
          this.getNavigationGeneration(arm.tabId) !== navGen || Date.now() >= arm.expiresAt) {
        if (this.arm === arm) await this.invalidate(true);
        return { ok: false, errorCode: "INVALID_CONTEXT", error: "Page changed." };
      }

      if (!ack?.ok) {
        if (ack?.partiallyFilled) {
          this.genOutcome = "PARTIALLY_FILLED";
          this.genBinding = Object.freeze({ ...binding, state: "PARTIALLY_FILLED" });
          this.onTransition?.({
            kind: "gen_place_result",
            ok: false,
            partiallyFilled: true,
            errorCode: "PARTIALLY_FILLED",
          });
          await this.closeArm(arm, true);
          return {
            ok: false,
            partiallyFilled: true,
            errorCode: "PARTIALLY_FILLED",
            error: ack.error ?? "Password partially filled. Clear the password fields on the page before retrying.",
          };
        }
        this.onTransition?.({
          kind: "gen_place_result",
          ok: false,
          partiallyFilled: false,
          errorCode: ack?.errorCode ?? "NO_ELIGIBLE_FORM",
        });
        await this.closeArm(arm, true);
        return {
          ok: false,
          errorCode: ack?.errorCode ?? "NO_ELIGIBLE_FORM",
          ...(ack?.maxLength !== undefined ? { maxLength: ack.maxLength } : {}),
          error: ack?.error ?? "No supported form was found.",
        };
      }

      this.genBinding = Object.freeze({ ...binding, state: "FILLED" });
      this.onTransition?.({ kind: "gen_place_result", ok: true, partiallyFilled: false });
      this.onTransition?.({ kind: "save_quote_result", accepted: true, mode: arm.mode, originTag: sanitizeOriginTag(arm.origin), isGeneration: true });
      void chrome.runtime.sendMessage({ type: "LOCALPASS_SAVE_EVENT" }).catch(() => undefined);
      return { ok: true, data: { status: "FILLED", expiresAt: arm.expiresAt, operationId: arm.operationId } };
    } catch {
      if (this.arm?.port === port) await this.closeArm(this.arm, true);
      else if (quoteReady) await this.trackPortCancel(cancelAndDisconnectPort(port));
      else try { port.disconnect(); } catch { /* already closed */ }
      return { ok: false, errorCode: "INVALID_CONTEXT", error: "Save quote unavailable." };
    } finally {
      openingDeadline.cancel();
      if (this.opening === port) { this.opening = null; this.openingQuoteReady = false; }
      if (this.openingToken === token) { this.openingToken = null; this.openingTab = null; this.openingWindow = null; }
    }
  }

  private async candidate(
    message: SaveCandidate,
    initialSecret: string,
    sender: VerifiedTopFrameContentSender
  ): Promise<object> {
    const arm = this.arm;
    const gen = this.genBinding;
    let secret = initialSecret;
    if (!arm || sender.tab.id !== arm.tabId ||
        sender.documentId !== arm.documentId || canonicalOriginField(sender.origin) !== arm.origin ||
        canonicalHttpsOrigin(sender.url) !== arm.origin || message.operationId !== arm.operationId) {
      secret = "";
      this.onTransition?.({ kind: "save_candidate_result", accepted: false, reason: "source_mismatch" });
      return { ok: false, error: "Save unavailable." };
    }
    if (arm.handoff || arm.receiving) {
      secret = "";
      this.onTransition?.({ kind: "save_candidate_result", accepted: false, reason: "already_handed_off" });
      return { ok: false, error: "Save unavailable." };
    }
    if (gen && (gen.operationId !== arm.operationId || gen.state !== "FILLED" || message.username !== gen.confirmedAccount)) {
      secret = "";
      this.onTransition?.({ kind: "save_candidate_result", accepted: false, reason: "gen_binding_mismatch" });
      await this.invalidate(true);
      return { ok: false, error: "Save unavailable." };
    }
    if (Date.now() >= arm.expiresAt || typeof message.username !== "string" || !validAccount(message.username) ||
        (arm.mode === "replace" && message.username !== arm.account) || typeof secret !== "string" ||
        !validPassword(secret) || typeof message.destination !== "string" ||
        canonicalHttpsOrigin(message.destination) !== arm.origin ||
        !Number.isSafeInteger(message.deadlineMs) || message.deadlineMs <= Date.now() || message.deadlineMs > Date.now() + 5000) {
      secret = "";
      this.onTransition?.({ kind: "save_candidate_result", accepted: false, reason: "invalid_or_expired" });
      if (arm) await this.invalidate(true);
      return { ok: false, error: "Save unavailable." };
    }
    let destination: string;
    try {
      const parsed = new URL(message.destination);
      if (parsed.href !== message.destination || parsed.username || parsed.password ||
          (arm.navigationUrl !== null && arm.navigationUrl !== parsed.href)) throw new Error();
      destination = parsed.href;
    } catch {
      secret = "";
      this.onTransition?.({ kind: "save_candidate_result", accepted: false, reason: "invalid_destination" });
      await this.invalidate(true);
      return { ok: false, error: "Save unavailable." };
    }
    arm.receiving = true;
    arm.expectedDestination = destination;
    arm.navigationTimer?.cancel();
    arm.navigationTimer = null;
    const effectiveDeadlineMs = Math.min(arm.expiresAt, message.deadlineMs);
    const secretExpiry = scheduleDeadline(() => { secret = ""; }, effectiveDeadlineMs);
    const [tab, frame] = await Promise.all([
      chrome.tabs.get(arm.tabId).catch(() => null),
      chrome.webNavigation.getFrame({ tabId: arm.tabId, frameId: 0 }).catch(() => null),
    ]);
    const focused = tab ? (await chrome.windows.get(tab.windowId).catch(() => null))?.focused === true : false;
    if (this.arm !== arm || !tab?.active || !focused || canonicalHttpsOrigin(tab.url) !== arm.origin ||
        frame?.documentId !== arm.documentId || canonicalHttpsOrigin(frame.url) !== arm.origin ||
        Date.now() >= effectiveDeadlineMs || !secret || !this.getSessionStorage()) {
      secret = "";
      secretExpiry.cancel();
      this.onTransition?.({ kind: "save_candidate_result", accepted: false, reason: "context_changed_or_expired" });
      if (this.arm === arm) await this.invalidate(true);
      return { ok: false, error: "Save unavailable." };
    }
    arm.persisting = true;
    const receipt: Receipt = {
      phoneId: arm.phoneId,
      operationId: arm.operationId,
      status: "UNKNOWN",
      persistedStatus: null,
      confirmedUnknown: false,
      cancelRequested: false,
    };
    this.receiptHydrated = true;
    const initialEpoch = ++this.receiptEpoch;
    const persistPromise = this.persistReceipt(initialEpoch, receipt, true);
    let timedOut = false;
    let persistSucceeded = false;
    let cancelPersistTimer: () => void = () => undefined;
    try {
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const finishResolve = () => {
          if (settled) return;
          settled = true;
          cancelPersistTimer();
          resolve();
        };
        const finishReject = (err: unknown) => {
          if (settled) return;
          settled = true;
          cancelPersistTimer();
          reject(err);
        };
        const timer = scheduleDeadline(() => {
          timedOut = true;
          finishReject(new Error("Save receipt persistence timed out."));
        }, effectiveDeadlineMs);
        cancelPersistTimer = () => {
          timer.cancel();
        };
        void persistPromise.then(finishResolve, finishReject);
      });
      persistSucceeded = true;
    } catch {
      persistSucceeded = false;
    } finally {
      cancelPersistTimer();
    }
    if (!persistSucceeded) {
      secret = "";
      secretExpiry.cancel();
      arm.persisting = false;
      if (timedOut) {
        void this.removeStagedReceipt(initialEpoch);
      } else {
        await this.removeStagedReceipt(initialEpoch);
      }
      this.onTransition?.({
        kind: "save_candidate_result",
        accepted: false,
        reason: timedOut ? "receipt_persist_timeout" : "receipt_persist_failed",
      });
      if (this.arm === arm) await this.invalidate(true);
      return { ok: false, error: "Save unavailable." };
    }
    if (this.arm !== arm || this.receiptEpoch !== initialEpoch ||
        Date.now() >= message.deadlineMs || Date.now() >= arm.expiresAt || !secret) {
      secret = "";
      secretExpiry.cancel();
      arm.persisting = false;
      await this.removeStagedReceipt(initialEpoch);
      this.onTransition?.({ kind: "save_candidate_result", accepted: false, reason: "context_changed_or_expired" });
      if (this.arm === arm) await this.invalidate(true);
      return { ok: false, error: "Save unavailable." };
    }
    arm.persisting = false;
    arm.handoff = true;
    receipt.persistedStatus = "UNKNOWN";
    this.receipt = receipt;
    let reply: Reply;
    try {
      const request = { cmd: "save_password", origin: arm.origin, top_level_origin: arm.origin,
        mode: arm.mode, username: message.username, new_password: secret, deadline_ms: message.deadlineMs };
      const response = exchange(arm.port, request);
      request.new_password = "";
      secret = "";
      secretExpiry.cancel();
      reply = await response;
      if (!reply.ok || !validStatus(reply.data?.status) || reply.data?.operation_id !== arm.operationId) throw new Error();
    } catch {
      secret = "";
      secretExpiry.cancel();
      if (this.receipt === receipt && receipt.status === "UNKNOWN") {
        receipt.confirmedUnknown = false;
      }
      this.onTransition?.({ kind: "save_candidate_result", accepted: false, status: "UNKNOWN", reason: "transport_error" });
      if (this.arm === arm) void this.closeArm(arm, false);
      return { ok: false, error: "Save status unknown." };
    }
    const replyStatus = reply.data!.status as SaveStatus;
    await this.updateReceiptStatus(receipt, replyStatus);
    if (this.receipt === receipt && replyStatus === "PENDING") {
      receipt.confirmedUnknown = false;
    }
    this.onTransition?.({ kind: "save_candidate_result", accepted: true, status: receipt.status });
    if (this.arm === arm) void this.closeArm(arm, false);
    return { ok: true, data: { status: receipt.status } };
  }

  beforeNavigate(tabId: number, url: string): void {
    this.bumpNavigationGeneration(tabId);
    if (!this.arm && !this.openingToken && !this.genBinding) return;
    if (!isWasmReady()) { void this.invalidate(true); return; }
    if (this.openingTab === tabId) { void this.invalidate(true); return; }
    if (this.genBinding?.tabId === tabId && this.genBinding.state === "READY") { void this.invalidate(true); return; }
    const arm = this.arm;
    if (!arm || arm.tabId !== tabId) return;
    if (canonicalHttpsOrigin(url) !== arm.origin) { void this.invalidate(true); return; }
    if (arm.receiving || arm.handoff) {
      if (arm.expectedDestination !== url) void this.invalidate(true);
      else arm.navigationUrl = url;
      return;
    }
    arm.navigationTimer?.cancel();
    arm.navigationUrl = url;
    arm.navigationTimer = scheduleDeadline(() => {
      if (this.arm === arm && !arm.receiving && !arm.handoff) void this.invalidate(true);
    }, Date.now() + 250);
  }
  sameDocumentNavigation(tabId: number): void {
    this.bumpNavigationGeneration(tabId);
    if (this.openingTab === tabId) { void this.invalidate(true); return; }
    if (this.genBinding?.tabId === tabId && this.genBinding.state === "READY") { void this.invalidate(true); return; }
    const arm = this.arm;
    if (!arm || arm.tabId !== tabId || arm.receiving || arm.handoff) return;
    arm.navigationTimer?.cancel();
    arm.navigationTimer = scheduleDeadline(() => {
      if (this.arm === arm && !arm.receiving && !arm.handoff) void this.invalidate(true);
    }, Date.now() + 250);
  }
  committed(tabId: number, documentId: string | undefined, url: string): void {
    this.bumpNavigationGeneration(tabId);
    if (!this.arm && !this.openingToken && !this.genBinding) return;
    if (!isWasmReady()) { void this.invalidate(true); return; }
    if (this.openingTab === tabId) { void this.invalidate(true); return; }
    if (this.genBinding?.tabId === tabId && this.genBinding.state === "READY") { void this.invalidate(true); return; }
    const arm = this.arm;
    if (!arm || arm.tabId !== tabId || documentId === arm.documentId) return;
    if (!((arm.persisting || arm.handoff) && arm.expectedDestination === url)) void this.invalidate(true);
  }

  invalidateTab(tabId: number): void {
    if (this.arm?.tabId === tabId || this.openingTab === tabId || this.genBinding?.tabId === tabId) void this.invalidate(true);
  }
  activateTab(tabId: number): void {
    if ((this.arm && this.arm.tabId !== tabId) ||
        (this.openingTab !== null && this.openingTab !== tabId) ||
        (this.genBinding && this.genBinding.tabId !== tabId)) void this.invalidate(true);
  }

  focusWindow(windowId: number): void {
    const noneWindowId = chrome.windows?.WINDOW_ID_NONE ?? -1;
    if (windowId === noneWindowId) {
      if (this.arm || this.openingToken || this.genBinding) void this.invalidate(true);
      return;
    }
    if ((this.arm && this.arm.windowId !== windowId) ||
        (this.openingWindow !== null && this.openingWindow !== windowId) ||
        (this.genBinding && this.genBinding.windowId !== windowId)) void this.invalidate(true);
  }

  private async closeArm(arm: Arm, sendCancel = false): Promise<void> {
    if (this.arm === arm) this.arm = null;
    if (this.genBinding?.operationId === arm.operationId) this.genBinding = null;
    void chrome.runtime.sendMessage({ type: "LOCALPASS_SAVE_EVENT" }).catch(() => undefined);
    arm.timer?.cancel();
    arm.navigationTimer?.cancel();
    void chrome.tabs.sendMessage(arm.tabId, { type: "LOCALPASS_SAVE_DISARM", operationId: arm.operationId },
      { documentId: arm.documentId }).catch(() => undefined);
    if (arm.isGeneration) {
      const disarmGen: GenDisarmMessage = { type: "LOCALPASS_GEN_DISARM", operationId: arm.operationId };
      void chrome.tabs.sendMessage(arm.tabId, disarmGen, { documentId: arm.documentId }).catch(() => undefined);
    }
    if (sendCancel && !arm.handoff) {
      await this.trackPortCancel(cancelAndDisconnectPort(arm.port));
      void chrome.runtime.sendMessage({ type: "LOCALPASS_SAVE_EVENT" }).catch(() => undefined);
    } else {
      try { arm.port.disconnect(); } catch { /* already closed */ }
    }
  }
  async invalidate(requestCancel: boolean): Promise<void> {
    const hadArm = this.arm !== null;
    this.openingToken = null;
    this.openingTab = null;
    this.openingWindow = null;
    this.genBinding = null;
    let openingClose: Promise<void> | null = null;
    if (this.opening) {
      const port = this.opening;
      const wasQuoteReady = this.openingQuoteReady;
      this.opening = null;
      this.openingQuoteReady = false;
      if (requestCancel && wasQuoteReady) {
        openingClose = this.trackPortCancel(cancelAndDisconnectPort(port));
      } else {
        try { port.disconnect(); } catch { /* closed */ }
      }
    }
    const arm = this.arm;
    const armClose = arm ? this.closeArm(arm, requestCancel && !arm.handoff) : null;
    if (openingClose) await openingClose;
    if (armClose) await armClose;
    if (requestCancel && !this.receiptHydrated) await this.ensureReceiptHydrated();
    const receipt = this.receipt;
    if (requestCancel && receipt && (receipt.status === "PENDING" || receipt.status === "UNKNOWN") && !receipt.cancelRequested) {
      receipt.cancelRequested = true;
      const res = await this.control("save_cancel", receipt.phoneId, receipt.operationId);
      if (this.receipt !== receipt) return;
      if (res.reachable && (res.status === "NOT_SAVED" || res.status === "DONE")) {
        receipt.confirmedUnknown = false;
        await this.updateReceiptStatus(receipt, res.status);
      } else if (res.reachable && res.status === "UNKNOWN") {
        receipt.cancelRequested = false;
        if (!hadArm && this.arm === null) {
          await this.updateReceiptStatus(receipt, "UNKNOWN");
          if (this.receipt === receipt && receipt.status === "UNKNOWN") {
            receipt.confirmedUnknown = true;
          }
        }
      } else {
        receipt.cancelRequested = false;
      }
      this.onTransition?.({
        kind: "save_invalidated",
        requestCancel,
        hadArm,
        hadReceipt: true,
        status: res.reachable ? res.status : receipt.status,
      });
      return;
    }
    this.onTransition?.({
      kind: "save_invalidated",
      requestCancel,
      hadArm,
      hadReceipt: receipt !== null,
      ...(receipt ? { status: receipt.status } : {}),
    });
  }
  private async control(cmd: "save_cancel" | "save_status", phoneId: string, operationId: string): Promise<ControlResult> {
    let port: chrome.runtime.Port;
    try { port = chrome.runtime.connectNative(NATIVE_HOST_NAME); } catch { return { reachable: false, status: "UNKNOWN" }; }
    try {
      const reply = await exchange(port, { cmd, phone_id: phoneId, operation_id: operationId });
      return reply.ok && validStatus(reply.data?.status)
        ? { reachable: true, status: reply.data.status }
        : { reachable: false, status: "UNKNOWN" };
    } catch { return { reachable: false, status: "UNKNOWN" }; } finally { try { port.disconnect(); } catch { /* closed */ } }
  }
  private async status(_verifiedPopup: VerifiedPopupSender): Promise<object> {
    const arm = this.arm;
    if (arm && !arm.handoff) {
      if (this.genBinding?.operationId === arm.operationId && this.genBinding.state === "FILLED") {
        this.onTransition?.({ kind: "save_status_queried", status: "FILLED" });
        return { ok: true, data: { status: "FILLED", expiresAt: arm.expiresAt, operationId: arm.operationId } };
      }
      this.onTransition?.({ kind: "save_status_queried", status: "READY" });
      return { ok: true, data: { status: "READY", expiresAt: arm.expiresAt } };
    }
    if (this.genOutcome === "PARTIALLY_FILLED" && !this.receipt) {
      this.onTransition?.({ kind: "save_status_queried", status: "PARTIALLY_FILLED" });
      return { ok: true, data: { status: "PARTIALLY_FILLED" } };
    }
    const receipt = this.receipt;
    if (!receipt) {
      this.onTransition?.({ kind: "save_status_queried", status: "UNKNOWN" });
      return { ok: true, data: { status: "UNKNOWN" } };
    }
    if (isTerminalSaveStatus(receipt.status)) {
      if (receipt.persistedStatus !== receipt.status) {
        await this.updateReceiptStatus(receipt, receipt.status);
      }
      this.onTransition?.({ kind: "save_status_queried", status: receipt.status });
      return { ok: true, data: { status: receipt.status } };
    }
    const handoffInFlight = this.arm !== null;
    const res = await this.control("save_status", receipt.phoneId, receipt.operationId);
    if (!res.reachable) {
      this.onTransition?.({ kind: "save_status_queried", status: "UNKNOWN" });
      return { ok: true, data: { status: "UNKNOWN" } };
    }
    await this.updateReceiptStatus(receipt, res.status);
    if (this.receipt === receipt) {
      if (res.status === "UNKNOWN" && !handoffInFlight && this.arm === null && receipt.status === "UNKNOWN") {
        receipt.confirmedUnknown = true;
      } else if (res.status !== "UNKNOWN") {
        receipt.confirmedUnknown = false;
      }
    }
    const resolved = this.receipt === receipt ? receipt.status : res.status;
    this.onTransition?.({ kind: "save_status_queried", status: resolved });
    return { ok: true, data: { status: resolved } };
  }
}
