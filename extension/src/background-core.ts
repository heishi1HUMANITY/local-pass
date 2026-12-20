import {
  extractCanonicalOrigin,
  validateFrameOrigin,
} from "./shared/origin.js";
import { scheduleDeadline, type TimerHandle } from "./shared/timers.js";
import { getWasmBindings, isWasmReady } from "./shared/wasm-runtime.js";
import {
  authorizeMessageSenderInfo,
  dispatchWithVerifiedSender,
  type MessageSenderInfo,
  type SenderPolicy,
  type SenderTabInfo,
  type VerifiedContentSender,
  type VerifiedPopupSender,
} from "./background-sender.js";
import {
  sanitizeOriginTag,
  type ExtensionTransitionObserver,
} from "./shared/runtime-observer.js";
import {
  type ActiveTabOriginInfo,
  type BackgroundRequest,
  type BackgroundResponse,
  type ExtensionPreferences,
  type FillAction,
  type FillData,
  type InjectCredentialsAck,
  type InjectCredentialsMessage,
  type ListDevicesData,
  MAX_USE_TTL_MS,
  NATIVE_HOST_NAME,
  type NativeCommand,
  type NativeResponse,
  type PrepareFillTargetAck,
  type PrepareFillTargetMessage,
  type ReleaseFillTargetMessage,
  type RemoveDeviceData,
  type StartPairData,
  type StatusData,
  type WaitPairData,
} from "./shared/protocol.js";

const DEFAULT_FILL_TIMEOUT_MS = 30_000;
const MAX_IPC_CLOCK_SKEW_MS = 50;
const MAX_REQUEST_TOKEN_LEN = 128;

export const BACKGROUND_COMMAND_POLICY: Readonly<Record<BackgroundRequest["type"], SenderPolicy>> = Object.freeze({
  LOCALPASS_ADMIT_LOCALHOST: "content-explicit-frame",
  LOCALPASS_CANCEL_FILL: "popup-or-content",
  LOCALPASS_REQUEST_FILL: "content",
  LOCALPASS_GET_PREFERENCES: "popup",
  LOCALPASS_SET_PREFERENCES: "popup",
  LOCALPASS_GET_ACTIVE_TAB_INFO: "popup",
  LOCALPASS_GET_STATUS: "popup",
  LOCALPASS_START_PAIR: "popup",
  LOCALPASS_WAIT_PAIR: "popup",
  LOCALPASS_GET_PAIR_STATUS: "popup",
  LOCALPASS_CONFIRM_PAIR: "popup",
  LOCALPASS_LIST_DEVICES: "popup",
  LOCALPASS_REMOVE_DEVICE: "popup",
  LOCALPASS_FILL_ACTIVE_TAB: "popup",
});

export type TabInfo = SenderTabInfo;

export interface WindowInfo {
  id?: number;
  focused?: boolean;
}

export interface FrameInfo {
  url?: string;
  documentId?: string;
}

export interface TabUpdateChangeInfo {
  status?: string;
  url?: string;
  discarded?: boolean;
}

export type { MessageSenderInfo, VerifiedContentSender, VerifiedPopupSender };

export interface BackgroundDeps {
  sendNativeMessage: <T = unknown>(
    hostName: string,
    message: NativeCommand
  ) => Promise<NativeResponse<T>>;
  queryActiveTab: () => Promise<TabInfo | null>;
  getTab: (tabId: number) => Promise<TabInfo | null>;
  getWindow?: (windowId: number) => Promise<WindowInfo | null>;
  getFrame?: (tabId: number, frameId: number) => Promise<FrameInfo | null | undefined>;
  prepareFillTarget: (
    tabId: number,
    message: PrepareFillTargetMessage,
    options: { frameId: number; documentId?: string }
  ) => Promise<PrepareFillTargetAck | undefined>;
  releaseFillTarget: (
    tabId: number,
    message: ReleaseFillTargetMessage,
    options: { frameId: number; documentId?: string }
  ) => Promise<void>;
  sendTabMessage: (
    tabId: number,
    message: InjectCredentialsMessage,
    options: { frameId: number; documentId?: string }
  ) => Promise<InjectCredentialsAck | undefined>;
  extensionId?: string;
  onLocalhostDenied?: () => void;
  checkTabReceiver?: (tabId: number, options: { frameId: number; documentId?: string }) => Promise<boolean>;
  now?: () => number;
  fillTimeoutMs?: number;
  onTransition?: ExtensionTransitionObserver;
}

type FillCancelCode = "CANCELLED" | "EXPIRED" | "TAB_CLOSED" | "TARGET_CHANGED";

interface ActiveFillRequest {
  readonly reqId: number;
  phase: "preflight" | "requested" | "received";
  targetTabId: number | null;
  isHttpCandidate: boolean;
  targetWindowId: number | undefined;
  targetFrameId: number;
  targetDocumentId: string | undefined;
  requestToken: string | undefined;
  readonly earlyCancelledTokens: Set<string>;
  injectAcknowledged: boolean;
  origin: string | null;
  allowDevLocalhost: boolean;
  readonly startedAtMs: number;
  readonly deadlineMs: number;
  cancelled: boolean;
  cancelCode: FillCancelCode | null;
  cancelReason: string | null;
  deadlineTimer: TimerHandle | null;
  readonly cancelPromise: Promise<void>;
  readonly resolveCancel: () => void;
}

export class BackgroundController {
  private readonly deps: BackgroundDeps;
  private readonly now: () => number;
  private readonly fillTimeoutMs: number;
  private readonly enableWallClockTimer: boolean;
  private localhostEpoch = 0;
  private nextReqId = 1;
  private activeFill: ActiveFillRequest | null = null;

  constructor(deps: BackgroundDeps) {
    this.deps = deps;
    this.now = deps.now ?? (() => Date.now());
    const rawTimeout = deps.fillTimeoutMs ?? DEFAULT_FILL_TIMEOUT_MS;
    this.fillTimeoutMs = Number.isFinite(rawTimeout)
      ? Math.min(60_000, Math.max(1_000, Math.trunc(rawTimeout)))
      : DEFAULT_FILL_TIMEOUT_MS;
    this.enableWallClockTimer = deps.now === undefined;
  }

  public getActiveFillId(): number {
    return this.activeFill?.reqId ?? 0;
  }

  public cancelActiveFill(
    reason = "Fill request cancelled.",
    errorCode: FillCancelCode = "CANCELLED"
  ): boolean {
    const active = this.activeFill;
    if (!active) return false;
    active.deadlineTimer?.cancel();
    active.deadlineTimer = null;
    active.cancelled = true;
    active.cancelCode = errorCode;
    active.cancelReason = reason;
    this.activeFill = null;
    this.deps.onTransition?.({
      kind: "bg_fill_cancelled",
      reqId: active.reqId,
      errorCode,
    });
    active.resolveCancel();
    return true;
  }

  public cancelLocalhostFill(exclude?: ActiveFillRequest): boolean {
    this.localhostEpoch++;
    const active = this.activeFill;
    if (!active || active === exclude || !(active.isHttpCandidate || active.origin?.startsWith("http://"))) return false;
    return this.cancelActiveFill("Localhost access is no longer enabled.", "CANCELLED");
  }

  public async admitLocalhostContent(sender: MessageSenderInfo, knownStatus?: boolean): Promise<BackgroundResponse<{ admitted: true }>> {
    const verified = authorizeMessageSenderInfo("content-explicit-frame", sender, this.deps.extensionId);
    if (!verified) {
      return { ok: false, errorCode: "FORBIDDEN_SENDER", error: "Localhost admission requires a content sender." };
    }
    return this.admitVerifiedLocalhostContent(verified, knownStatus);
  }

  private async admitVerifiedLocalhostContent(
    sender: VerifiedContentSender,
    knownStatus?: boolean
  ): Promise<BackgroundResponse<{ admitted: true }>> {
    const epoch = this.localhostEpoch;
    const status = knownStatus === undefined ? await this.forwardNativeCommand<StatusData>({ cmd: "status" }) : null;
    const enabled = knownStatus ?? (status?.ok === true && status.data?.allow_dev_localhost === true);
    if (epoch !== this.localhostEpoch) return { ok: false, errorCode: "LOCALHOST_DISABLED", error: "Localhost policy changed." };
    if (!enabled) {
      this.cancelLocalhostFill();
      return { ok: false, errorCode: "LOCALHOST_DISABLED", error: "Localhost access is disabled." };
    }
    const frame = sender.origin || sender.url;
    if (!frame || !sender.tab.url) return { ok: false, errorCode: "INVALID_SENDER", error: "Missing browser frame metadata." };
    const check = validateFrameOrigin({ frameUrlOrOrigin: frame, topLevelUrlOrOrigin: sender.tab.url, allowDevLocalhost: true });
    if (!check.ok || !check.isDevLocalhost || check.origin !== check.topLevelOrigin) {
      return { ok: false, errorCode: "ORIGIN_MISMATCH", error: "Localhost frame is not eligible." };
    }
    const tab = await this.deps.getTab(sender.tab.id);
    if (!tab?.url) return { ok: false, errorCode: "INVALID_SENDER", error: "Target tab is unavailable." };
    const live = validateFrameOrigin({ frameUrlOrOrigin: frame, topLevelUrlOrOrigin: tab.url, allowDevLocalhost: true });
    if (!live.ok || !live.isDevLocalhost || live.origin !== check.origin) {
      return { ok: false, errorCode: "ORIGIN_MISMATCH", error: "Target tab changed before admission." };
    }
    if (this.deps.getFrame) {
      const current = await this.deps.getFrame(sender.tab.id, sender.frameId);
      if (current === null || (current?.documentId && sender.documentId && current.documentId !== sender.documentId)) {
        return { ok: false, errorCode: "INVALID_SENDER", error: "Target frame changed before admission." };
      }
      if (current?.url) {
        const frameCheck = validateFrameOrigin({ frameUrlOrOrigin: current.url, topLevelUrlOrOrigin: tab.url, allowDevLocalhost: true });
        if (!frameCheck.ok || frameCheck.origin !== check.origin) return { ok: false, errorCode: "ORIGIN_MISMATCH", error: "Target frame changed before admission." };
      }
    }
    if (epoch !== this.localhostEpoch) return { ok: false, errorCode: "LOCALHOST_DISABLED", error: "Localhost policy changed." };
    return { ok: true, data: { admitted: true } };
  }

  public expireActiveFillIfDue(): boolean {
    const active = this.activeFill;
    if (!active || (active.phase !== "preflight" && active.phase !== "requested")) {
      return false;
    }
    const currentNow = this.now();
    if (currentNow >= active.deadlineMs || currentNow < active.startedAtMs) {
      return this.cancelActiveFill("Fill request timed out.", "EXPIRED");
    }
    return false;
  }

  public onTabRemoved(tabId: number): void {
    const active = this.activeFill;
    if (!active) return;
    if (active.targetTabId === null || active.targetTabId === tabId) {
      this.cancelActiveFill("Target tab was closed.", "TAB_CLOSED");
    }
  }

  public onTabActivated(tabId: number): void {
    const active = this.activeFill;
    if (!active) return;
    if (active.targetTabId === null || active.targetTabId !== tabId) {
      this.cancelActiveFill("Active tab changed before credential delivery.", "TARGET_CHANGED");
    }
  }

  public onWindowFocusChanged(windowId: number): void {
    const active = this.activeFill;
    if (!active) return;
    if (
      active.targetTabId === null ||
      windowId < 0 ||
      (active.targetWindowId !== undefined && windowId !== active.targetWindowId)
    ) {
      this.cancelActiveFill("Browser focus changed before credential delivery.", "TARGET_CHANGED");
    }
  }

  public onFrameNavigated(tabId: number, frameId: number): void {
    const active = this.activeFill;
    if (!active) return;
    if (
      active.targetTabId === null ||
      (active.targetTabId === tabId && (frameId === 0 || frameId === active.targetFrameId))
    ) {
      this.cancelActiveFill("Target frame navigated before credential delivery.", "TARGET_CHANGED");
    }
  }

  public onTabUpdated(tabId: number, changeInfo: TabUpdateChangeInfo): void {
    const active = this.activeFill;
    if (!active) return;
    const isNavOrDiscard =
      changeInfo.status === "loading" ||
      changeInfo.discarded === true ||
      typeof changeInfo.url === "string";
    if (!isNavOrDiscard) return;

    if (active.targetTabId === null) {
      this.cancelActiveFill("Target tab navigated before credential delivery.", "TARGET_CHANGED");
      return;
    }
    if (active.targetTabId !== tabId) return;

    if (changeInfo.status === "loading" || changeInfo.discarded === true) {
      this.cancelActiveFill("Target tab navigated before credential delivery.", "TARGET_CHANGED");
      return;
    }

    if (typeof changeInfo.url === "string" && active.origin !== null && isWasmReady()) {
      const parsed = extractCanonicalOrigin(changeInfo.url, {
        allowDevLocalhost: active.allowDevLocalhost,
      });
      if (!parsed.ok || parsed.origin !== active.origin) {
        this.cancelActiveFill("Tab navigated to a different origin before delivery.", "TARGET_CHANGED");
      }
    }
  }

  private createActiveFill(params: {
    targetTabId: number | null;
    targetWindowId: number | undefined;
    targetFrameId: number;
    targetDocumentId: string | undefined;
  }): ActiveFillRequest {
    let resolveCancel!: () => void;
    const cancelPromise = new Promise<void>((resolve) => {
      resolveCancel = resolve;
    });
    const startedAtMs = this.now();
    const deadlineMs = startedAtMs + this.fillTimeoutMs;
    const req: ActiveFillRequest = {
      reqId: this.nextReqId++,
      phase: "preflight",
      targetTabId: params.targetTabId,
      isHttpCandidate: false,
      targetWindowId: params.targetWindowId,
      targetFrameId: params.targetFrameId,
      targetDocumentId: params.targetDocumentId,
      requestToken: undefined,
      earlyCancelledTokens: new Set<string>(),
      injectAcknowledged: false,
      origin: null,
      allowDevLocalhost: false,
      startedAtMs,
      deadlineMs,
      cancelled: false,
      cancelCode: null,
      cancelReason: null,
      deadlineTimer: null,
      cancelPromise,
      resolveCancel,
    };
    if (this.enableWallClockTimer) {
      req.deadlineTimer = scheduleDeadline(() => {
        if (this.activeFill === req && (req.phase === "preflight" || req.phase === "requested")) {
          this.cancelActiveFill("Fill request timed out.", "EXPIRED");
        }
      }, deadlineMs);
    }
    return req;
  }

  private isRequestStillActive(req: ActiveFillRequest): boolean {
    return this.activeFill === req && !req.cancelled;
  }

  private cancelledResponse(req: ActiveFillRequest): BackgroundResponse<{ filledFields: number; origin: string }> {
    return {
      ok: false,
      errorCode: req.cancelCode ?? "CANCELLED",
      error: req.cancelReason ?? "Fill request was cancelled.",
    };
  }

  private async localhostEnabled(url: string | undefined, preflight?: ActiveFillRequest): Promise<boolean> {
    if (!url || !/^http:/i.test(url.trim())) return false;
    const native = await this.forwardNativeCommand<StatusData>({ cmd: "status" });
    const enabled = native.ok && native.data?.allow_dev_localhost === true;
    if (!enabled) {
      this.cancelLocalhostFill(preflight);
      this.deps.onLocalhostDenied?.();
    }
    return enabled;
  }

  public async handleMessage(
    message: BackgroundRequest,
    sender: MessageSenderInfo,
    knownLocalhostStatus?: boolean
  ): Promise<BackgroundResponse> {
    return dispatchWithVerifiedSender<BackgroundRequest, Promise<BackgroundResponse>>({
      message,
      sender,
      expectedExtensionId: this.deps.extensionId,
      policyMap: BACKGROUND_COMMAND_POLICY,
      onUnknown: async () => ({
        ok: false,
        errorCode: "UNKNOWN_MESSAGE",
        error: "Unsupported message type.",
      }),
      onForbidden: async (req, policy) => ({
        ok: false,
        errorCode: "FORBIDDEN_SENDER",
        error:
          req.type === "LOCALPASS_ADMIT_LOCALHOST"
            ? "Localhost admission requires a content sender."
            : req.type === "LOCALPASS_CANCEL_FILL"
              ? "Cancel request requires an extension popup or tab sender."
              : policy === "content"
                ? "Fill request restricted to a content script."
                : "Command restricted to extension popup.",
      }),
      onPopup: (req, verifiedPopup) => this.dispatchVerifiedPopupCommand(req, verifiedPopup),
      onContent: (req, verifiedContent) =>
        this.dispatchVerifiedContentCommand(req, verifiedContent, knownLocalhostStatus),
    });
  }

  private async dispatchVerifiedContentCommand(
    message: BackgroundRequest,
    sender: VerifiedContentSender,
    knownLocalhostStatus?: boolean
  ): Promise<BackgroundResponse> {
    switch (message.type) {
      case "LOCALPASS_ADMIT_LOCALHOST":
        return this.admitVerifiedLocalhostContent(sender, knownLocalhostStatus);

      case "LOCALPASS_CANCEL_FILL": {
        const active = this.activeFill;
        if (!active) {
          return { ok: true, data: { cancelled: false } };
        }
        if (active.targetTabId !== sender.tab.id || active.targetFrameId !== sender.frameId) {
          return {
            ok: false,
            errorCode: "FORBIDDEN_SENDER",
            error: "Cannot cancel another frame's fill request.",
          };
        }
        if (typeof message.requestToken === "string" && message.requestToken.length > 0) {
          if (active.requestToken === undefined) {
            if (active.phase === "preflight" && message.requestToken.length <= MAX_REQUEST_TOKEN_LEN) {
              active.earlyCancelledTokens.add(message.requestToken);
            }
            return { ok: true, data: { cancelled: false } };
          }
          if (active.requestToken !== message.requestToken) {
            return { ok: true, data: { cancelled: false } };
          }
        }
        const cancelled = this.cancelActiveFill("Fill request cancelled by page.", "CANCELLED");
        return { ok: true, data: { cancelled } };
      }

      case "LOCALPASS_REQUEST_FILL":
        return this.handleContentFillRequest(
          sender,
          message.action ?? "login",
          message.phoneId,
          message.requestToken
        );

      default:
        return {
          ok: false,
          errorCode: "FORBIDDEN_SENDER",
          error: "Command restricted to extension popup.",
        };
    }
  }

  private async dispatchVerifiedPopupCommand(
    message: BackgroundRequest,
    verifiedPopup: VerifiedPopupSender
  ): Promise<BackgroundResponse> {
    switch (message.type) {
      case "LOCALPASS_CANCEL_FILL": {
        const cancelled = this.cancelActiveFill("Fill request cancelled.", "CANCELLED");
        return { ok: true, data: { cancelled } };
      }

      case "LOCALPASS_GET_PREFERENCES":
      case "LOCALPASS_SET_PREFERENCES": {
        if (message.type === "LOCALPASS_SET_PREFERENCES" && !message.allowDevLocalhost) this.cancelLocalhostFill();
        const command: NativeCommand = message.type === "LOCALPASS_GET_PREFERENCES"
          ? { cmd: "status" }
          : { cmd: "set_preferences", allow_dev_localhost: message.allowDevLocalhost === true };
        const response = await this.forwardNativeCommand<Pick<StatusData, "allow_dev_localhost">>(command);
        if (!response.ok) return response;
        const data: ExtensionPreferences = { allowDevLocalhost: response.data?.allow_dev_localhost === true };
        return { ok: true, data };
      }

      case "LOCALPASS_GET_ACTIVE_TAB_INFO":
        return this.getActiveTabInfo(verifiedPopup);

      case "LOCALPASS_GET_STATUS":
        return this.forwardNativeCommand<StatusData>({ cmd: "status" });

      case "LOCALPASS_START_PAIR": {
        const result = await this.forwardNativeCommand<StartPairData>({
          cmd: "start_pair",
          ...(message.pcName ? { pc_name: message.pcName } : {}),
        });
        if (!result.ok || !result.data) return result;
        const { qr_svg, expires_at, listen_addr, session_id } = result.data;
        return { ok: true, data: { qr_svg, expires_at, listen_addr, session_id } };
      }

      case "LOCALPASS_WAIT_PAIR":
        return this.forwardNativeCommand<WaitPairData>({ cmd: "wait_pair" });

      case "LOCALPASS_GET_PAIR_STATUS":
        return this.forwardNativeCommand<WaitPairData>({ cmd: "get_pair_status" });

      case "LOCALPASS_CONFIRM_PAIR":
        return this.forwardNativeCommand<WaitPairData>({
          cmd: "confirm_pair", session_id: message.sessionId, confirmed: message.confirmed,
        });

      case "LOCALPASS_LIST_DEVICES":
        return this.forwardNativeCommand<ListDevicesData>({
          cmd: "list_devices",
        });

      case "LOCALPASS_REMOVE_DEVICE":
        return this.forwardNativeCommand<RemoveDeviceData>({
          cmd: "remove_device",
          phone_id: message.phoneId,
        });

      case "LOCALPASS_FILL_ACTIVE_TAB":
        return this.handlePopupFillRequest(
          verifiedPopup,
          message.action ?? "login",
          message.phoneId
        );

      default:
        return {
          ok: false,
          errorCode: "FORBIDDEN_SENDER",
          error: "Fill request restricted to a content script.",
        };
    }
  }

  private async getActiveTabInfo(
    _verifiedPopup: VerifiedPopupSender
  ): Promise<BackgroundResponse<ActiveTabOriginInfo>> {
    const tab = await this.deps.queryActiveTab();
    if (!tab || typeof tab.id !== "number") {
      return {
        ok: false,
        errorCode: "NO_ACTIVE_TAB",
        error: "No active browser tab found.",
      };
    }

    const parsed = extractCanonicalOrigin(tab.url, {
      allowDevLocalhost: await this.localhostEnabled(tab.url),
    });

    if (!parsed.ok) {
      return {
        ok: true,
        data: {
          tabId: tab.id,
          ok: false,
          origin: null,
          idnWarning: false,
          isDevLocalhost: false,
          error: parsed.error,
          errorCode: parsed.errorCode,
        },
      };
    }

    return {
      ok: true,
      data: {
        tabId: tab.id,
        ok: true,
        origin: parsed.origin,
        idnWarning: parsed.idnWarning,
        isDevLocalhost: parsed.isDevLocalhost,
        error: null,
        errorCode: null,
      },
    };
  }

  private async forwardNativeCommand<T>(
    cmd: NativeCommand
  ): Promise<BackgroundResponse<T>> {
    try {
      const res = await this.deps.sendNativeMessage<T>(NATIVE_HOST_NAME, cmd);
      if (!res || typeof res !== "object") {
        return {
          ok: false,
          errorCode: "NATIVE_INVALID_RESPONSE",
          error: "Invalid response from native helper.",
        };
      }
      if (!res.ok) {
        return {
          ok: false,
          errorCode: "NATIVE_ERROR",
          error: res.error ?? "Native helper returned an error.",
        };
      }
      return {
        ok: true,
        data: (res.data ?? undefined) as T,
      };
    } catch (err) {
      return {
        ok: false,
        errorCode: "NATIVE_DISCONNECTED",
        error:
          err instanceof Error
            ? err.message
            : "Failed to connect to LocalPass native helper.",
      };
    }
  }

  private async handleContentFillRequest(
    sender: VerifiedContentSender,
    action: FillAction,
    phoneId?: string,
    requestToken?: string
  ): Promise<BackgroundResponse<{ filledFields: number; origin: string }>> {
    if (this.activeFill !== null) {
      return {
        ok: false,
        errorCode: "FILL_IN_PROGRESS",
        error: "Another autofill request is already in progress.",
      };
    }

    if (
      requestToken !== undefined &&
      (typeof requestToken !== "string" ||
        requestToken.length === 0 ||
        requestToken.length > MAX_REQUEST_TOKEN_LEN)
    ) {
      return {
        ok: false,
        errorCode: "INVALID_REQUEST",
        error: "Invalid fill request token.",
      };
    }

    const tabId = sender.tab?.id;
    const topLevelUrl = sender.tab?.url;
    if (typeof tabId !== "number" || typeof topLevelUrl !== "string") {
      return {
        ok: false,
        errorCode: "INVALID_SENDER",
        error: "Fill request must originate from a valid browser tab.",
      };
    }

    if (sender.tab?.active === false) {
      return {
        ok: false,
        errorCode: "TAB_INACTIVE",
        error: "Fill request must originate from an active tab.",
      };
    }

    const targetFrameId = typeof sender.frameId === "number" ? sender.frameId : 0;
    const req = this.createActiveFill({
      targetTabId: tabId,
      targetWindowId: sender.tab?.windowId,
      targetFrameId,
      targetDocumentId: sender.documentId,
    });
    req.requestToken = requestToken;
    req.isHttpCandidate = /^http:/i.test(topLevelUrl.trim()) ||
      /^http:/i.test((sender.origin || sender.url || "").trim());
    this.activeFill = req;

    try {
      const allowLocalhost = await this.localhostEnabled(topLevelUrl, req);
      if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);

      // Derive frame origin strictly from trusted browser sender metadata (never message payload).
      const trustedFrameUrlOrOrigin =
        typeof sender.origin === "string" && sender.origin.length > 0
          ? sender.origin
          : sender.url;

      const frameCheck = validateFrameOrigin({
        frameUrlOrOrigin: trustedFrameUrlOrOrigin,
        topLevelUrlOrOrigin: topLevelUrl,
        allowDevLocalhost: allowLocalhost,
      });

      if (!frameCheck.ok) {
        const crossOrigin = frameCheck.errorCode === "ORIGIN_MISMATCH" ||
          sanitizeOriginTag(trustedFrameUrlOrOrigin) !== sanitizeOriginTag(topLevelUrl);
        this.deps.onTransition?.({
          kind: "bg_fill_preflight_rejected",
          originTag: sanitizeOriginTag(trustedFrameUrlOrOrigin),
          topOriginTag: sanitizeOriginTag(topLevelUrl),
          crossOrigin,
          errorCode: frameCheck.errorCode,
        });
        return {
          ok: false,
          errorCode: frameCheck.errorCode,
          error: frameCheck.error,
        };
      }

      req.allowDevLocalhost = allowLocalhost;
      req.origin = frameCheck.origin;

      if (req.targetWindowId !== undefined && this.deps.getWindow) {
        const browserWin = await this.deps.getWindow(req.targetWindowId);
        if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
        if (!browserWin || browserWin.focused === false) {
          return {
            ok: false,
            errorCode: "WINDOW_UNFOCUSED",
            error: "Browser focus is not on the target tab.",
          };
        }
      }

      if (req.targetDocumentId === undefined && this.deps.getFrame) {
        const frame = await this.deps.getFrame(tabId, targetFrameId);
        if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
        if (frame === null) {
          return {
            ok: false,
            errorCode: "FRAME_CHANGED",
            error: "Target frame is no longer available.",
          };
        }
        if (frame !== undefined) {
          if (frame.url !== undefined) {
            const liveFrameCheck = validateFrameOrigin({
              frameUrlOrOrigin: frame.url,
              topLevelUrlOrOrigin: topLevelUrl,
              allowDevLocalhost: allowLocalhost,
            });
            if (!liveFrameCheck.ok || liveFrameCheck.origin !== frameCheck.origin) {
              this.deps.onTransition?.({
                kind: "bg_fill_preflight_rejected",
                originTag: sanitizeOriginTag(frame.url),
                topOriginTag: sanitizeOriginTag(topLevelUrl),
                crossOrigin: true,
                errorCode: "ORIGIN_MISMATCH",
              });
              return {
                ok: false,
                errorCode: "ORIGIN_MISMATCH",
                error: "Target frame origin changed before fill request started.",
              };
            }
          }
          req.targetDocumentId = frame.documentId;
        }
      }

      return await this.executeFill(req, {
        targetTabId: tabId,
        targetFrameId,
        origin: frameCheck.origin,
        topLevelOrigin: frameCheck.topLevelOrigin,
        action,
        phoneId,
        requestToken,
      });
    } finally {
      req.deadlineTimer?.cancel();
      req.deadlineTimer = null;
      if (this.activeFill === req) {
        this.activeFill = null;
      }
    }
  }

  private async handlePopupFillRequest(
    _verifiedPopup: VerifiedPopupSender,
    action: FillAction,
    phoneId?: string
  ): Promise<BackgroundResponse<{ filledFields: number; origin: string }>> {
    if (action !== "login" && action !== "totp") {
      return {
        ok: false,
        errorCode: "INVALID_REQUEST",
        error: "Invalid fill action.",
      };
    }

    if (this.activeFill !== null) {
      return {
        ok: false,
        errorCode: "FILL_IN_PROGRESS",
        error: "Another autofill request is already in progress.",
      };
    }

    const req = this.createActiveFill({
      targetTabId: null,
      targetWindowId: undefined,
      targetFrameId: 0,
      targetDocumentId: undefined,
    });
    this.activeFill = req;
    let boundPopupToken: string | null = null;

    try {
      const tab = await this.deps.queryActiveTab();
      if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
      if (!tab || typeof tab.id !== "number" || typeof tab.url !== "string") {
        return {
          ok: false,
          errorCode: "NO_ACTIVE_TAB",
          error: "No active tab URL available to fill.",
        };
      }
      if (tab.active === false) {
        return {
          ok: false,
          errorCode: "TAB_INACTIVE",
          error: "Target tab is not active.",
        };
      }

      // Bind tab and browser-container IDs immediately so unrelated tab updates cannot cancel preflight.
      req.targetTabId = tab.id;
      req.targetWindowId = tab.windowId;
      req.isHttpCandidate = /^http:/i.test(tab.url.trim());

      const allowLocalhost = await this.localhostEnabled(tab.url, req);
      if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);

      const originCheck = extractCanonicalOrigin(tab.url, {
        allowDevLocalhost: allowLocalhost,
      });
      if (!originCheck.ok) {
        const tag = sanitizeOriginTag(tab.url);
        this.deps.onTransition?.({
          kind: "bg_fill_preflight_rejected",
          originTag: tag,
          topOriginTag: tag,
          crossOrigin: false,
          errorCode: originCheck.errorCode,
        });
        return {
          ok: false,
          errorCode: originCheck.errorCode,
          error: originCheck.error,
        };
      }

      req.allowDevLocalhost = allowLocalhost;
      req.origin = originCheck.origin;

      if (tab.windowId !== undefined && this.deps.getWindow) {
        const browserWin = await this.deps.getWindow(tab.windowId);
        if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
        if (!browserWin || browserWin.focused === false) {
          return {
            ok: false,
            errorCode: "WINDOW_UNFOCUSED",
            error: "Browser focus is not on the target tab.",
          };
        }
      }

      if (this.deps.getFrame) {
        const frame = await this.deps.getFrame(tab.id, 0);
        if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
        if (frame === null) {
          return {
            ok: false,
            errorCode: "FRAME_CHANGED",
            error: "Target frame is no longer available.",
          };
        }
        if (frame !== undefined) {
          if (frame.url !== undefined) {
            const frameOriginCheck = extractCanonicalOrigin(frame.url, {
              allowDevLocalhost: allowLocalhost,
            });
            if (!frameOriginCheck.ok || frameOriginCheck.origin !== originCheck.origin) {
              return {
                ok: false,
                errorCode: "ORIGIN_MISMATCH",
                error: "Top-level frame origin changed before fill request started.",
              };
            }
          }
          req.targetDocumentId = frame.documentId;
        }
      }

      const frameTargetOpts = {
        frameId: 0,
        ...(req.targetDocumentId ? { documentId: req.targetDocumentId } : {}),
      };

      if (originCheck.origin.startsWith("http://") && this.deps.checkTabReceiver) {
        let available = false;
        try {
          available = await this.deps.checkTabReceiver(tab.id, frameTargetOpts);
        } catch {
          available = false;
        }
        if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
        if (!available) {
          return {
            ok: false,
            errorCode: "NO_RECEIVER",
            error: "Reload the localhost page and retry.",
          };
        }
      }

      let prepAck: PrepareFillTargetAck | undefined;
      try {
        prepAck = await this.deps.prepareFillTarget(
          tab.id,
          {
            type: "LOCALPASS_PREPARE_FILL_TARGET",
            action,
            expectedOrigin: originCheck.origin,
          },
          frameTargetOpts
        );
      } catch (err) {
        if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
        return {
          ok: false,
          errorCode: "NO_RECEIVER",
          error:
            err instanceof Error
              ? err.message
              : "Could not reach target frame to bind fill target.",
        };
      }

      const prepToken =
        prepAck &&
        prepAck.ok &&
        typeof prepAck.requestToken === "string" &&
        prepAck.requestToken.length > 0 &&
        prepAck.requestToken.length <= MAX_REQUEST_TOKEN_LEN
          ? prepAck.requestToken
          : null;

      if (prepToken !== null) {
        boundPopupToken = prepToken;
        req.requestToken = prepToken;
      }

      if (!this.isRequestStillActive(req)) {
        return this.cancelledResponse(req);
      }

      if (!prepAck || !prepAck.ok || prepToken === null) {
        const code = prepAck?.errorCode || (prepAck?.ok ? "INVALID_REQUEST" : "NO_TARGET_FIELD");
        return {
          ok: false,
          errorCode: code,
          error:
            prepAck?.error ??
            (action === "totp"
              ? "No fillable OTP input found on this page."
              : "No fillable password input found on this page."),
        };
      }

      if (req.earlyCancelledTokens.has(prepToken)) {
        this.cancelActiveFill("Fill request cancelled by page.", "CANCELLED");
        return this.cancelledResponse(req);
      }

      return await this.executeFill(req, {
        targetTabId: tab.id,
        targetFrameId: 0,
        origin: originCheck.origin,
        topLevelOrigin: originCheck.origin,
        action,
        phoneId,
        requestToken: prepToken,
        localhostReceiverVerified: true,
      });
    } finally {
      req.deadlineTimer?.cancel();
      req.deadlineTimer = null;
      if (this.activeFill === req) {
        this.activeFill = null;
      }
      if (boundPopupToken !== null && !req.injectAcknowledged && req.targetTabId !== null) {
        void this.deps
          .releaseFillTarget(
            req.targetTabId,
            { type: "LOCALPASS_RELEASE_FILL_TARGET", requestToken: boundPopupToken },
            {
              frameId: req.targetFrameId,
              ...(req.targetDocumentId ? { documentId: req.targetDocumentId } : {}),
            }
          )
          .catch(() => undefined);
      }
    }
  }

  private async executeFill(
    req: ActiveFillRequest,
    params: {
      targetTabId: number;
      targetFrameId: number;
      origin: string;
      topLevelOrigin: string;
      action: FillAction;
      phoneId?: string;
      requestToken?: string;
      localhostReceiverVerified?: boolean;
    }
  ): Promise<BackgroundResponse<{ filledFields: number; origin: string }>> {
    if (!params.localhostReceiverVerified && params.origin.startsWith("http://") && this.deps.checkTabReceiver) {
      let available = false;
      try {
        available = await this.deps.checkTabReceiver(params.targetTabId, {
          frameId: params.targetFrameId,
          ...(req.targetDocumentId ? { documentId: req.targetDocumentId } : {}),
        });
      } catch { available = false; }
      if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
      if (!available) return { ok: false, errorCode: "NO_RECEIVER", error: "Reload the localhost page and retry." };
    }
    req.phase = "requested";
    this.deps.onTransition?.({
      kind: "bg_fill_started",
      reqId: req.reqId,
      originTag: sanitizeOriginTag(params.origin),
      topOriginTag: sanitizeOriginTag(params.topLevelOrigin),
      action: params.action,
    });

    const nativePromise = this.deps.sendNativeMessage<FillData>(NATIVE_HOST_NAME, {
      cmd: "fill",
      origin: params.origin,
      top_level_origin: params.topLevelOrigin,
      action: params.action,
      ...(params.phoneId ? { phone_id: params.phoneId } : {}),
    });

    const raceResult = await Promise.race([
      nativePromise.then(
        (res) => ({ kind: "native" as const, res }),
        (err: unknown) => ({ kind: "error" as const, err })
      ),
      req.cancelPromise.then(() => ({ kind: "cancelled" as const })),
    ]);

    if (raceResult.kind === "cancelled" || !this.isRequestStillActive(req)) {
      void nativePromise.then(
        (late) => {
          if (late?.data) {
            late.data.secret = "";
            late.data.username = "";
          }
          this.deps.onTransition?.({
            kind: "bg_fill_late_response_discarded",
            reqId: req.reqId,
          });
        },
        () => undefined
      );
      return this.cancelledResponse(req);
    }

    if (raceResult.kind === "error") {
      this.deps.onTransition?.({
        kind: "bg_fill_response_received",
        reqId: req.reqId,
        status: "ERROR",
        accepted: false,
        errorCode: "NATIVE_DISCONNECTED",
      });
      return {
        ok: false,
        errorCode: "NATIVE_DISCONNECTED",
        error:
          raceResult.err instanceof Error
            ? raceResult.err.message
            : "Failed to communicate with native helper.",
      };
    }

    const nativeRes = raceResult.res;
    if (!nativeRes || typeof nativeRes !== "object") {
      this.deps.onTransition?.({
        kind: "bg_fill_response_received",
        reqId: req.reqId,
        status: "ERROR",
        accepted: false,
        errorCode: "NATIVE_INVALID_RESPONSE",
      });
      return {
        ok: false,
        errorCode: "NATIVE_INVALID_RESPONSE",
        error: "Invalid fill response from native helper.",
      };
    }

    const fillData = nativeRes.data;
    let secret = typeof fillData?.secret === "string" ? fillData.secret : "";
    let username = typeof fillData?.username === "string" ? fillData.username : "";

    try {
      if (!this.isRequestStillActive(req)) {
        this.deps.onTransition?.({
          kind: "bg_fill_late_response_discarded",
          reqId: req.reqId,
        });
        return this.cancelledResponse(req);
      }

      const responseNow = this.now();
      if (responseNow < req.startedAtMs || responseNow >= req.deadlineMs) {
        this.deps.onTransition?.({
          kind: "bg_fill_response_received",
          reqId: req.reqId,
          status: "EXPIRED",
          accepted: false,
          errorCode: "EXPIRED",
        });
        return {
          ok: false,
          errorCode: "EXPIRED",
          error: "Fill request timed out before response arrived.",
        };
      }

      // Cancel request deadline timer once response is accepted; max_use_ttl_ms governs delivery.
      req.phase = "received";
      req.deadlineTimer?.cancel();
      req.deadlineTimer = null;

      if (!nativeRes.ok || !fillData) {
        const code = fillData?.status ?? "NATIVE_ERROR";
        this.deps.onTransition?.({
          kind: "bg_fill_response_received",
          reqId: req.reqId,
          status: code,
          accepted: false,
          errorCode: code,
        });
        return {
          ok: false,
          errorCode: code,
          error: nativeRes.error ?? "Fill request failed.",
        };
      }

      if (fillData.status !== "APPROVED") {
        this.deps.onTransition?.({
          kind: "bg_fill_response_received",
          reqId: req.reqId,
          status: fillData.status,
          accepted: false,
          errorCode: fillData.status,
        });
        return {
          ok: false,
          errorCode: fillData.status,
          error: nativeRes.error ?? `Phone declined fill (${fillData.status}).`,
        };
      }

      if (fillData.origin !== params.origin) {
        this.deps.onTransition?.({
          kind: "bg_fill_target_aborted",
          reqId: req.reqId,
          reason: "origin",
          errorCode: "ORIGIN_MISMATCH",
          originTag: sanitizeOriginTag(fillData.origin),
        });
        return {
          ok: false,
          errorCode: "ORIGIN_MISMATCH",
          error: "Returned credential origin does not match target origin.",
        };
      }

      if (
        typeof fillData.max_use_ttl_ms !== "number" ||
        !getWasmBindings().validate_fill_ttl_ms(fillData.max_use_ttl_ms)
      ) {
        this.deps.onTransition?.({
          kind: "bg_fill_target_aborted",
          reqId: req.reqId,
          reason: "ttl",
          errorCode: "INVALID_TTL",
        });
        return {
          ok: false,
          errorCode: "INVALID_TTL",
          error: `Native helper returned invalid max_use_ttl_ms (must be 1..${MAX_USE_TTL_MS}).`,
        };
      }

      if (!secret) {
        this.deps.onTransition?.({
          kind: "bg_fill_response_received",
          reqId: req.reqId,
          status: "EMPTY_SECRET",
          accepted: false,
          errorCode: "EMPTY_SECRET",
        });
        return {
          ok: false,
          errorCode: "EMPTY_SECRET",
          error: "Approved fill response contained an empty secret.",
        };
      }

      let issuedAtMs: number;
      if (fillData.received_at_ms !== undefined) {
        if (
          typeof fillData.received_at_ms !== "number" ||
          !Number.isSafeInteger(fillData.received_at_ms) ||
          fillData.received_at_ms <= 0
        ) {
          this.deps.onTransition?.({
            kind: "bg_fill_target_aborted",
            reqId: req.reqId,
            reason: "ttl",
            errorCode: "INVALID_TTL",
          });
          return {
            ok: false,
            errorCode: "INVALID_TTL",
            error: "Native helper returned invalid received_at_ms.",
          };
        }
        if (fillData.received_at_ms <= responseNow) {
          if (responseNow - fillData.received_at_ms > fillData.max_use_ttl_ms) {
            this.deps.onTransition?.({
              kind: "bg_fill_target_aborted",
              reqId: req.reqId,
              reason: "ttl",
              errorCode: "EXPIRED",
            });
            return {
              ok: false,
              errorCode: "EXPIRED",
              error: "Credential max_use_ttl_ms elapsed after helper receipt.",
            };
          }
          issuedAtMs = fillData.received_at_ms;
        } else {
          const leadMs = fillData.received_at_ms - responseNow;
          if (leadMs > MAX_IPC_CLOCK_SKEW_MS) {
            this.deps.onTransition?.({
              kind: "bg_fill_target_aborted",
              reqId: req.reqId,
              reason: "ttl",
              errorCode: "EXPIRED",
            });
            return {
              ok: false,
              errorCode: "EXPIRED",
              error: "Clock rollback detected between helper receipt and extension.",
            };
          }
          issuedAtMs = responseNow;
        }
      } else {
        issuedAtMs = responseNow;
      }

      this.deps.onTransition?.({
        kind: "bg_fill_response_received",
        reqId: req.reqId,
        status: "APPROVED",
        accepted: true,
      });

      // Re-check current tab, focus, and frame right before delivering secret to target.
      const currentTab = await this.deps.getTab(params.targetTabId);
      if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
      if (!currentTab || typeof currentTab.url !== "string") {
        this.deps.onTransition?.({
          kind: "bg_fill_target_aborted",
          reqId: req.reqId,
          reason: "tab",
          errorCode: "TAB_CLOSED",
        });
        return {
          ok: false,
          errorCode: "TAB_CLOSED",
          error: "Target tab is no longer available.",
        };
      }
      if (currentTab.active === false) {
        this.deps.onTransition?.({
          kind: "bg_fill_target_aborted",
          reqId: req.reqId,
          reason: "tab",
          errorCode: "TAB_INACTIVE",
        });
        return {
          ok: false,
          errorCode: "TAB_INACTIVE",
          error: "Target tab became inactive before credential delivery.",
        };
      }
      if (
        req.targetWindowId !== undefined &&
        currentTab.windowId !== undefined &&
        currentTab.windowId !== req.targetWindowId
      ) {
        this.deps.onTransition?.({
          kind: "bg_fill_target_aborted",
          reqId: req.reqId,
          reason: "window",
          errorCode: "TARGET_CHANGED",
        });
        return {
          ok: false,
          errorCode: "TARGET_CHANGED",
          error: "Target tab moved to another browser container before delivery.",
        };
      }

      const allowLocalhost = await this.localhostEnabled(currentTab.url);
      if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
      const currentOriginCheck = extractCanonicalOrigin(currentTab.url, {
        allowDevLocalhost: allowLocalhost,
      });
      if (!currentOriginCheck.ok || currentOriginCheck.origin !== params.origin) {
        this.deps.onTransition?.({
          kind: "bg_fill_target_aborted",
          reqId: req.reqId,
          reason: "origin",
          errorCode: "ORIGIN_MISMATCH",
          originTag: sanitizeOriginTag(currentTab.url),
        });
        return {
          ok: false,
          errorCode: "ORIGIN_MISMATCH",
          error: "Tab navigated to a different origin before credential delivery.",
        };
      }

      const targetWinId = currentTab.windowId ?? req.targetWindowId;
      if (this.deps.getWindow && targetWinId !== undefined) {
        const currentWin = await this.deps.getWindow(targetWinId);
        if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
        if (!currentWin || currentWin.focused === false) {
          this.deps.onTransition?.({
            kind: "bg_fill_target_aborted",
            reqId: req.reqId,
            reason: "window",
            errorCode: "WINDOW_UNFOCUSED",
          });
          return {
            ok: false,
            errorCode: "WINDOW_UNFOCUSED",
            error: "Browser focus changed before credential delivery.",
          };
        }
      }

      if (this.deps.getFrame) {
        const currentFrame = await this.deps.getFrame(params.targetTabId, params.targetFrameId);
        if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
        if (currentFrame === null) {
          this.deps.onTransition?.({
            kind: "bg_fill_target_aborted",
            reqId: req.reqId,
            reason: "frame",
            errorCode: "FRAME_CHANGED",
          });
          return {
            ok: false,
            errorCode: "FRAME_CHANGED",
            error: "Target frame was removed before credential delivery.",
          };
        }
        if (currentFrame !== undefined) {
          if (
            req.targetDocumentId &&
            currentFrame.documentId &&
            currentFrame.documentId !== req.targetDocumentId
          ) {
            this.deps.onTransition?.({
              kind: "bg_fill_target_aborted",
              reqId: req.reqId,
              reason: "frame",
              errorCode: "FRAME_CHANGED",
            });
            return {
              ok: false,
              errorCode: "FRAME_CHANGED",
              error: "Target frame navigated before credential delivery.",
            };
          }
          if (currentFrame.url !== undefined) {
            const currentFrameCheck = validateFrameOrigin({
              frameUrlOrOrigin: currentFrame.url,
              topLevelUrlOrOrigin: currentTab.url,
              allowDevLocalhost: allowLocalhost,
            });
            if (!currentFrameCheck.ok || currentFrameCheck.origin !== params.origin) {
              this.deps.onTransition?.({
                kind: "bg_fill_target_aborted",
                reqId: req.reqId,
                reason: "origin",
                errorCode: "ORIGIN_MISMATCH",
                originTag: sanitizeOriginTag(currentFrame.url),
              });
              return {
                ok: false,
                errorCode: "ORIGIN_MISMATCH",
                error: "Target frame origin changed before credential delivery.",
              };
            }
          }
        }
      }

      const preDeliverNow = this.now();
      if (!this.isRequestStillActive(req)) return this.cancelledResponse(req);
      if (
        preDeliverNow < responseNow ||
        preDeliverNow < issuedAtMs ||
        preDeliverNow - issuedAtMs > fillData.max_use_ttl_ms
      ) {
        this.deps.onTransition?.({
          kind: "bg_fill_target_aborted",
          reqId: req.reqId,
          reason: "ttl",
          errorCode: "EXPIRED",
        });
        return {
          ok: false,
          errorCode: "EXPIRED",
          error: "Credential max_use_ttl_ms elapsed before delivery.",
        };
      }

      const injectMsg: InjectCredentialsMessage = {
        type: "LOCALPASS_INJECT_CREDENTIALS",
        action: params.action,
        username,
        secret,
        maxUseTtlMs: fillData.max_use_ttl_ms,
        issuedAtMs,
        expectedOrigin: params.origin,
        ...(params.requestToken ? { requestToken: params.requestToken } : {}),
      };

      try {
        const ack = await this.deps.sendTabMessage(
          params.targetTabId,
          injectMsg,
          {
            frameId: params.targetFrameId,
            ...(req.targetDocumentId ? { documentId: req.targetDocumentId } : {}),
          }
        );
        if (ack !== undefined) {
          req.injectAcknowledged = true;
        }
        if (!ack || !ack.ok) {
          this.deps.onTransition?.({
            kind: "bg_fill_inject_failed",
            reqId: req.reqId,
            errorCode: "INJECT_FAILED",
          });
          return {
            ok: false,
            errorCode: "INJECT_FAILED",
            error: ack?.error ?? "No fillable password form found on page.",
          };
        }
        this.deps.onTransition?.({
          kind: "bg_fill_delivered",
          reqId: req.reqId,
          filledFields: ack.filledFields,
        });
        return {
          ok: true,
          data: {
            filledFields: ack.filledFields,
            origin: params.origin,
          },
        };
      } catch (err) {
        const code = req.targetDocumentId ? "FRAME_CHANGED" : "INJECT_FAILED";
        this.deps.onTransition?.({
          kind: "bg_fill_inject_failed",
          reqId: req.reqId,
          errorCode: code,
        });
        return {
          ok: false,
          errorCode: code,
          error:
            err instanceof Error
              ? err.message
              : "Failed to deliver credential to target frame.",
        };
      } finally {
        injectMsg.secret = "";
        injectMsg.username = "";
      }
    } finally {
      // Clear secret references immediately after handoff/abort.
      secret = "";
      username = "";
      if (fillData) {
        fillData.secret = "";
        fillData.username = "";
      }
    }
  }
}
