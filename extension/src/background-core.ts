import {
  extractCanonicalOrigin,
  validateFrameOrigin,
} from "./shared/origin.js";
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
  type RemoveDeviceData,
  type StartPairData,
  type StatusData,
  type WaitPairData,
} from "./shared/protocol.js";

export interface TabInfo {
  id?: number;
  url?: string;
}

export interface MessageSenderInfo {
  id?: string;
  isPopupContext: boolean;
  tab?: TabInfo;
  frameId?: number;
  origin?: string;
  url?: string;
}

export interface BackgroundDeps {
  sendNativeMessage: <T = unknown>(
    hostName: string,
    message: NativeCommand
  ) => Promise<NativeResponse<T>>;
  queryActiveTab: () => Promise<TabInfo | null>;
  getTab: (tabId: number) => Promise<TabInfo | null>;
  sendTabMessage: (
    tabId: number,
    message: InjectCredentialsMessage,
    options: { frameId: number }
  ) => Promise<InjectCredentialsAck | undefined>;
  now?: () => number;
}

export class BackgroundController {
  private readonly deps: BackgroundDeps;
  private readonly now: () => number;

  constructor(deps: BackgroundDeps) {
    this.deps = deps;
    this.now = deps.now ?? (() => Date.now());
  }

  private async localhostEnabled(url: string | undefined): Promise<boolean> {
    if (!url || !/^http:/i.test(url.trim())) return false;
    const native = await this.forwardNativeCommand<StatusData>({ cmd: "status" });
    return native.data?.allow_dev_localhost === true;
  }

  public async handleMessage(
    message: BackgroundRequest,
    sender: MessageSenderInfo
  ): Promise<BackgroundResponse> {
    if (message.type === "LOCALPASS_REQUEST_FILL" ? sender.tab?.id == null : sender.isPopupContext !== true) {
      return {
        ok: false,
        errorCode: "FORBIDDEN_SENDER",
        error: message.type === "LOCALPASS_REQUEST_FILL"
          ? "Fill request restricted to a content script."
          : "Command restricted to extension popup.",
      };
    }

    switch (message.type) {
      case "LOCALPASS_GET_PREFERENCES":
      case "LOCALPASS_SET_PREFERENCES": {
        const command: NativeCommand = message.type === "LOCALPASS_GET_PREFERENCES"
          ? { cmd: "status" }
          : { cmd: "set_preferences", allow_dev_localhost: message.allowDevLocalhost === true };
        const response = await this.forwardNativeCommand<Pick<StatusData, "allow_dev_localhost">>(command);
        if (!response.ok) return response;
        const data: ExtensionPreferences = { allowDevLocalhost: response.data?.allow_dev_localhost === true };
        return { ok: true, data };
      }

      case "LOCALPASS_GET_ACTIVE_TAB_INFO":
        return this.getActiveTabInfo();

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

      case "LOCALPASS_REQUEST_FILL":
        return this.handleContentFillRequest(
          sender,
          message.action ?? "login",
          message.phoneId
        );

      case "LOCALPASS_FILL_ACTIVE_TAB":
        return this.handlePopupFillRequest(
          message.action ?? "login",
          message.phoneId
        );

      default:
        return {
          ok: false,
          errorCode: "UNKNOWN_MESSAGE",
          error: "Unsupported message type.",
        };
    }
  }

  private async getActiveTabInfo(): Promise<BackgroundResponse<ActiveTabOriginInfo>> {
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
    sender: MessageSenderInfo,
    action: FillAction,
    phoneId?: string
  ): Promise<BackgroundResponse<{ filledFields: number; origin: string }>> {
    const tabId = sender.tab?.id;
    const topLevelUrl = sender.tab?.url;
    if (typeof tabId !== "number" || typeof topLevelUrl !== "string") {
      return {
        ok: false,
        errorCode: "INVALID_SENDER",
        error: "Fill request must originate from a valid browser tab.",
      };
    }

    // Derive frame origin strictly from trusted browser sender metadata (never message payload).
    const trustedFrameUrlOrOrigin =
      typeof sender.origin === "string" && sender.origin.length > 0
        ? sender.origin
        : sender.url;

    const frameCheck = validateFrameOrigin({
      frameUrlOrOrigin: trustedFrameUrlOrOrigin,
      topLevelUrlOrOrigin: topLevelUrl,
      allowDevLocalhost: await this.localhostEnabled(topLevelUrl),
    });

    if (!frameCheck.ok) {
      return {
        ok: false,
        errorCode: frameCheck.errorCode,
        error: frameCheck.error,
      };
    }

    const targetFrameId = typeof sender.frameId === "number" ? sender.frameId : 0;

    return this.executeFill({
      targetTabId: tabId,
      targetFrameId,
      origin: frameCheck.origin,
      topLevelOrigin: frameCheck.topLevelOrigin,
      action,
      phoneId,
    });
  }

  private async handlePopupFillRequest(
    action: FillAction,
    phoneId?: string
  ): Promise<BackgroundResponse<{ filledFields: number; origin: string }>> {
    const tab = await this.deps.queryActiveTab();
    if (!tab || typeof tab.id !== "number" || typeof tab.url !== "string") {
      return {
        ok: false,
        errorCode: "NO_ACTIVE_TAB",
        error: "No active tab URL available to fill.",
      };
    }

    const originCheck = extractCanonicalOrigin(tab.url, {
      allowDevLocalhost: await this.localhostEnabled(tab.url),
    });
    if (!originCheck.ok) {
      return {
        ok: false,
        errorCode: originCheck.errorCode,
        error: originCheck.error,
      };
    }

    return this.executeFill({
      targetTabId: tab.id,
      targetFrameId: 0,
      origin: originCheck.origin,
      topLevelOrigin: originCheck.origin,
      action,
      phoneId,
    });
  }

  private async executeFill(params: {
    targetTabId: number;
    targetFrameId: number;
    origin: string;
    topLevelOrigin: string;
    action: FillAction;
    phoneId?: string;
  }): Promise<BackgroundResponse<{ filledFields: number; origin: string }>> {
    let nativeRes: NativeResponse<FillData>;
    try {
      nativeRes = await this.deps.sendNativeMessage<FillData>(NATIVE_HOST_NAME, {
        cmd: "fill",
        origin: params.origin,
        top_level_origin: params.topLevelOrigin,
        action: params.action,
        ...(params.phoneId ? { phone_id: params.phoneId } : {}),
      });
    } catch (err) {
      return {
        ok: false,
        errorCode: "NATIVE_DISCONNECTED",
        error:
          err instanceof Error
            ? err.message
            : "Failed to communicate with native helper.",
      };
    }

    if (!nativeRes || typeof nativeRes !== "object") {
      return {
        ok: false,
        errorCode: "NATIVE_INVALID_RESPONSE",
        error: "Invalid fill response from native helper.",
      };
    }

    if (!nativeRes.ok || !nativeRes.data) {
      return {
        ok: false,
        errorCode: nativeRes.data?.status ?? "NATIVE_ERROR",
        error: nativeRes.error ?? "Fill request failed.",
      };
    }

    const fillData = nativeRes.data;
    let secret = typeof fillData.secret === "string" ? fillData.secret : "";
    let username = typeof fillData.username === "string" ? fillData.username : "";

    try {
      if (fillData.status !== "APPROVED") {
        return {
          ok: false,
          errorCode: fillData.status,
          error: nativeRes.error ?? `Phone declined fill (${fillData.status}).`,
        };
      }

      if (fillData.origin !== params.origin) {
        return {
          ok: false,
          errorCode: "ORIGIN_MISMATCH",
          error: "Returned credential origin does not match target origin.",
        };
      }

      if (
        typeof fillData.max_use_ttl_ms !== "number" ||
        !Number.isFinite(fillData.max_use_ttl_ms) ||
        fillData.max_use_ttl_ms <= 0 ||
        fillData.max_use_ttl_ms > MAX_USE_TTL_MS
      ) {
        return {
          ok: false,
          errorCode: "INVALID_TTL",
          error: `Native helper returned invalid max_use_ttl_ms (must be 1..${MAX_USE_TTL_MS}).`,
        };
      }

      if (!secret) {
        return {
          ok: false,
          errorCode: "EMPTY_SECRET",
          error: "Approved fill response contained an empty secret.",
        };
      }

      const issuedAtMs = this.now();

      // Re-check current tab URL right before delivering secret to target tabId/frameId.
      const currentTab = await this.deps.getTab(params.targetTabId);
      if (!currentTab || typeof currentTab.url !== "string") {
        return {
          ok: false,
          errorCode: "TAB_CLOSED",
          error: "Target tab is no longer available.",
        };
      }

      const currentOriginCheck = extractCanonicalOrigin(currentTab.url, {
        allowDevLocalhost: await this.localhostEnabled(currentTab.url),
      });
      if (!currentOriginCheck.ok || currentOriginCheck.origin !== params.origin) {
        return {
          ok: false,
          errorCode: "ORIGIN_MISMATCH",
          error: "Tab navigated to a different origin before credential delivery.",
        };
      }

      if (this.now() - issuedAtMs > fillData.max_use_ttl_ms) {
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
      };

      try {
        const ack = await this.deps.sendTabMessage(
          params.targetTabId,
          injectMsg,
          { frameId: params.targetFrameId }
        );
        if (!ack || !ack.ok) {
          return {
            ok: false,
            errorCode: "INJECT_FAILED",
            error: ack?.error ?? "No fillable password form found on page.",
          };
        }
        return {
          ok: true,
          data: {
            filledFields: ack.filledFields,
            origin: params.origin,
          },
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
