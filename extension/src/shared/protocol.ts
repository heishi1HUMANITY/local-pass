import type { FillAction } from "./generated/native-protocol.js";

export {
  MAX_USE_TTL_MS,
  NATIVE_HOST_NAME,
  type DeviceInfo,
  type FillAction,
  type FillData,
  type FillStatus,
  type ListDevicesData,
  type NativeCommand,
  type NativeResponse,
  type PairStage,
  type RemoveDeviceData,
  type SetPreferencesData,
  type StartPairData,
  type StatusData,
  type WaitPairData,
} from "./generated/native-protocol.js";

export interface ExtensionPreferences {
  allowDevLocalhost: boolean;
}

export interface ActiveTabOriginInfo {
  tabId: number;
  ok: boolean;
  origin: string | null;
  idnWarning: boolean;
  isDevLocalhost: boolean;
  error: string | null;
  errorCode: string | null;
}

/** Messages sent from content script or popup to the background service worker. */
export type BackgroundRequest =
  | { type: "LOCALPASS_REQUEST_FILL"; action?: FillAction; phoneId?: string; requestToken?: string }
  | { type: "LOCALPASS_CANCEL_FILL"; requestToken?: string }
  | { type: "LOCALPASS_ADMIT_LOCALHOST" }
  | { type: "LOCALPASS_FILL_ACTIVE_TAB"; action?: FillAction; phoneId?: string }
  | { type: "LOCALPASS_GET_STATUS" }
  | { type: "LOCALPASS_START_PAIR"; pcName?: string }
  | { type: "LOCALPASS_WAIT_PAIR" }
  | { type: "LOCALPASS_GET_PAIR_STATUS" }
  | { type: "LOCALPASS_CONFIRM_PAIR"; sessionId: string; confirmed: boolean }
  | { type: "LOCALPASS_LIST_DEVICES" }
  | { type: "LOCALPASS_REMOVE_DEVICE"; phoneId: string }
  | { type: "LOCALPASS_GET_PREFERENCES" }
  | { type: "LOCALPASS_SET_PREFERENCES"; allowDevLocalhost: boolean }
  | { type: "LOCALPASS_GET_ACTIVE_TAB_INFO" };

export interface BackgroundResponse<T = unknown> {
  ok: boolean;
  data?: T;
  error?: string;
  errorCode?: string;
}

/** Pre-approval target-resolution message sent from background to the active frame before popup fill. */
export interface PrepareFillTargetMessage {
  type: "LOCALPASS_PREPARE_FILL_TARGET";
  action: FillAction;
  expectedOrigin: string;
}

export interface PrepareFillTargetAck {
  ok: boolean;
  requestToken?: string;
  errorCode?: string;
  error?: string;
}

/** Deterministic cleanup message sent from background to content when a bound popup fill aborts before injection. */
export interface ReleaseFillTargetMessage {
  type: "LOCALPASS_RELEASE_FILL_TARGET";
  requestToken: string;
}

/** Message delivered strictly to the validated target tabId/frameId for DOM injection. */
export interface InjectCredentialsMessage {
  type: "LOCALPASS_INJECT_CREDENTIALS";
  action: FillAction;
  username: string;
  secret: string;
  maxUseTtlMs: number;
  issuedAtMs: number;
  expectedOrigin: string;
  requestToken?: string;
}

export interface InjectCredentialsAck {
  ok: boolean;
  filledFields: number;
  error?: string;
}
