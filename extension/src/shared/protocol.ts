export const NATIVE_HOST_NAME = "com.localpass.helper" as const;

/** Hard upper bound enforced by extension and protocol spec (5 seconds). */
export const MAX_USE_TTL_MS = 5000 as const;

export type FillAction = "login" | "totp";

export type FillStatus =
  | "APPROVED"
  | "DENIED"
  | "NOT_FOUND"
  | "ORIGIN_MISMATCH"
  | "EXPIRED";

export interface DeviceInfo {
  phone_id: string;
  phone_name: string;
  last_endpoint: string | null;
  paired_at: number;
}

export interface StatusData {
  pc_id: string;
  pc_name: string;
  paired_count: number;
  allow_dev_localhost: boolean;
  devices: DeviceInfo[];
}

export interface StartPairData {
  qr_svg: string;
  session_id: string;
  expires_at: number;
  listen_addr: string;
}

export interface WaitPairData {
  paired: boolean;
  stage: "none" | "listening" | "awaiting_sas" | "paired" | "rejected";
  session_id?: string;
  expires_at?: number;
  pc_confirmed?: boolean | null;
  listen_addr?: string;
  phone_id?: string;
  phone_name?: string;
  sas?: string | null;
  device?: DeviceInfo;
}

export interface ListDevicesData {
  devices: DeviceInfo[];
}

export interface RemoveDeviceData {
  removed: boolean;
  phone_id: string;
}

export interface FillData {
  status: FillStatus;
  username?: string;
  secret?: string;
  max_use_ttl_ms?: number;
  origin: string;
}

export type NativeCommand =
  | { cmd: "status" }
  | { cmd: "set_preferences"; allow_dev_localhost: boolean }
  | { cmd: "start_pair"; pc_name?: string }
  | { cmd: "wait_pair" }
  | { cmd: "get_pair_status" }
  | { cmd: "confirm_pair"; session_id: string; confirmed: boolean }
  | { cmd: "list_devices" }
  | { cmd: "remove_device"; phone_id: string }
  | {
      cmd: "fill";
      origin: string;
      top_level_origin: string;
      action: FillAction;
      phone_id?: string;
    };

export interface NativeResponse<T = unknown> {
  ok: boolean;
  cmd: string;
  data: T | null;
  error: string | null;
}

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
  | { type: "LOCALPASS_REQUEST_FILL"; action?: FillAction; phoneId?: string }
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

/** Message delivered strictly to the validated target tabId/frameId for DOM injection. */
export interface InjectCredentialsMessage {
  type: "LOCALPASS_INJECT_CREDENTIALS";
  action: FillAction;
  username: string;
  secret: string;
  maxUseTtlMs: number;
  issuedAtMs: number;
  expectedOrigin: string;
}

export interface InjectCredentialsAck {
  ok: boolean;
  filledFields: number;
  error?: string;
}
