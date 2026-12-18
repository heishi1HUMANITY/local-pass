import type { SaveMode, SaveStatus } from "./generated/native-protocol.js";

export type PasswordClassId = "uppercase" | "lowercase" | "digits" | "punctuation";

export interface PasswordClassPolicy {
  enabled: boolean;
  required: boolean;
}

export type PasswordPolicyClasses = Record<PasswordClassId, PasswordClassPolicy>;

export interface PasswordPolicy {
  length: number;
  classes: PasswordPolicyClasses;
  excluded: string[];
}

export {
  type SaveControlData,
  type SaveMode,
  type SaveNativeCommand,
  type SaveQuoteData,
  type SaveReceiptData,
  type SaveSessionCommand,
  type SaveStartCommand,
  type SaveStatus,
} from "./generated/native-protocol.js";

export type SaveViewStatus =
  | SaveStatus
  | "READY"
  | "FILLED"
  | "PARTIALLY_FILLED"
  | "UNAVAILABLE";

export type GenDeclineCode =
  | "MAX_LENGTH_EXCEEDED"
  | "INVALID_CONTEXT"
  | "NO_ELIGIBLE_FORM"
  | "ACCOUNT_MISMATCH"
  | "NOT_REQUIRED_OR_NON_EMPTY"
  | "GENERATION_FAILED"
  | "PARTIALLY_FILLED"
  | "EXPIRED"
  | "PERMISSION_REQUIRED";

export interface SaveArm {
  type: "LOCALPASS_SAVE_ARM";
  operationId: string;
  origin: string;
  mode: SaveMode;
  account: string;
  expiresAt: number;
}
export interface SaveCandidate {
  type: "LOCALPASS_SAVE_CANDIDATE";
  operationId: string;
  username: string;
  password: string;
  destination: string;
  deadlineMs: number;
}
export interface GenPrepareAndFillMessage {
  type: "LOCALPASS_GEN_PREPARE_AND_FILL";
  phoneId: string;
  mode: SaveMode;
  account: string;
  policy: PasswordPolicy;
  targetModeConfirmed: boolean;
  recoveryConfirmed: boolean;
}
export interface GenPreflightMessage {
  type: "LOCALPASS_GEN_PREFLIGHT";
  operationId: string;
  origin: string;
  mode: SaveMode;
  account: string;
  policyLength: number;
  expiresAt: number;
  fillDeadlineMs: number;
}
export interface GenPlaceMessage {
  type: "LOCALPASS_GEN_PLACE";
  operationId: string;
  origin: string;
  mode: SaveMode;
  account: string;
  policyLength: number;
  password: string;
  expiresAt: number;
  fillDeadlineMs: number;
}
export interface GenDisarmMessage {
  type: "LOCALPASS_GEN_DISARM";
  operationId: string;
}
export interface GenFillAck {
  ok: boolean;
  partiallyFilled?: boolean;
  errorCode?: GenDeclineCode;
  maxLength?: number;
  error?: string;
}
export interface SaveViewData {
  status: SaveViewStatus;
  expiresAt?: number;
  operationId?: string;
  maxLength?: number;
  errorCode?: GenDeclineCode;
}
export type SaveMessage =
  | { type: "LOCALPASS_SAVE_PREPARE"; phoneId: string; mode: SaveMode; account: string }
  | GenPrepareAndFillMessage
  | { type: "LOCALPASS_SAVE_CANCEL" }
  | { type: "LOCALPASS_SAVE_STATUS" }
  | { type: "LOCALPASS_SAVE_VIEW" }
  | { type: "LOCALPASS_SAVE_ABORT"; operationId: string }
  | { type: "LOCALPASS_SAVE_DISMISS" }
  | SaveCandidate;

/** Rejects lone surrogates before encoding and wipes the temporary UTF-8 buffer. */
export function utf8Length(value: string): number | null {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(++index);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return null;
    } else if (code >= 0xdc00 && code <= 0xdfff) return null;
  }
  const bytes = new TextEncoder().encode(value);
  try { return bytes.length; } finally { bytes.fill(0); }
}
