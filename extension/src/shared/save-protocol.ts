export type SaveMode = "create" | "replace";
export type SaveStatus = "PENDING" | "DONE" | "NOT_SAVED" | "UNKNOWN";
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
export type SaveMessage =
  | { type: "LOCALPASS_SAVE_PREPARE"; phoneId: string; mode: SaveMode; account: string }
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
