import { getWasmBindings } from "./wasm-runtime.js";

export interface OriginValidationOptions {
  /** Allow http://localhost and http://127.0.0.1 for local development only. */
  allowDevLocalhost?: boolean;
  /**
   * When true, reject inputs containing paths (other than optional single trailing '/'),
   * query strings, or hash fragments.
   */
  requireOriginOnly?: boolean;
}

export type OriginErrorCode =
  | "EMPTY_OR_OPAQUE"
  | "INVALID_URL"
  | "USERINFO_FORBIDDEN"
  | "PATH_OR_QUERY_FORBIDDEN"
  | "INSECURE_SCHEME"
  | "UNSUPPORTED_SCHEME"
  | "ORIGIN_MISMATCH";

export interface OriginValidationSuccess {
  ok: true;
  origin: string;
  scheme: "https" | "http";
  asciiHost: string;
  port: string | null;
  idnWarning: boolean;
  isDevLocalhost: boolean;
}

export interface OriginValidationFailure {
  ok: false;
  errorCode: OriginErrorCode;
  error: string;
}

export type OriginValidationResult = OriginValidationSuccess | OriginValidationFailure;

export interface FrameOriginValidationParams {
  frameUrlOrOrigin: string | null | undefined;
  topLevelUrlOrOrigin: string | null | undefined;
  allowDevLocalhost?: boolean;
}

export interface FrameOriginValidationSuccess {
  ok: true;
  origin: string;
  topLevelOrigin: string;
  idnWarning: boolean;
  isDevLocalhost: boolean;
}

export interface FrameOriginValidationFailure {
  ok: false;
  errorCode: OriginErrorCode;
  error: string;
}

export type FrameOriginValidationResult =
  | FrameOriginValidationSuccess
  | FrameOriginValidationFailure;

export function hasPunycodeIdn(asciiHost: string): boolean {
  return getWasmBindings().has_punycode_label(asciiHost);
}

export function isRegistrableDomain(host: string): boolean {
  return getWasmBindings().is_registrable_domain(host);
}

export function matchesEntryOrigin(
  requestOrigin: string,
  entryOrigin: string,
  allowSubdomains: boolean,
  allowDevLocalhost = false
): boolean {
  return getWasmBindings().matches_entry_origin(
    requestOrigin,
    entryOrigin,
    allowSubdomains,
    allowDevLocalhost
  );
}

export function parseCanonicalOrigin(
  rawInput: string | null | undefined,
  options: OriginValidationOptions = {}
): OriginValidationResult {
  const allowDevLocalhost = Boolean(options.allowDevLocalhost);
  const requireOriginOnly = Boolean(options.requireOriginOnly);
  const wasm = getWasmBindings();
  const input = typeof rawInput === "string" ? rawInput : undefined;
  const json = requireOriginOnly
    ? wasm.validate_origin_string_json(input, allowDevLocalhost)
    : wasm.extract_canonical_origin_json(input, allowDevLocalhost);
  return JSON.parse(json) as OriginValidationResult;
}

export function extractCanonicalOrigin(
  rawUrl: string | null | undefined,
  options: Omit<OriginValidationOptions, "requireOriginOnly"> = {}
): OriginValidationResult {
  return parseCanonicalOrigin(rawUrl, {
    ...options,
    requireOriginOnly: false,
  });
}

export function validateOriginString(
  rawOrigin: string | null | undefined,
  options: Omit<OriginValidationOptions, "requireOriginOnly"> = {}
): OriginValidationResult {
  return parseCanonicalOrigin(rawOrigin, {
    ...options,
    requireOriginOnly: true,
  });
}

export function validateFrameOrigin(
  params: FrameOriginValidationParams
): FrameOriginValidationResult {
  const allowDevLocalhost = Boolean(params.allowDevLocalhost);
  const frameInput = typeof params.frameUrlOrOrigin === "string" ? params.frameUrlOrOrigin : undefined;
  const topInput = typeof params.topLevelUrlOrOrigin === "string" ? params.topLevelUrlOrOrigin : undefined;
  const json = getWasmBindings().validate_frame_origin_json(
    frameInput,
    topInput,
    allowDevLocalhost
  );
  return JSON.parse(json) as FrameOriginValidationResult;
}
