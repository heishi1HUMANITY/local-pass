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

const DEV_LOCALHOST_HOSTS = new Set(["localhost", "127.0.0.1"]);

/**
 * Returns true if any DNS label in the ASCII host starts with `xn--` (case-insensitive).
 */
export function hasPunycodeIdn(asciiHost: string): boolean {
  return asciiHost
    .split(".")
    .some((label) => label.toLowerCase().startsWith("xn--"));
}

function hasAuthorityUserinfo(rawInput: string): boolean {
  const schemeSep = rawInput.indexOf("://");
  if (schemeSep === -1) return false;
  const afterScheme = rawInput.slice(schemeSep + 3);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const authority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  return authority.includes("@");
}

function hasOriginExtraComponents(rawInput: string): boolean {
  const schemeSep = rawInput.indexOf("://");
  if (schemeSep === -1) return true;
  const afterScheme = rawInput.slice(schemeSep + 3);
  if (afterScheme.includes("?") || afterScheme.includes("#")) {
    return true;
  }
  const slashIdx = afterScheme.indexOf("/");
  if (slashIdx === -1) return false;
  // Allow only a single trailing slash (e.g. "https://example.com/")
  return afterScheme.slice(slashIdx) !== "/";
}

/**
 * Parses and validates a URL or origin string into a canonical origin (`<scheme>://<ascii_host>[:<port>]`).
 */
export function parseCanonicalOrigin(
  rawInput: string | null | undefined,
  options: OriginValidationOptions = {}
): OriginValidationResult {
  const allowDevLocalhost = Boolean(options.allowDevLocalhost);
  const requireOriginOnly = Boolean(options.requireOriginOnly);

  if (typeof rawInput !== "string") {
    return {
      ok: false,
      errorCode: "EMPTY_OR_OPAQUE",
      error: "Origin URL is missing.",
    };
  }

  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.toLowerCase() === "null") {
    return {
      ok: false,
      errorCode: "EMPTY_OR_OPAQUE",
      error: "Opaque or empty origin is not allowed.",
    };
  }

  if (hasAuthorityUserinfo(trimmed)) {
    return {
      ok: false,
      errorCode: "USERINFO_FORBIDDEN",
      error: "URL userinfo (user:pass@) is forbidden.",
    };
  }

  if (requireOriginOnly && hasOriginExtraComponents(trimmed)) {
    return {
      ok: false,
      errorCode: "PATH_OR_QUERY_FORBIDDEN",
      error: "Origin string must not include a path, query, or fragment.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      ok: false,
      errorCode: "INVALID_URL",
      error: "Malformed URL or origin.",
    };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return {
      ok: false,
      errorCode: "USERINFO_FORBIDDEN",
      error: "URL userinfo (user:pass@) is forbidden.",
    };
  }

  const rawScheme = parsed.protocol.slice(0, -1).toLowerCase();
  if (rawScheme !== "https" && rawScheme !== "http") {
    return {
      ok: false,
      errorCode: "UNSUPPORTED_SCHEME",
      error: `Unsupported scheme "${rawScheme}:"; only HTTPS is allowed.`,
    };
  }

  const asciiHost = parsed.hostname.toLowerCase();
  if (!asciiHost || asciiHost.endsWith('.')) {
    return {
      ok: false,
      errorCode: "INVALID_URL",
      error: "URL host is empty.",
    };
  }

  const isDevLocalhost = rawScheme === "http" && DEV_LOCALHOST_HOSTS.has(asciiHost);
  if (rawScheme === "http") {
    if (!allowDevLocalhost || !isDevLocalhost) {
      return {
        ok: false,
        errorCode: "INSECURE_SCHEME",
        error: allowDevLocalhost
          ? "HTTP is only allowed for localhost or 127.0.0.1 in Dev Localhost mode."
          : "HTTPS is required (enable Dev Localhost mode only for localhost/127.0.0.1).",
      };
    }
  }

  // URL already omits default ports (443 for https, 80 for http).
  const port = parsed.port ? parsed.port : null;
  const canonicalOrigin = port
    ? `${rawScheme}://${asciiHost}:${port}`
    : `${rawScheme}://${asciiHost}`;

  return {
    ok: true,
    origin: canonicalOrigin,
    scheme: rawScheme,
    asciiHost,
    port,
    idnWarning: hasPunycodeIdn(asciiHost),
    isDevLocalhost,
  };
}

/**
 * Extracts a canonical origin from a full tab/frame URL (paths/queries/fragments allowed in URL,
 * stripped in returned canonical origin; userinfo and non-HTTPS schemes rejected).
 */
export function extractCanonicalOrigin(
  rawUrl: string | null | undefined,
  options: Omit<OriginValidationOptions, "requireOriginOnly"> = {}
): OriginValidationResult {
  return parseCanonicalOrigin(rawUrl, {
    ...options,
    requireOriginOnly: false,
  });
}

/**
 * Strictly validates an origin-only string (no path/query/fragment).
 */
export function validateOriginString(
  rawOrigin: string | null | undefined,
  options: Omit<OriginValidationOptions, "requireOriginOnly"> = {}
): OriginValidationResult {
  return parseCanonicalOrigin(rawOrigin, {
    ...options,
    requireOriginOnly: true,
  });
}

/**
 * Checks whether a frame origin and top-level origin are valid and identical.
 * Rejects opaque ("null") or cross-origin frames with ORIGIN_MISMATCH.
 */
export function validateFrameOrigin(
  params: FrameOriginValidationParams
): FrameOriginValidationResult {
  const topResult = extractCanonicalOrigin(params.topLevelUrlOrOrigin, {
    allowDevLocalhost: params.allowDevLocalhost,
  });
  if (!topResult.ok) {
    return topResult;
  }

  const frameRaw = typeof params.frameUrlOrOrigin === "string"
    ? params.frameUrlOrOrigin.trim()
    : "";
  if (frameRaw.toLowerCase() === "null") {
    return {
      ok: false,
      errorCode: "ORIGIN_MISMATCH",
      error: "Blocked opaque/sandboxed cross-origin iframe.",
    };
  }

  const frameResult = extractCanonicalOrigin(params.frameUrlOrOrigin, {
    allowDevLocalhost: params.allowDevLocalhost,
  });
  if (!frameResult.ok) {
    return frameResult;
  }

  if (frameResult.origin !== topResult.origin) {
    return {
      ok: false,
      errorCode: "ORIGIN_MISMATCH",
      error: `Cross-origin iframe rejected (${frameResult.origin} !== ${topResult.origin}).`,
    };
  }

  return {
    ok: true,
    origin: frameResult.origin,
    topLevelOrigin: topResult.origin,
    idnWarning: topResult.idnWarning,
    isDevLocalhost: topResult.isDevLocalhost,
  };
}
