/**
 * Zero-import, zero-secret runtime transition observer contract for Extension conformance traces.
 *
 * Strictly preserves LP-ARCH-002 (no context cross-imports), LP-SEC-001 (no storage/clipboard),
 * and LP-SEC-004 (synthetic origin tags only; never passwords, usernames, secrets, or tokens).
 */

const SYNTHETIC_EXACT_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "example", "test", "invalid"]);
const SYNTHETIC_SUFFIXES = [
  ".example",
  ".example.com",
  ".example.org",
  ".example.net",
  ".test",
  ".invalid",
  ".local",
];

function isSyntheticHost(host: string): boolean {
  const lower = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (SYNTHETIC_EXACT_HOSTS.has(lower)) return true;
  return SYNTHETIC_SUFFIXES.some((suffix) => lower.endsWith(suffix));
}

export function sanitizeOriginTag(raw: string | null | undefined): string {
  if (!raw || typeof raw !== "string") return "origin-redacted";
  const trimmed = raw.trim();
  if (!trimmed || trimmed === "null") return "origin-redacted";
  let host = "";
  try {
    const candidate = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
    host = new URL(candidate).hostname.toLowerCase();
  } catch {
    return "origin-redacted";
  }
  if (!host || !isSyntheticHost(host)) return "origin-redacted";
  if (host.includes("xn--")) return "origin-idn";
  if (host === "app.bank.example") return "origin-app-bank";
  if (host === "bank.example") return "origin-bank";
  if (host === "evilbank.example" || host === "phish.example") return "origin-phish";
  if (host === "other.example") return "origin-other";
  if (host === "localhost" || host === "127.0.0.1" || host === "::1") return "origin-localhost";
  return "origin-synthetic";
}

export type ExtensionRuntimeTransition =
  // --- background-core.ts (BackgroundController) ---
  | {
      readonly kind: "bg_fill_preflight_rejected";
      readonly originTag: string;
      readonly topOriginTag: string;
      readonly crossOrigin: boolean;
      readonly errorCode: string;
    }
  | {
      readonly kind: "bg_fill_started";
      readonly reqId: number;
      readonly originTag: string;
      readonly topOriginTag: string;
      readonly action: "login" | "totp";
    }
  | {
      readonly kind: "bg_fill_cancelled";
      readonly reqId: number;
      readonly errorCode: string;
    }
  | {
      readonly kind: "bg_fill_response_received";
      readonly reqId: number;
      readonly status: string;
      readonly accepted: boolean;
      readonly errorCode?: string;
    }
  | {
      readonly kind: "bg_fill_late_response_discarded";
      readonly reqId: number;
    }
  | {
      readonly kind: "bg_fill_target_aborted";
      readonly reqId: number;
      readonly reason: "tab" | "origin" | "frame" | "ttl" | "window" | "cancelled";
      readonly errorCode: string;
      readonly originTag?: string;
    }
  | {
      readonly kind: "bg_fill_delivered";
      readonly reqId: number;
      readonly filledFields: number;
    }
  | {
      readonly kind: "bg_fill_inject_failed";
      readonly reqId: number;
      readonly errorCode: string;
    }
  // --- content-core.ts ---
  | {
      readonly kind: "content_inject_rejected";
      readonly reason: "frame" | "ttl" | "field" | "otp" | "dom";
      readonly originTag: string;
    }
  | {
      readonly kind: "content_inject_delivered";
      readonly filledFields: number;
      readonly originTag: string;
    }
  // --- background-save.ts (SaveBroker) ---
  | {
      readonly kind: "save_quote_result";
      readonly accepted: boolean;
      readonly mode: "create" | "replace";
      readonly originTag: string;
      readonly isGeneration: boolean;
      readonly errorCode?: string;
    }
  | {
      readonly kind: "save_candidate_result";
      readonly accepted: boolean;
      readonly status?: string;
      readonly reason?: string;
    }
  | {
      readonly kind: "save_status_queried";
      readonly status: string;
    }
  | {
      readonly kind: "save_invalidated";
      readonly requestCancel: boolean;
      readonly hadArm: boolean;
      readonly hadReceipt: boolean;
      readonly status?: string;
    }
  | {
      readonly kind: "save_dismissed";
    }
  | {
      readonly kind: "gen_preflight_result";
      readonly ok: boolean;
      readonly errorCode?: string;
    }
  | {
      readonly kind: "gen_place_result";
      readonly ok: boolean;
      readonly partiallyFilled: boolean;
      readonly errorCode?: string;
    }
  // --- content-save.ts ---
  | {
      readonly kind: "content_save_armed";
      readonly accepted: boolean;
      readonly mode: string;
      readonly originTag: string;
    }
  | {
      readonly kind: "content_save_disarmed";
      readonly isGeneration: boolean;
    }
  | {
      readonly kind: "content_save_gesture_evaluated";
      readonly allowed: boolean;
    }
  | {
      readonly kind: "content_save_captured";
      readonly accepted: boolean;
      readonly generatedMode: boolean;
    }
  | {
      readonly kind: "content_gen_preflight";
      readonly ok: boolean;
      readonly errorCode?: string;
    }
  | {
      readonly kind: "content_gen_placed";
      readonly ok: boolean;
      readonly partiallyFilled: boolean;
      readonly errorCode?: string;
    };

export type ExtensionTransitionObserver = (event: ExtensionRuntimeTransition) => void;
