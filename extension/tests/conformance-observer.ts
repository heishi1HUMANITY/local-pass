import assert from "node:assert/strict";
import path from "node:path";
import { pathToFileURL } from "node:url";
import type {
  ExtensionRuntimeTransition,
  ExtensionTransitionObserver,
} from "../src/shared/runtime-observer.js";
import {
  type CanonicalTrace,
  type TraceEvent,
  SCHEMA_VERSION,
  findRepoRoot,
} from "./conformance-helpers.js";

export type TransitionMutator = (
  event: ExtensionRuntimeTransition,
  index: number
) => ExtensionRuntimeTransition;

/**
 * Collects live ExtensionRuntimeTransition events emitted by BackgroundController,
 * SaveBroker, injectCredentialsIntoDom, and content-save handlers.
 *
 * Accepts an optional test-only mutator to synthesize fault-injection negative
 * conformance traces directly from real runtime emissions.
 */
export class ExtensionTraceCollector {
  private readonly events: ExtensionRuntimeTransition[] = [];
  private readonly mutator?: TransitionMutator;
  public readonly observer: ExtensionTransitionObserver;

  constructor(options?: { mutator?: TransitionMutator }) {
    this.mutator = options?.mutator;
    this.observer = (event: ExtensionRuntimeTransition) => {
      const idx = this.events.length;
      const recorded = this.mutator ? this.mutator(event, idx) : event;
      this.events.push(recorded);
    };
  }

  public take(): ExtensionRuntimeTransition[] {
    const copy = this.events.slice();
    this.events.length = 0;
    return copy;
  }

  public snapshot(): ExtensionRuntimeTransition[] {
    return this.events.slice();
  }
}

interface HygieneResult {
  ok: boolean;
  violations: Array<{ path: string; rule: string; message: string }>;
}

let cachedHygieneModule: Promise<{ validateHygiene: (data: unknown) => HygieneResult }> | null = null;

async function loadHygieneModule(): Promise<{ validateHygiene: (data: unknown) => HygieneResult }> {
  if (!cachedHygieneModule) {
    const repoRoot = findRepoRoot();
    const hygienePath = path.join(repoRoot, "formal", "conformance", "hygiene.mjs");
    cachedHygieneModule = import(pathToFileURL(hygienePath).href);
  }
  return cachedHygieneModule;
}

/**
 * Asserts that emitted runtime transitions satisfy formal secret-hygiene rules
 * and do not leak any caller-specified secret literals.
 */
export async function assertTransitionsClean(
  events: readonly ExtensionRuntimeTransition[],
  forbiddenLiterals: readonly string[] = []
): Promise<void> {
  const { validateHygiene } = await loadHygieneModule();
  const hygiene = validateHygiene(events);
  assert.equal(
    hygiene.ok,
    true,
    `Runtime transitions failed hygiene check: ${JSON.stringify(hygiene.violations)}`
  );
  const serialized = JSON.stringify(events);
  for (const literal of forbiddenLiterals) {
    if (!literal) continue;
    assert.equal(
      serialized.includes(literal),
      false,
      `Runtime transitions leaked forbidden literal.`
    );
  }
}

/**
 * Projects live BackgroundController + content-core transitions into a canonical
 * LocalPassAutofill trace for TLC verification via trace-checker.mjs.
 */
export function projectAutofillTrace(
  traceId: string,
  transitions: readonly ExtensionRuntimeTransition[]
): CanonicalTrace {
  const events: TraceEvent[] = [];
  let logicalTime = 0;
  let startTime = 0;
  let phoneResolved = false;
  let pendingDiscard = false;
  let sawContentReject = false;

  const pushEvent = (event: Omit<TraceEvent, "step">): void => {
    events.push({ step: events.length, ...event });
  };

  const flushPendingDiscard = (decision: "abort" | "timeout"): void => {
    if (!pendingDiscard) return;
    pendingDiscard = false;
    pushEvent({
      action: "DiscardCredential",
      decision,
      logicalTime,
    });
  };

  const emitTimeoutTicks = (targetMin: number): void => {
    while (logicalTime < targetMin) {
      logicalTime += 1;
      pushEvent({
        action: "Tick",
        decision: "noop",
        logicalTime,
      });
    }
  };

  for (const ev of transitions) {
    switch (ev.kind) {
      case "bg_fill_started": {
        flushPendingDiscard("abort");
        startTime = logicalTime;
        phoneResolved = false;
        sawContentReject = false;
        pushEvent({
          action: "StartFillRequest",
          decision: "allow",
          logicalTime,
          ids: { reqId: String(ev.reqId), originId: ev.originTag },
          params: { credentialKind: ev.action },
        });
        break;
      }
      case "bg_fill_cancelled": {
        flushPendingDiscard("abort");
        if (ev.errorCode === "EXPIRED" || ev.errorCode === "TIMEOUT") {
          emitTimeoutTicks(startTime + 2);
          pushEvent({
            action: "ExpireRequest",
            decision: "timeout",
            logicalTime,
          });
        } else {
          pushEvent({
            action: "CancelRequest",
            decision: "cancel",
            logicalTime,
          });
        }
        break;
      }
      case "bg_fill_late_response_discarded": {
        flushPendingDiscard("abort");
        if (!phoneResolved) {
          phoneResolved = true;
          pushEvent({
            action: "PhoneApprove",
            decision: "accept",
            logicalTime,
            ids: { accountId: "acc1" },
          });
        }
        pushEvent({
          action: "ReceivePhoneResponse",
          decision: "reject",
          logicalTime,
        });
        break;
      }
      case "bg_fill_response_received": {
        flushPendingDiscard("abort");
        if (ev.accepted) {
          phoneResolved = true;
          pushEvent({
            action: "PhoneApprove",
            decision: "accept",
            logicalTime,
            ids: { accountId: "acc1" },
          });
          pushEvent({
            action: "ReceivePhoneResponse",
            decision: "allow",
            logicalTime,
          });
        } else {
          phoneResolved = true;
          if (ev.status === "NOT_FOUND") {
            pushEvent({
              action: "PhoneNotFound",
              decision: "reject",
              logicalTime,
            });
          } else if (ev.status === "EXPIRED") {
            pushEvent({
              action: "PhoneExpire",
              decision: "timeout",
              logicalTime,
            });
          } else {
            pushEvent({
              action: "PhoneDeny",
              decision: "deny",
              logicalTime,
            });
          }
          pushEvent({
            action: "ReceivePhoneResponse",
            decision: "reject",
            logicalTime,
          });
        }
        break;
      }
      case "bg_fill_target_aborted": {
        flushPendingDiscard("abort");
        if (ev.reason === "tab" || ev.reason === "window") {
          pushEvent({
            action: "ChangeTab",
            decision: "abort",
            logicalTime,
            ids: { targetId: "tab2" },
          });
          pendingDiscard = true;
        } else if (ev.reason === "origin") {
          pushEvent({
            action: "ChangeOrigin",
            decision: "abort",
            logicalTime,
            ids: { originId: ev.originTag ?? "origin-other" },
          });
          pendingDiscard = true;
        } else if (ev.reason === "frame") {
          pushEvent({
            action: "ChangeFrame",
            decision: "abort",
            logicalTime,
            ids: { frameId: "frame1" },
          });
          pendingDiscard = true;
        } else if (ev.reason === "ttl") {
          emitTimeoutTicks(logicalTime + 2);
          pushEvent({
            action: "DiscardCredential",
            decision: "timeout",
            logicalTime,
          });
        } else {
          pushEvent({
            action: "DiscardCredential",
            decision: "abort",
            logicalTime,
          });
        }
        break;
      }
      case "content_inject_rejected": {
        flushPendingDiscard("abort");
        sawContentReject = true;
        if (ev.reason === "frame") {
          pushEvent({
            action: "ChangeFrame",
            decision: "abort",
            logicalTime,
            ids: { frameId: "frame1" },
          });
          pendingDiscard = true;
        } else if (ev.reason === "ttl") {
          emitTimeoutTicks(logicalTime + 2);
          pushEvent({
            action: "DiscardCredential",
            decision: "timeout",
            logicalTime,
          });
          pendingDiscard = false;
        } else {
          pushEvent({
            action: "ChangeField",
            decision: "abort",
            logicalTime,
            params: { field: "field2" },
          });
          pendingDiscard = true;
        }
        break;
      }
      case "bg_fill_inject_failed": {
        if (sawContentReject) {
          flushPendingDiscard("abort");
        } else {
          pushEvent({
            action: "ChangeField",
            decision: "abort",
            logicalTime,
            params: { field: "field2" },
          });
          pushEvent({
            action: "DiscardCredential",
            decision: "abort",
            logicalTime,
          });
        }
        sawContentReject = false;
        break;
      }
      case "bg_fill_delivered": {
        // Deliberately clear pendingDiscard so fault-mutated target-abort -> delivered
        // emits ChangeOrigin/ChangeFrame/ChangeField followed directly by DeliverCredential
        // for TLC rejection.
        pendingDiscard = false;
        sawContentReject = false;
        logicalTime += 1;
        pushEvent({
          action: "DeliverCredential",
          decision: "complete",
          logicalTime,
        });
        break;
      }
      default:
        break;
    }
  }

  flushPendingDiscard("abort");

  return {
    schemaVersion: SCHEMA_VERSION,
    traceId,
    model: "LocalPassAutofill",
    feature: "autofill",
    events,
  };
}

/**
 * Projects live BackgroundController preflight/start/response transitions into a
 * canonical LocalPassOriginReplay trace for TLC verification.
 */
export function projectOriginReplayTrace(
  traceId: string,
  transitions: readonly ExtensionRuntimeTransition[],
  options?: { allowDevLocalhost?: boolean }
): CanonicalTrace {
  const events: TraceEvent[] = [];
  let logicalTime = 0;
  let lastOriginTag = "origin-bank";

  const pushEvent = (event: Omit<TraceEvent, "step">): void => {
    events.push({ step: events.length, ...event });
  };

  for (const ev of transitions) {
    switch (ev.kind) {
      case "bg_fill_preflight_rejected": {
        if (events.length > 0) {
          logicalTime += 1;
          pushEvent({ action: "Tick", decision: "noop", logicalTime });
        }
        const originId =
          ev.errorCode === "INSECURE_SCHEME" ? "origin-http" : ev.originTag;
        const targetId =
          ev.errorCode === "INSECURE_SCHEME" ? "origin-http" : ev.topOriginTag;
        pushEvent({
          action: "AdmitRequest",
          decision: "reject",
          logicalTime,
          ids: {
            peerId: "paired1",
            reqId: "1",
            originId,
            targetId,
          },
          params: { noiseAuth: true },
        });
        break;
      }
      case "bg_fill_started": {
        if (events.length > 0) {
          logicalTime += 1;
          pushEvent({ action: "Tick", decision: "noop", logicalTime });
        }
        lastOriginTag = ev.originTag;
        pushEvent({
          action: "AdmitRequest",
          decision: "allow",
          logicalTime,
          ids: {
            peerId: "paired1",
            reqId: String(ev.reqId),
            originId: ev.originTag,
            targetId: ev.topOriginTag,
          },
          params: { noiseAuth: true },
        });
        break;
      }
      case "bg_fill_response_received": {
        if (ev.accepted) {
          pushEvent({
            action: "BiometricApprove",
            decision: "complete",
            logicalTime,
            ids: { originId: lastOriginTag },
            params: { allowSubdomains: false },
          });
        } else {
          pushEvent({
            action: "BiometricDeny",
            decision: "deny",
            logicalTime,
          });
        }
        break;
      }
      default:
        break;
    }
  }

  return {
    schemaVersion: SCHEMA_VERSION,
    traceId,
    model: "LocalPassOriginReplay",
    feature: "origin-replay",
    ...(options?.allowDevLocalhost !== undefined
      ? { initialState: { allowDevLocalhost: options.allowDevLocalhost } }
      : {}),
    events,
  };
}

/**
 * Projects live SaveBroker + content-save transitions into a canonical
 * LocalPassPasswordSaveIngress trace for TLC verification.
 */
export function projectSaveIngressTrace(
  traceId: string,
  transitions: readonly ExtensionRuntimeTransition[]
): CanonicalTrace {
  const events: TraceEvent[] = [];
  let permissionEnabled = false;
  let focused = false;
  let phase: "idle" | "quoted" | "pc" | "phone" | "closed" = "idle";
  let logicalTime = 0;

  const pushEvent = (event: Omit<TraceEvent, "step">): void => {
    events.push({ step: events.length, ...event });
  };

  const ensureEnabledAndFocused = (): void => {
    if (!permissionEnabled && phase === "idle") {
      permissionEnabled = true;
      pushEvent({ action: "Enable", decision: "allow", logicalTime });
    }
    if (!focused) {
      focused = true;
      pushEvent({ action: "PageFocus", decision: "allow", logicalTime });
    }
  };

  for (const ev of transitions) {
    switch (ev.kind) {
      case "save_quote_result": {
        if (ev.accepted && phase === "idle") {
          ensureEnabledAndFocused();
          phase = "quoted";
          pushEvent({
            action: "Arm",
            decision: "allow",
            logicalTime,
            params: { gesture: true },
          });
        }
        break;
      }
      case "content_save_armed": {
        if (ev.accepted && phase === "idle") {
          ensureEnabledAndFocused();
          phase = "quoted";
          pushEvent({
            action: "Arm",
            decision: "allow",
            logicalTime,
            params: { gesture: true },
          });
        }
        break;
      }
      case "content_save_captured": {
        if (ev.accepted && phase === "quoted") {
          phase = "pc";
          pushEvent({ action: "Capture", decision: "allow", logicalTime });
        }
        break;
      }
      case "save_candidate_result": {
        if (ev.accepted) {
          if (phase === "quoted") {
            phase = "pc";
            pushEvent({ action: "Capture", decision: "allow", logicalTime });
          }
          if (phase === "pc") {
            phase = "phone";
            pushEvent({ action: "Deliver", decision: "complete", logicalTime });
          }
        } else if (phase === "pc") {
          pushEvent({ action: "Deliver", decision: "reject", logicalTime });
        }
        break;
      }
      case "save_invalidated":
      case "content_save_disarmed": {
        if (phase === "quoted" || phase === "pc") {
          phase = "closed";
          pushEvent({
            action: "Invalidate",
            decision: "cancel",
            logicalTime,
            params: { revoke: true },
          });
        }
        break;
      }
      default:
        break;
    }
  }

  return {
    schemaVersion: SCHEMA_VERSION,
    traceId,
    model: "LocalPassPasswordSaveIngress",
    feature: "password-save-ingress",
    events,
  };
}
