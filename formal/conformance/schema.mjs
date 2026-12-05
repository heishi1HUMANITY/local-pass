import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const SCHEMA_PATH = path.join(__dirname, "schema.json");
export const SCHEMA_VERSION = "1.0.0";

export const SYNTHETIC_ID_KEYS = new Set([
  "reqId",
  "targetId",
  "accountId",
  "peerId",
  "sessionId",
  "originId",
  "appId",
  "frameId",
]);

export const VALID_DECISIONS = new Set([
  "allow",
  "deny",
  "accept",
  "reject",
  "timeout",
  "cancel",
  "complete",
  "abort",
  "noop",
  "error",
  "reset",
]);

const ROOT_KEYS = new Set([
  "schemaVersion",
  "traceId",
  "model",
  "feature",
  "initialState",
  "metadata",
  "events",
]);

const EVENT_KEYS = new Set([
  "step",
  "action",
  "decision",
  "logicalTime",
  "ids",
  "params",
  "expectedState",
  "metadata",
]);

const TRACE_ID_RE = /^[a-zA-Z0-9._:-]{1,96}$/;
const MODEL_RE = /^LocalPass[A-Za-z0-9]+$/;
const FEATURE_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SYNTHETIC_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
const ACTION_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Load the canonical schema JSON document.
 */
export function loadSchema() {
  return JSON.parse(fs.readFileSync(SCHEMA_PATH, "utf8"));
}

/**
 * Validate a canonical trace object against schema.json (v1.0.0).
 * @param {unknown} trace
 * @returns {{ ok: boolean, errors: Array<{ path: string, message: string }> }}
 */
export function validateSchema(trace) {
  const errors = [];
  const push = (loc, message) => errors.push({ path: loc, message });

  if (!isPlainObject(trace)) {
    push("$", "Trace root must be a JSON object.");
    return { ok: false, errors };
  }

  for (const key of Object.keys(trace)) {
    if (!ROOT_KEYS.has(key)) {
      push(`$.${key}`, `Unexpected root property "${key}".`);
    }
  }

  if (trace.schemaVersion !== SCHEMA_VERSION) {
    push(
      "$.schemaVersion",
      `Expected schemaVersion "${SCHEMA_VERSION}", got ${JSON.stringify(trace.schemaVersion)}.`
    );
  }

  if (typeof trace.traceId !== "string" || !TRACE_ID_RE.test(trace.traceId)) {
    push("$.traceId", "traceId must be a synthetic string matching ^[a-zA-Z0-9._:-]{1,96}$.");
  }

  if (typeof trace.model !== "string" || !MODEL_RE.test(trace.model)) {
    push("$.model", "model must match ^LocalPass[A-Za-z0-9]+$.");
  }

  if (typeof trace.feature !== "string" || !FEATURE_RE.test(trace.feature)) {
    push("$.feature", "feature must match ^[A-Za-z0-9._-]{1,64}$.");
  }

  if (trace.initialState !== undefined && !isPlainObject(trace.initialState)) {
    push("$.initialState", "initialState must be an object when present.");
  }

  if (trace.metadata !== undefined && !isPlainObject(trace.metadata)) {
    push("$.metadata", "metadata must be an object when present.");
  }

  if (!Array.isArray(trace.events) || trace.events.length === 0 || trace.events.length > 256) {
    push("$.events", "events must be a non-empty array with at most 256 items.");
    return { ok: false, errors };
  }

  let prevTime = -1;
  trace.events.forEach((ev, idx) => {
    const base = `$.events[${idx}]`;
    if (!isPlainObject(ev)) {
      push(base, "Event must be an object.");
      return;
    }

    for (const key of Object.keys(ev)) {
      if (!EVENT_KEYS.has(key)) {
        push(`${base}.${key}`, `Unexpected event property "${key}".`);
      }
    }

    if (ev.step !== undefined) {
      if (!Number.isInteger(ev.step) || ev.step < 0) {
        push(`${base}.step`, "step must be a non-negative integer.");
      } else if (ev.step !== idx) {
        push(`${base}.step`, `step (${ev.step}) must match 0-based event index (${idx}).`);
      }
    }

    if (typeof ev.action !== "string" || !ACTION_RE.test(ev.action)) {
      push(`${base}.action`, "action must match ^[A-Za-z][A-Za-z0-9_]{0,63}$.");
    }

    if (typeof ev.decision !== "string" || !VALID_DECISIONS.has(ev.decision)) {
      push(
        `${base}.decision`,
        `decision must be one of: ${Array.from(VALID_DECISIONS).join(", ")}.`
      );
    }

    if (!Number.isInteger(ev.logicalTime) || ev.logicalTime < 0) {
      push(`${base}.logicalTime`, "logicalTime must be a non-negative integer.");
    } else {
      if (ev.logicalTime < prevTime) {
        push(
          `${base}.logicalTime`,
          `logicalTime (${ev.logicalTime}) must be monotonically non-decreasing (previous was ${prevTime}).`
        );
      }
      prevTime = ev.logicalTime;
    }

    if (ev.ids !== undefined) {
      if (!isPlainObject(ev.ids)) {
        push(`${base}.ids`, "ids must be an object.");
      } else {
        for (const [idKey, idVal] of Object.entries(ev.ids)) {
          if (!SYNTHETIC_ID_KEYS.has(idKey)) {
            push(
              `${base}.ids.${idKey}`,
              `Identifier key "${idKey}" is not in allowed synthetic ID set.`
            );
          } else if (typeof idVal !== "string" || !SYNTHETIC_ID_RE.test(idVal)) {
            push(
              `${base}.ids.${idKey}`,
              `Synthetic identifier "${idKey}" must match ^[a-zA-Z0-9._:-]{1,64}$.`
            );
          }
        }
      }
    }

    if (ev.params !== undefined && !isPlainObject(ev.params)) {
      push(`${base}.params`, "params must be an object when present.");
    }
    if (ev.expectedState !== undefined && !isPlainObject(ev.expectedState)) {
      push(`${base}.expectedState`, "expectedState must be an object when present.");
    }
    if (ev.metadata !== undefined && !isPlainObject(ev.metadata)) {
      push(`${base}.metadata`, "metadata must be an object when present.");
    }
  });

  return { ok: errors.length === 0, errors };
}
