#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getAdapter } from "./adapters/index.mjs";
import { validateHygiene } from "./hygiene.mjs";
import { validateSchema } from "./schema.mjs";
import { FORMAL_DIR, runTlcModule, runTlcModuleAsync } from "./tlc-runner.mjs";

function sanitizeModuleId(traceId) {
  const clean = String(traceId).replace(/[^A-Za-z0-9_]/g, "_");
  return `TraceCheck_${clean.slice(0, 40)}`;
}

function prepareTraceSpec(trace) {
  const traceId = typeof trace?.traceId === "string" ? trace.traceId : "unknown";
  const model = typeof trace?.model === "string" ? trace.model : "unknown";
  const feature = typeof trace?.feature === "string" ? trace.feature : "unknown";

  const schemaResult = validateSchema(trace);
  if (!schemaResult.ok) {
    const first = schemaResult.errors[0];
    return {
      earlyReport: {
        ok: false,
        traceId,
        model,
        feature,
        phase: "schema",
        divergingStep: null,
        divergingEvent: null,
        expectedConstraint: `Canonical trace schema v1.0.0: ${first.path} -> ${first.message}`,
        tlcDiagnostic: null,
        schemaErrors: schemaResult.errors,
        hygieneViolations: [],
        tlcStats: null,
        summary: `Schema validation failed for "${traceId}" (${schemaResult.errors.length} error(s)): ${first.path} ${first.message}`,
      },
    };
  }

  const hygieneResult = validateHygiene(trace);
  if (!hygieneResult.ok) {
    const first = hygieneResult.violations[0];
    return {
      earlyReport: {
        ok: false,
        traceId,
        model,
        feature,
        phase: "hygiene",
        divergingStep: null,
        divergingEvent: null,
        expectedConstraint: `Strict secret hygiene (${first.rule}): ${first.path} -> ${first.message}`,
        tlcDiagnostic: null,
        schemaErrors: [],
        hygieneViolations: hygieneResult.violations,
        tlcStats: null,
        summary: `Secret hygiene validation failed for "${traceId}" (${hygieneResult.violations.length} violation(s)): [${first.rule}] at ${first.path}: ${first.message}`,
      },
    };
  }

  const adapter = getAdapter(trace.model);
  if (!adapter) {
    return {
      earlyReport: {
        ok: false,
        traceId,
        model,
        feature,
        phase: "adapter",
        divergingStep: null,
        divergingEvent: null,
        expectedConstraint: `Registered TLA+ adapter for model "${trace.model}"`,
        tlcDiagnostic: null,
        schemaErrors: [],
        hygieneViolations: [],
        tlcStats: null,
        summary: `No TLA+ trace adapter registered for model "${trace.model}".`,
      },
    };
  }

  const moduleId = sanitizeModuleId(trace.traceId);
  let built;
  try {
    built = adapter.buildTraceCheckSpec(trace, moduleId);
  } catch (err) {
    return {
      earlyReport: {
        ok: false,
        traceId,
        model,
        feature,
        phase: "adapter",
        divergingStep: null,
        divergingEvent: null,
        expectedConstraint: err.message,
        tlcDiagnostic: null,
        schemaErrors: [],
        hygieneViolations: [],
        tlcStats: null,
        summary: `Adapter mapping failed for "${traceId}": ${err.message}`,
      },
    };
  }

  return { traceId, model, feature, moduleId, built };
}

function finalizeTlcTraceReport(trace, { traceId, model, feature, built }, tlcRes) {
  const tlcStats = {
    ...tlcRes.parsed.stats,
    durationMs: tlcRes.durationMs,
  };

  if (tlcRes.ok) {
    return {
      ok: true,
      traceId,
      model,
      feature,
      phase: "passed",
      divergingStep: null,
      divergingEvent: null,
      expectedConstraint: null,
      tlcDiagnostic: null,
      schemaErrors: [],
      hygieneViolations: [],
      tlcStats,
      summary: `Trace "${traceId}" (${trace.events.length} step(s)) conformed to ${model} (TLC generated ${tlcStats.statesGenerated} state(s) in ${tlcStats.durationMs}ms).`,
    };
  }

  let divergingStep = null;
  if (tlcRes.parsed.violatedInvariant) {
    divergingStep =
      tlcRes.parsed.lastTraceIdx !== null
        ? Math.max(0, Math.min(trace.events.length - 1, tlcRes.parsed.lastTraceIdx - 1))
        : 0;
  } else if (tlcRes.parsed.isDeadlock) {
    divergingStep =
      tlcRes.parsed.lastTraceIdx !== null
        ? Math.max(0, Math.min(trace.events.length - 1, tlcRes.parsed.lastTraceIdx))
        : 0;
  }

  const divergingEvent = divergingStep !== null ? trace.events[divergingStep] ?? null : null;
  const expectedConstraint =
    divergingStep !== null
      ? built.stepDescriptions[divergingStep] ?? `Step ${divergingStep} must satisfy ${model}`
      : `Valid TLA+ execution of ${model}`;

  const reason = tlcRes.parsed.violatedInvariant
    ? `Invariant ${tlcRes.parsed.violatedInvariant} violated at step ${divergingStep}`
    : tlcRes.parsed.isDeadlock
      ? `Transition/post-state constraint failed (TLC deadlock) at step ${divergingStep}`
      : `TLC error: ${tlcRes.parsed.diagnostic}`;

  return {
    ok: false,
    traceId,
    model,
    feature,
    phase: "tlc",
    divergingStep,
    divergingEvent,
    expectedConstraint,
    tlcDiagnostic: tlcRes.parsed.diagnostic,
    schemaErrors: [],
    hygieneViolations: [],
    tlcStats,
    summary: `Trace "${traceId}" diverged from ${model}: ${reason}. Expected: ${expectedConstraint}.`,
  };
}

/**
 * Direction 1: Validate an implementation trace against schema, secret hygiene,
 * and the target TLA+ model using TLC v1.7.4 (synchronous).
 *
 * @param {object} trace
 * @param {{ formalDir?: string, timeoutMs?: number }} [options]
 */
export function checkTrace(trace, options = {}) {
  const formalDir = options.formalDir ?? FORMAL_DIR;
  const prepared = prepareTraceSpec(trace);
  if (prepared.earlyReport) {
    return prepared.earlyReport;
  }

  const tlcRes = runTlcModule({
    moduleName: prepared.moduleId,
    tlaContent: prepared.built.tlaContent,
    cfgContent: prepared.built.cfgContent,
    formalDir,
    allowDeadlock: false,
    timeoutMs: options.timeoutMs ?? 30000,
  });

  return finalizeTlcTraceReport(trace, prepared, tlcRes);
}

/**
 * Asynchronous version of checkTrace for concurrent batch trace verification.
 */
export async function checkTraceAsync(trace, options = {}) {
  const formalDir = options.formalDir ?? FORMAL_DIR;
  const prepared = prepareTraceSpec(trace);
  if (prepared.earlyReport) {
    return prepared.earlyReport;
  }

  const tlcRes = await runTlcModuleAsync({
    moduleName: prepared.moduleId,
    tlaContent: prepared.built.tlaContent,
    cfgContent: prepared.built.cfgContent,
    formalDir,
    allowDeadlock: false,
    timeoutMs: options.timeoutMs ?? 30000,
  });

  return finalizeTlcTraceReport(trace, prepared, tlcRes);
}

/**
 * Check multiple traces concurrently using a bounded worker pool while preserving input order.
 *
 * @param {object[]} traces
 * @param {{ formalDir?: string, timeoutMs?: number, concurrency?: number }} [options]
 */
export async function checkTracesParallel(traces, options = {}) {
  if (traces.length === 0) return [];
  const defaultWorkers = Math.min(8, Math.max(2, os.cpus()?.length ?? 4));
  const envWorkers = Number(process.env.LOCALPASS_TLC_WORKERS ?? 0);
  const concurrency = Math.max(1, options.concurrency ?? (envWorkers > 0 ? envWorkers : defaultWorkers));
  const results = new Array(traces.length);
  let nextIdx = 0;

  async function worker() {
    while (true) {
      const idx = nextIdx++;
      if (idx >= traces.length) return;
      results[idx] = await checkTraceAsync(traces[idx], options);
    }
  }

  const poolSize = Math.min(concurrency, traces.length);
  await Promise.all(Array.from({ length: poolSize }, () => worker()));
  return results;
}

/**
 * Format a trace check report as concise English text.
 */
export function formatTraceReport(report) {
  const lines = [
    `[${report.ok ? "PASS" : "FAIL"}] ${report.traceId} (model=${report.model}, feature=${report.feature}, phase=${report.phase})`,
    `Summary: ${report.summary}`,
  ];
  if (!report.ok) {
    if (report.divergingStep !== null) {
      lines.push(`First Diverging Step: ${report.divergingStep}`);
    }
    if (report.divergingEvent) {
      lines.push(
        `Diverging Event: action=${report.divergingEvent.action}, decision=${report.divergingEvent.decision}, logicalTime=${report.divergingEvent.logicalTime}`
      );
    }
    if (report.expectedConstraint) {
      lines.push(`Expected Constraint: ${report.expectedConstraint}`);
    }
    if (report.tlcDiagnostic) {
      lines.push(`TLC Diagnostic:\n${report.tlcDiagnostic}`);
    }
  }
  return lines.join("\n");
}

function isMain() {
  return process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isMain()) {
  const args = process.argv.slice(2);
  const asJson = args.includes("--json");
  const fileArg = args.find((a) => !a.startsWith("--"));
  if (!fileArg) {
    console.error("Usage: node formal/conformance/trace-checker.mjs <trace.json> [--json]");
    process.exit(2);
  }
  const trace = JSON.parse(fs.readFileSync(path.resolve(fileArg), "utf8"));
  const report = checkTrace(trace);
  console.log(asJson ? JSON.stringify(report, null, 2) : formatTraceReport(report));
  process.exit(report.ok ? 0 : 1);
}
