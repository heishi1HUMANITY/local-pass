#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkTrace, checkTracesParallel, formatTraceReport } from "../../trace-checker.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../../../..");

export const DEFAULT_TRACE_DIR = path.join(ROOT, "android", "app", "build", "conformance-traces");
export const DEFAULT_INVENTORY_PATH = path.join(__dirname, "expected-traces.json");

const GIT_HEX_RE = /^[0-9a-f]{40}$/i;
const BUILD_ID_RE = /^(?:build|run):[A-Za-z0-9._-]{1,80}$/;
const LPBK_KEY_RE = /\bLPBK[-_A-Za-z0-9]{8,}\b/i;
const GROUPED_KEY_RE = /\b[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3,}\b/;
const UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const FUTURE_SKEW_MS = 60_000;

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Normalize a git revision string into canonical `git:<40-lowercase-hex>` format.
 * Returns null if invalid.
 */
export function normalizeGitRev(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const stripped = trimmed.startsWith("git:") ? trimmed.slice(4) : trimmed;
  if (!GIT_HEX_RE.test(stripped)) return null;
  return `git:${stripped.toLowerCase()}`;
}

/**
 * Normalize a build ID string into canonical `build:...` or `run:...` format.
 * Returns null if invalid or resembles a recovery key.
 */
export function normalizeBuildId(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const normalized =
    trimmed.startsWith("build:") || trimmed.startsWith("run:") ? trimmed : `build:${trimmed}`;
  if (!BUILD_ID_RE.test(normalized)) return null;
  if (LPBK_KEY_RE.test(normalized) || GROUPED_KEY_RE.test(normalized)) return null;
  return normalized;
}

function resolveGitHeadRev() {
  const res = spawnSync("git", ["rev-parse", "HEAD"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  if (res.status !== 0) {
    return null;
  }
  return normalizeGitRev(res.stdout);
}

/**
 * Load and validate the canonical Android expected-traces.json inventory.
 */
export function loadExpectedInventory(inventoryPath = DEFAULT_INVENTORY_PATH) {
  if (!fs.existsSync(inventoryPath)) {
    throw new Error(`Expected Android trace inventory not found: ${inventoryPath}`);
  }
  const raw = JSON.parse(fs.readFileSync(inventoryPath, "utf8"));
  if (!isPlainObject(raw) || raw.schemaVersion !== "1.0.0" || raw.runner !== "android") {
    throw new Error(`Invalid inventory header in ${inventoryPath}`);
  }
  if (!Array.isArray(raw.traces) || raw.traces.length === 0) {
    throw new Error(`Inventory ${inventoryPath} must contain a non-empty traces array`);
  }
  const seen = new Set();
  const entries = [];
  for (let i = 0; i < raw.traces.length; i++) {
    const entry = raw.traces[i];
    if (
      !isPlainObject(entry) ||
      typeof entry.traceId !== "string" ||
      !entry.traceId ||
      typeof entry.model !== "string" ||
      !entry.model ||
      typeof entry.feature !== "string" ||
      !entry.feature
    ) {
      throw new Error(`Invalid inventory entry at index ${i} in ${inventoryPath}`);
    }
    if (seen.has(entry.traceId)) {
      throw new Error(`Duplicate traceId "${entry.traceId}" in ${inventoryPath}`);
    }
    seen.add(entry.traceId);
    entries.push({
      traceId: entry.traceId,
      model: entry.model,
      feature: entry.feature,
    });
  }
  return entries;
}

/**
 * Validate Android conformance traces against the complete expected inventory,
 * git revision / build ID provenance, timestamp freshness, and TLA+ trace checker.
 */
function prepareAndroidTraceValidation(options = {}) {
  const traceDir = path.resolve(options.traceDir ?? DEFAULT_TRACE_DIR);
  const inventoryPath = path.resolve(options.inventoryPath ?? DEFAULT_INVENTORY_PATH);
  const maxAgeSeconds = options.maxAgeSeconds ?? 3600;
  const nowMs = options.nowMs ?? Date.now();
  const checkTraceFn = options.checkTraceFn ?? checkTrace;

  const result = {
    ok: false,
    exitCode: 1,
    traceDir,
    inventoryPath,
    expectedGitRev: null,
    expectedBuildId: null,
    totalExpected: 0,
    passed: 0,
    failed: 0,
    missing: [],
    unexpected: [],
    identityErrors: [],
    freshnessErrors: [],
    errors: [],
    reports: [],
  };

  if (!Number.isFinite(maxAgeSeconds) || maxAgeSeconds < 0) {
    result.exitCode = 2;
    result.errors.push(`Invalid maxAgeSeconds: ${String(maxAgeSeconds)}`);
    return result;
  }

  const rawGitRev = options.expectedGitRev ?? resolveGitHeadRev();
  const expectedGitRev = normalizeGitRev(rawGitRev);
  if (!expectedGitRev) {
    result.exitCode = 2;
    result.errors.push(
      "Missing or invalid expected git revision (provide --expected-git-rev or run inside a git repository)."
    );
    return result;
  }
  result.expectedGitRev = expectedGitRev;

  const rawBuildId = options.expectedBuildId ?? process.env.LOCALPASS_CONFORMANCE_BUILD_ID;
  const expectedBuildId = normalizeBuildId(rawBuildId);
  if (!expectedBuildId) {
    result.exitCode = 2;
    result.errors.push(
      "Missing or invalid expected build ID (provide --expected-build-id or set LOCALPASS_CONFORMANCE_BUILD_ID)."
    );
    return result;
  }
  result.expectedBuildId = expectedBuildId;

  let expectedEntries;
  try {
    expectedEntries = loadExpectedInventory(inventoryPath);
  } catch (err) {
    result.exitCode = 2;
    result.errors.push(err.message);
    return result;
  }
  result.totalExpected = expectedEntries.length;

  if (!fs.existsSync(traceDir) || !fs.statSync(traceDir).isDirectory()) {
    result.exitCode = 2;
    result.errors.push(`Android trace directory not found: ${traceDir}`);
    return result;
  }

  const dirEntries = fs.readdirSync(traceDir, { withFileTypes: true });
  const actualJsonFiles = new Set();
  for (const dirent of dirEntries) {
    if (dirent.isFile() && /\.json$/i.test(dirent.name)) {
      actualJsonFiles.add(dirent.name);
    }
  }

  const expectedFileMap = new Map();
  for (const entry of expectedEntries) {
    const fileName = `${entry.traceId}.json`;
    expectedFileMap.set(fileName, entry);
    if (!actualJsonFiles.has(fileName)) {
      result.missing.push(entry.traceId);
    }
  }

  for (const fileName of [...actualJsonFiles].sort()) {
    if (!expectedFileMap.has(fileName)) {
      result.unexpected.push(fileName);
    }
  }

  const pendingChecks = [];
  for (const entry of expectedEntries) {
    const fileName = `${entry.traceId}.json`;
    if (!actualJsonFiles.has(fileName)) {
      result.failed++;
      continue;
    }

    const fullPath = path.join(traceDir, fileName);
    let trace;
    try {
      trace = JSON.parse(fs.readFileSync(fullPath, "utf8"));
    } catch (err) {
      result.failed++;
      result.errors.push(`${fileName}: invalid JSON (${err.message})`);
      continue;
    }

    let entryValid = true;
    if (trace.traceId !== entry.traceId) {
      entryValid = false;
      result.identityErrors.push(
        `${fileName}: expected traceId "${entry.traceId}", got ${JSON.stringify(trace.traceId)}`
      );
    }
    if (trace.model !== entry.model) {
      entryValid = false;
      result.identityErrors.push(
        `${fileName}: expected model "${entry.model}", got ${JSON.stringify(trace.model)}`
      );
    }
    if (trace.feature !== entry.feature) {
      entryValid = false;
      result.identityErrors.push(
        `${fileName}: expected feature "${entry.feature}", got ${JSON.stringify(trace.feature)}`
      );
    }

    const meta = trace.metadata;
    if (!isPlainObject(meta)) {
      entryValid = false;
      result.freshnessErrors.push(`${fileName}: missing metadata provenance object`);
    } else {
      if (meta.runner !== "android-junit") {
        entryValid = false;
        result.freshnessErrors.push(
          `${fileName}: expected metadata.runner "android-junit", got ${JSON.stringify(meta.runner)}`
        );
      }
      if (meta.gitRev !== expectedGitRev) {
        entryValid = false;
        result.freshnessErrors.push(
          `${fileName}: stale or mismatched metadata.gitRev (${JSON.stringify(meta.gitRev)} !== ${JSON.stringify(expectedGitRev)})`
        );
      }
      if (meta.buildId !== expectedBuildId) {
        entryValid = false;
        result.freshnessErrors.push(
          `${fileName}: stale or mismatched metadata.buildId (${JSON.stringify(meta.buildId)} !== ${JSON.stringify(expectedBuildId)})`
        );
      }
      if (typeof meta.generatedAtUtc !== "string" || !UTC_ISO_RE.test(meta.generatedAtUtc)) {
        entryValid = false;
        result.freshnessErrors.push(
          `${fileName}: invalid metadata.generatedAtUtc ${JSON.stringify(meta.generatedAtUtc)}`
        );
      } else {
        const parsedMs = Date.parse(meta.generatedAtUtc);
        if (!Number.isFinite(parsedMs)) {
          entryValid = false;
          result.freshnessErrors.push(
            `${fileName}: unparseable metadata.generatedAtUtc ${JSON.stringify(meta.generatedAtUtc)}`
          );
        } else if (parsedMs < nowMs - maxAgeSeconds * 1000) {
          entryValid = false;
          result.freshnessErrors.push(
            `${fileName}: trace expired (generatedAtUtc=${meta.generatedAtUtc}, maxAgeSeconds=${maxAgeSeconds})`
          );
        } else if (parsedMs > nowMs + FUTURE_SKEW_MS) {
          entryValid = false;
          result.freshnessErrors.push(
            `${fileName}: generatedAtUtc (${meta.generatedAtUtc}) exceeds allowed future skew`
          );
        }
      }
    }

    pendingChecks.push({ trace, entryValid });
  }

  return { result, expectedEntries, pendingChecks, checkTraceFn };
}

function finalizeAndroidValidation({ result, expectedEntries }, pendingChecks, reports) {
  for (let i = 0; i < pendingChecks.length; i++) {
    const report = reports[i];
    let entryValid = pendingChecks[i].entryValid;
    result.reports.push(report);
    if (!report.ok) {
      entryValid = false;
    }
    if (entryValid) {
      result.passed++;
    } else {
      result.failed++;
    }
  }

  result.ok =
    result.errors.length === 0 &&
    result.missing.length === 0 &&
    result.unexpected.length === 0 &&
    result.identityErrors.length === 0 &&
    result.freshnessErrors.length === 0 &&
    result.failed === 0 &&
    result.passed === expectedEntries.length &&
    expectedEntries.length > 0;

  result.exitCode = result.ok ? 0 : 1;
  return result;
}

export function validateAndroidTraces(options = {}) {
  const pre = prepareAndroidTraceValidation(options);
  if (!pre.pendingChecks) return pre;
  const reports = pre.pendingChecks.map((item) => pre.checkTraceFn(item.trace));
  return finalizeAndroidValidation(pre, pre.pendingChecks, reports);
}

export async function validateAndroidTracesAsync(options = {}) {
  const pre = prepareAndroidTraceValidation(options);
  if (!pre.pendingChecks) return pre;
  const reports = options.checkTraceFn
    ? await Promise.all(pre.pendingChecks.map((item) => Promise.resolve(options.checkTraceFn(item.trace))))
    : await checkTracesParallel(pre.pendingChecks.map((item) => item.trace));
  return finalizeAndroidValidation(pre, pre.pendingChecks, reports);
}

export function formatValidationReport(result) {
  const lines = [];
  for (const report of result.reports) {
    lines.push(formatTraceReport(report));
  }
  if (result.missing.length > 0) {
    lines.push(`Missing expected Android traces (${result.missing.length}): ${result.missing.join(", ")}`);
  }
  if (result.unexpected.length > 0) {
    lines.push(`Unexpected Android trace files (${result.unexpected.length}): ${result.unexpected.join(", ")}`);
  }
  for (const err of [...result.errors, ...result.identityErrors, ...result.freshnessErrors]) {
    lines.push(`Validation error: ${err}`);
  }
  lines.push(
    `Android conformance traces checked: ${result.totalExpected} expected, ${result.passed} passed, ${result.failed} failed (gitRev=${result.expectedGitRev ?? "none"}, buildId=${result.expectedBuildId ?? "none"}).`
  );
  return lines.join("\n");
}

function parseCliArgs(argv) {
  const opts = { json: false };
  let positionalTraceDir = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") {
      opts.json = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        throw new Error(`Missing value for flag ${arg}`);
      }
      i++;
      switch (arg) {
        case "--trace-dir":
          opts.traceDir = next;
          break;
        case "--inventory":
          opts.inventoryPath = next;
          break;
        case "--expected-git-rev":
          opts.expectedGitRev = next;
          break;
        case "--expected-build-id":
          opts.expectedBuildId = next;
          break;
        case "--max-age-seconds": {
          const parsed = Number(next);
          if (!Number.isFinite(parsed) || parsed < 0) {
            throw new Error(`Invalid --max-age-seconds value: ${next}`);
          }
          opts.maxAgeSeconds = parsed;
          break;
        }
        default:
          throw new Error(`Unknown CLI flag: ${arg}`);
      }
      continue;
    }

    if (positionalTraceDir !== null) {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
    positionalTraceDir = arg;
  }

  if (positionalTraceDir !== null && !opts.traceDir) {
    opts.traceDir = positionalTraceDir;
  }
  return opts;
}

function isMain() {
  return process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isMain()) {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Argument error: ${err.message}`);
    process.exit(2);
  }

  validateAndroidTracesAsync(opts)
    .then((result) => {
      if (opts.json) {
        console.log(JSON.stringify(result, null, 2));
      } else if (result.ok) {
        console.log(formatValidationReport(result));
      } else {
        console.error(formatValidationReport(result));
      }
      process.exit(result.exitCode);
    })
    .catch((err) => {
      console.error(err);
      process.exit(2);
    });
}
