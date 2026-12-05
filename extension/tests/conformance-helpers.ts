import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const SCHEMA_VERSION = "1.0.0" as const;

export type TraceDecision =
  | "allow"
  | "deny"
  | "accept"
  | "reject"
  | "timeout"
  | "cancel"
  | "complete"
  | "abort"
  | "noop"
  | "error"
  | "reset";

export interface TraceEvent {
  step: number;
  action: string;
  decision: TraceDecision;
  logicalTime: number;
  ids?: Record<string, string>;
  params?: Record<string, string | number | boolean | null>;
  expectedState?: Record<string, string | number | boolean | null>;
  metadata?: Record<string, string | number | boolean | null>;
}

export interface CanonicalTrace {
  schemaVersion: typeof SCHEMA_VERSION;
  traceId: string;
  model: string;
  feature: string;
  initialState?: Record<string, string | number | boolean | null>;
  metadata?: Record<string, string | number | boolean | null>;
  events: TraceEvent[];
}

export interface TraceCheckResult {
  ok: boolean;
  traceId: string;
  model: string;
  feature: string;
  phase: string;
  divergingStep: number | null;
  divergingEvent: TraceEvent | null;
  expectedConstraint: string | null;
  tlcDiagnostic: string | null;
  schemaErrors: unknown[];
  hygieneViolations: unknown[];
  tlcStats: {
    statesGenerated: number | null;
    distinctStates: number | null;
    depth: number | null;
    durationMs: number;
  } | null;
  summary: string;
}

export interface ScenarioBundle {
  schemaVersion: string;
  model: string;
  feature: string;
  tlcVerified: boolean;
  scenarios: Array<{
    scenarioId: string;
    category: string;
    description: string;
    tlcStatesGenerated: number;
    trace: CanonicalTrace;
    expectedOutcomes: Array<{
      step: number;
      action: string;
      expectedDecision: TraceDecision;
      expectedState: Record<string, string | number | boolean | null> | null;
    }>;
  }>;
}

export interface RunnerStepOutput {
  step: number;
  action: string;
  decision: TraceDecision;
  state: Record<string, string | number | boolean | null>;
}

export interface ScenarioRunResult {
  ok: boolean;
  scenarioId: string;
  target: string;
  divergingStep: number | null;
  expectedDecision: string | null;
  actualDecision: string | null;
  summary: string;
}

export interface ScenarioBundleRunResult {
  ok: boolean;
  model: string;
  target: string;
  passed: number;
  total: number;
  results: ScenarioRunResult[];
}

export function findRepoRoot(startDir = process.cwd()): string {
  let current = path.resolve(startDir);
  for (let i = 0; i < 6; i++) {
    if (existsSync(path.join(current, "formal", "conformance", "trace-checker.mjs"))) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  throw new Error(`Unable to locate repository root from "${startDir}".`);
}

export function runTraceChecker(trace: CanonicalTrace): TraceCheckResult {
  const repoRoot = findRepoRoot();
  const checkerPath = path.join(repoRoot, "formal", "conformance", "trace-checker.mjs");
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "localpass-ext-trace-"));
  const tracePath = path.join(tmpDir, `${trace.traceId}.json`);
  try {
    writeFileSync(tracePath, JSON.stringify(trace, null, 2), "utf8");
    const res = spawnSync(process.execPath, [checkerPath, tracePath, "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
      timeout: 30000,
    });
    if (res.error) {
      throw res.error;
    }
    const stdout = (res.stdout ?? "").trim();
    if (!stdout) {
      throw new Error(`trace-checker.mjs produced empty stdout (exit=${res.status}): ${res.stderr}`);
    }
    return JSON.parse(stdout) as TraceCheckResult;
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function loadScenarioBundle(modelName: string): ScenarioBundle {
  const repoRoot = findRepoRoot();
  const filePath = path.join(
    repoRoot,
    "formal",
    "conformance",
    "scenarios",
    `${modelName}.scenarios.json`
  );
  return JSON.parse(readFileSync(filePath, "utf8")) as ScenarioBundle;
}

export async function loadScenarioRunnerModule(): Promise<{
  runScenario: (
    scenario: ScenarioBundle["scenarios"][number],
    runner: { target: string; execute: (sc: ScenarioBundle["scenarios"][number]) => { steps: RunnerStepOutput[] } }
  ) => ScenarioRunResult;
  runScenarioBundle: (
    bundle: ScenarioBundle,
    runner: { target: string; execute: (sc: ScenarioBundle["scenarios"][number]) => { steps: RunnerStepOutput[] } }
  ) => ScenarioBundleRunResult;
}> {
  const repoRoot = findRepoRoot();
  const runnerPath = path.join(repoRoot, "formal", "conformance", "scenario-runner.mjs");
  return import(pathToFileURL(runnerPath).href);
}
