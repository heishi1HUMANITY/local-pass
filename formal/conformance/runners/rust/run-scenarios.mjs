#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createCommandRunner,
  runScenarioBundle,
  SCENARIOS_DIR,
} from "../../scenario-runner.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../../..");

function resolveCargo() {
  const userProfile = process.env.USERPROFILE;
  if (userProfile) {
    const candidate = path.join(userProfile, ".cargo", "bin", "cargo.exe");
    if (fs.existsSync(candidate)) return candidate;
  }
  return "cargo";
}

function buildRunnerBinary(cargoBin) {
  const res = spawnSync(
    cargoBin,
    ["build", "--locked", "-q", "-p", "localpass-e2e-tests", "--bin", "conformance_runner"],
    { cwd: REPO_ROOT, encoding: "utf8" }
  );
  if (res.status !== 0) {
    throw new Error(`Failed to build conformance_runner: ${res.stderr}`);
  }
  const exe = process.platform === "win32" ? "conformance_runner.exe" : "conformance_runner";
  const targetDir = process.env.CARGO_TARGET_DIR
    ? path.resolve(REPO_ROOT, process.env.CARGO_TARGET_DIR)
    : path.join(REPO_ROOT, "target");
  return path.join(targetDir, "debug", exe);
}

function main() {
  const cargoBin = resolveCargo();
  const runnerExe = buildRunnerBinary(cargoBin);
  const runner = createCommandRunner({
    target: "rust",
    command: runnerExe,
    args: [],
    cwd: REPO_ROOT,
  });

  const files = fs
    .readdirSync(SCENARIOS_DIR)
    .filter((f) => f.endsWith(".scenarios.json"))
    .sort();

  const reports = files.map((file) => {
    const bundle = JSON.parse(fs.readFileSync(path.join(SCENARIOS_DIR, file), "utf8"));
    return runScenarioBundle(bundle, runner);
  });

  const allOk = reports.every((r) => r.ok);
  console.log(JSON.stringify({ ok: allOk, target: "rust", bundles: reports }, null, 2));
  process.exit(allOk ? 0 : 1);
}

main();
