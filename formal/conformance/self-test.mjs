#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateHygiene } from "./hygiene.mjs";
import {
  createReferenceRunner,
  deriveAndVerifyScenarios,
  runScenario,
  runScenarioBundle,
} from "./scenario-runner.mjs";
import { validateSchema } from "./schema.mjs";
import { checkTrace, formatTraceReport } from "./trace-checker.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.join(__dirname, "fixtures");

function loadJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function runHygieneUnitTests() {
  const secretCases = [
    { name: "forbidden key password", obj: { password: "x" } },
    { name: "forbidden key totpSeed", obj: { totp_seed: "x" } },
    { name: "forbidden key dek", obj: { dek: "x" } },
    { name: "LPBK recovery key pattern", obj: { note: "LPBK-ABCD-EFGH-IJKL-MNOP" } },
    { name: "Bearer token pattern", obj: { note: "Bearer abcdefgh12345678" } },
    { name: "Real non-synthetic URL", obj: { note: "https://accounts.google.com/login" } },
    { name: "Real non-synthetic email", obj: { note: "user@gmail.com" } },
    { name: "Raw base64 blob", obj: { note: "SGVsbG8td29ybGQtMTIzNDU2Nzg5MA==" } },
  ];

  for (const sc of secretCases) {
    const res = validateHygiene(sc.obj);
    assert.equal(res.ok, false, `Hygiene should reject: ${sc.name}`);
  }

  const cleanObj = {
    schemaVersion: "1.0.0",
    traceId: "clean-001",
    model: "LocalPassProtocol",
    feature: "core-protocol",
    events: [
      {
        step: 0,
        action: "SendFillRequest",
        decision: "allow",
        logicalTime: 1,
        ids: { peerId: "pc1", reqId: "1", originId: "origin-bank", targetId: "origin-bank" },
      },
    ],
  };
  assert.equal(validateHygiene(cleanObj).ok, true, "Hygiene should accept clean synthetic trace");
  assert.equal(validateSchema(cleanObj).ok, true, "Schema should accept clean synthetic trace");
  return { hygieneChecks: secretCases.length + 1 };
}

function runDirection1FixtureTests() {
  const files = fs.readdirSync(FIXTURES_DIR).filter((f) => f.endsWith(".json")).sort();
  const results = [];

  for (const file of files) {
    const trace = loadJson(path.join(FIXTURES_DIR, file));
    const report = checkTrace(trace);
    const isNegative = file.startsWith("neg-");

    if (!isNegative) {
      assert.equal(
        report.ok,
        true,
        `Valid fixture "${file}" must PASS, but failed:\n${formatTraceReport(report)}`
      );
    } else {
      assert.equal(report.ok, false, `Negative fixture "${file}" must FAIL, but passed.`);
      const expectedPhase = trace.metadata?.expectedPhase;
      const expectedStep = trace.metadata?.expectedDivergingStep;
      if (expectedPhase !== undefined) {
        assert.equal(
          report.phase,
          expectedPhase,
          `Negative fixture "${file}" expected phase "${expectedPhase}", got "${report.phase}".`
        );
      }
      if (expectedStep !== undefined) {
        assert.equal(
          report.divergingStep,
          expectedStep,
          `Negative fixture "${file}" expected divergingStep ${expectedStep}, got ${report.divergingStep}.\n${formatTraceReport(report)}`
        );
      }
    }

    results.push({
      fixture: file,
      expected: isNegative ? "FAIL" : "PASS",
      actual: report.ok ? "PASS" : "FAIL",
      phase: report.phase,
      divergingStep: report.divergingStep,
    });
  }

  return results;
}

function runDirection2ScenarioTests() {
  const bundles = deriveAndVerifyScenarios({ writeFiles: true });
  const conformingRunner = createReferenceRunner({ target: "rust" });
  const bundleReports = bundles.map((b) => runScenarioBundle(b, conformingRunner));
  for (const r of bundleReports) {
    assert.equal(r.ok, true, `Conforming runner failed bundle ${r.model}`);
  }

  // Verify first-divergence reporting on a deliberately buggy runner
  const protoBundle = bundles.find((b) => b.model === "LocalPassProtocol");
  const replayScenario = protoBundle.scenarios.find(
    (s) => s.scenarioId === "proto-refusal-replay-and-deny"
  );
  const buggyRunner = createReferenceRunner({
    target: "extension",
    faultOverride: (_sc, ev) => (ev.action === "AttackerReplay" ? { decision: "allow" } : null),
  });
  const buggyRes = runScenario(replayScenario, buggyRunner);
  assert.equal(buggyRes.ok, false, "Buggy runner accepting replay must FAIL");
  assert.equal(buggyRes.divergingStep, 2, "Buggy runner must diverge at step 2 (AttackerReplay)");
  assert.equal(buggyRes.expectedDecision, "reject");
  assert.equal(buggyRes.actualDecision, "allow");

  return {
    bundleCount: bundles.length,
    totalScenarios: bundles.reduce((acc, b) => acc + b.scenarios.length, 0),
    buggyRunnerDivergedAtStep: buggyRes.divergingStep,
  };
}

function main() {
  const start = Date.now();
  const hygiene = runHygieneUnitTests();
  const fixtures = runDirection1FixtureTests();
  const scenarios = runDirection2ScenarioTests();
  const durationMs = Date.now() - start;

  const summary = {
    ok: true,
    durationMs,
    hygiene,
    direction1Fixtures: fixtures,
    direction2Scenarios: scenarios,
  };
  console.log(JSON.stringify(summary, null, 2));
}

main();
