import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { validateHygiene } from "../../hygiene.mjs";
import { validateSchema } from "../../schema.mjs";
import {
  DEFAULT_INVENTORY_PATH,
  loadExpectedInventory,
  normalizeBuildId,
  normalizeGitRev,
  validateAndroidTraces,
} from "./validate-android-traces.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VALIDATOR_CLI = path.join(__dirname, "validate-android-traces.mjs");

const TEST_GIT_HEX = "0123456789abcdef0123456789abcdef01234567";
const OTHER_GIT_HEX = "fedcba9876543210fedcba9876543210fedcba98";
const TEST_BUILD_ID = "build:20261216T000000Z-1234-deadbeef";
const NOW_MS = Date.parse("2026-12-16T01:00:00.000Z");

function schemaHygieneCheckTrace(trace) {
  const s = validateSchema(trace);
  if (!s.ok) {
    return {
      ok: false,
      traceId: trace.traceId ?? "unknown",
      model: trace.model ?? "unknown",
      feature: trace.feature ?? "unknown",
      phase: "schema",
      divergingStep: null,
      divergingEvent: null,
      expectedConstraint: s.errors[0]?.message ?? "schema",
      tlcDiagnostic: null,
      summary: `Schema failed: ${s.errors[0]?.message}`,
    };
  }
  const h = validateHygiene(trace);
  if (!h.ok) {
    return {
      ok: false,
      traceId: trace.traceId ?? "unknown",
      model: trace.model ?? "unknown",
      feature: trace.feature ?? "unknown",
      phase: "hygiene",
      divergingStep: null,
      divergingEvent: null,
      expectedConstraint: h.violations[0]?.message ?? "hygiene",
      tlcDiagnostic: null,
      summary: `Hygiene failed: ${h.violations[0]?.message}`,
    };
  }
  return {
    ok: true,
    traceId: trace.traceId,
    model: trace.model,
    feature: trace.feature,
    phase: "passed",
    divergingStep: null,
    divergingEvent: null,
    expectedConstraint: null,
    tlcDiagnostic: null,
    summary: `Mocked TLC pass for ${trace.traceId}`,
  };
}

function makeSyntheticTrace(entry, overrides = {}) {
  const base = {
    schemaVersion: "1.0.0",
    traceId: entry.traceId,
    model: entry.model,
    feature: entry.feature,
    metadata: {
      runner: "android-junit",
      gitRev: `git:${TEST_GIT_HEX}`,
      buildId: TEST_BUILD_ID,
      generatedAtUtc: "2026-12-16T00:55:00.123456Z",
    },
    events: [
      {
        step: 0,
        action: "ReceiveFillRequest",
        decision: "allow",
        logicalTime: 0,
        ids: { appId: "appA", targetId: "fields1" },
      },
    ],
  };
  return { ...base, ...overrides };
}

function withTempTraceDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lp-android-traces-"));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function populateAllExpected(dir, mutator = null) {
  const entries = loadExpectedInventory(DEFAULT_INVENTORY_PATH);
  for (const entry of entries) {
    let trace = makeSyntheticTrace(entry);
    if (mutator) {
      trace = mutator(entry, trace);
    }
    if (trace !== null) {
      fs.writeFileSync(path.join(dir, `${entry.traceId}.json`), JSON.stringify(trace, null, 2), "utf8");
    }
  }
  return entries;
}

test("normalizeGitRev and normalizeBuildId enforce canonical formats and reject secret shapes", () => {
  assert.equal(normalizeGitRev(TEST_GIT_HEX.toUpperCase()), `git:${TEST_GIT_HEX}`);
  assert.equal(normalizeGitRev(`git:${TEST_GIT_HEX}`), `git:${TEST_GIT_HEX}`);
  assert.equal(normalizeGitRev("unspecified"), null);
  assert.equal(normalizeGitRev("short"), null);

  assert.equal(normalizeBuildId("ci-42"), "build:ci-42");
  assert.equal(normalizeBuildId("run:jvm-1-2"), "run:jvm-1-2");
  assert.equal(normalizeBuildId("ABCD-EFGH-IJKL-MNOP"), null);
  assert.equal(normalizeBuildId(""), null);
});

test("provenance metadata passes real schema and hygiene while bare 40-hex fails hygiene", () => {
  const entry = loadExpectedInventory(DEFAULT_INVENTORY_PATH)[0];
  const validTrace = makeSyntheticTrace(entry);
  assert.equal(validateSchema(validTrace).ok, true);
  assert.equal(validateHygiene(validTrace).ok, true);

  const bareHexTrace = makeSyntheticTrace(entry, {
    metadata: {
      runner: "android-junit",
      gitRev: TEST_GIT_HEX,
      buildId: TEST_BUILD_ID,
      generatedAtUtc: "2026-12-16T00:55:00Z",
    },
  });
  assert.equal(validateHygiene(bareHexTrace).ok, false);

  const secretKeyTrace = makeSyntheticTrace(entry, {
    metadata: {
      runner: "android-junit",
      gitRev: `git:${TEST_GIT_HEX}`,
      buildId: TEST_BUILD_ID,
      generatedAtUtc: "2026-12-16T00:55:00Z",
      password: "x",
    },
  });
  assert.equal(validateHygiene(secretKeyTrace).ok, false);
});

test("validateAndroidTraces passes when all 18 expected traces are fresh and valid", () => {
  withTempTraceDir((dir) => {
    const entries = populateAllExpected(dir);
    assert.equal(entries.length, 18);
    const res = validateAndroidTraces({
      traceDir: dir,
      expectedGitRev: TEST_GIT_HEX,
      expectedBuildId: TEST_BUILD_ID,
      nowMs: NOW_MS,
      checkTraceFn: schemaHygieneCheckTrace,
    });
    assert.equal(res.ok, true);
    assert.equal(res.exitCode, 0);
    assert.equal(res.passed, 18);
    assert.equal(res.failed, 0);
    assert.deepEqual(res.missing, []);
    assert.deepEqual(res.unexpected, []);
  });
});

test("validateAndroidTraces fails closed on zero traces, missing traceDir, one missing trace, and extra trace", () => {
  withTempTraceDir((dir) => {
    const zeroRes = validateAndroidTraces({
      traceDir: dir,
      expectedGitRev: TEST_GIT_HEX,
      expectedBuildId: TEST_BUILD_ID,
      nowMs: NOW_MS,
      checkTraceFn: schemaHygieneCheckTrace,
    });
    assert.equal(zeroRes.ok, false);
    assert.equal(zeroRes.exitCode, 1);
    assert.equal(zeroRes.missing.length, 18);
  });

  const missingDirRes = validateAndroidTraces({
    traceDir: path.join(os.tmpdir(), "nonexistent-lp-trace-dir-102"),
    expectedGitRev: TEST_GIT_HEX,
    expectedBuildId: TEST_BUILD_ID,
    nowMs: NOW_MS,
    checkTraceFn: schemaHygieneCheckTrace,
  });
  assert.equal(missingDirRes.ok, false);
  assert.equal(missingDirRes.exitCode, 2);

  withTempTraceDir((dir) => {
    populateAllExpected(dir, (entry, trace) =>
      entry.traceId === "android-feat08-save-admission" ? null : trace
    );
    const oneMissing = validateAndroidTraces({
      traceDir: dir,
      expectedGitRev: TEST_GIT_HEX,
      expectedBuildId: TEST_BUILD_ID,
      nowMs: NOW_MS,
      checkTraceFn: schemaHygieneCheckTrace,
    });
    assert.equal(oneMissing.ok, false);
    assert.deepEqual(oneMissing.missing, ["android-feat08-save-admission"]);
  });

  withTempTraceDir((dir) => {
    populateAllExpected(dir);
    fs.writeFileSync(path.join(dir, "unexpected-stale.JSON"), "{}", "utf8");
    const extraRes = validateAndroidTraces({
      traceDir: dir,
      expectedGitRev: TEST_GIT_HEX,
      expectedBuildId: TEST_BUILD_ID,
      nowMs: NOW_MS,
      checkTraceFn: schemaHygieneCheckTrace,
    });
    assert.equal(extraRes.ok, false);
    assert.deepEqual(extraRes.unexpected, ["unexpected-stale.JSON"]);
  });
});

test("validateAndroidTraces rejects stale gitRev, stale buildId, unspecified provenance, expired/future timestamp, and identity mismatch", () => {
  const cases = [
    {
      name: "stale gitRev",
      mutator: (entry, trace) =>
        entry.traceId === "android-feat01-qr-pairing-success"
          ? { ...trace, metadata: { ...trace.metadata, gitRev: `git:${OTHER_GIT_HEX}` } }
          : trace,
      expectField: "freshnessErrors",
    },
    {
      name: "stale buildId",
      mutator: (entry, trace) =>
        entry.traceId === "android-feat01-qr-pairing-success"
          ? { ...trace, metadata: { ...trace.metadata, buildId: "build:old-run" } }
          : trace,
      expectField: "freshnessErrors",
    },
    {
      name: "git:unspecified",
      mutator: (entry, trace) =>
        entry.traceId === "android-feat01-qr-pairing-success"
          ? { ...trace, metadata: { ...trace.metadata, gitRev: "git:unspecified" } }
          : trace,
      expectField: "freshnessErrors",
    },
    {
      name: "expired generatedAtUtc",
      mutator: (entry, trace) =>
        entry.traceId === "android-feat01-qr-pairing-success"
          ? { ...trace, metadata: { ...trace.metadata, generatedAtUtc: "2026-12-15T20:00:00Z" } }
          : trace,
      expectField: "freshnessErrors",
    },
    {
      name: "future generatedAtUtc",
      mutator: (entry, trace) =>
        entry.traceId === "android-feat01-qr-pairing-success"
          ? { ...trace, metadata: { ...trace.metadata, generatedAtUtc: "2026-12-16T01:05:00Z" } }
          : trace,
      expectField: "freshnessErrors",
    },
    {
      name: "model mismatch",
      mutator: (entry, trace) =>
        entry.traceId === "android-feat01-qr-pairing-success"
          ? { ...trace, model: "LocalPassProtocol" }
          : trace,
      expectField: "identityErrors",
    },
  ];

  for (const c of cases) {
    withTempTraceDir((dir) => {
      populateAllExpected(dir, c.mutator);
      const res = validateAndroidTraces({
        traceDir: dir,
        expectedGitRev: TEST_GIT_HEX,
        expectedBuildId: TEST_BUILD_ID,
        nowMs: NOW_MS,
        checkTraceFn: schemaHygieneCheckTrace,
      });
      assert.equal(res.ok, false, `Expected failure for ${c.name}`);
      assert.ok(res[c.expectField].length > 0, `Expected ${c.expectField} for ${c.name}`);
    });
  }
});

test("CLI rejects missing --expected-build-id / unknown flags with exit 2 and emits pure JSON with --json", () => {
  withTempTraceDir((dir) => {
    const envWithoutBuildId = { ...process.env };
    delete envWithoutBuildId.LOCALPASS_CONFORMANCE_BUILD_ID;

    const missingBuild = spawnSync(process.execPath, [VALIDATOR_CLI, dir, "--json"], {
      encoding: "utf8",
      env: envWithoutBuildId,
    });
    assert.equal(missingBuild.status, 2);
    const parsed = JSON.parse(missingBuild.stdout);
    assert.equal(parsed.ok, false);

    const unknownFlag = spawnSync(
      process.execPath,
      [VALIDATOR_CLI, dir, "--expected-build-id", TEST_BUILD_ID, "--bogus-flag", "1"],
      { encoding: "utf8" }
    );
    assert.equal(unknownFlag.status, 2);
  });
});

if (process.env.LOCALPASS_REQUIRE_REAL_TLC === "1") {
  test("real TLC checkTrace verifies a valid Android trace and rejects an invalid transition", () => {
    withTempTraceDir((rootDir) => {
      const dir = path.join(rootDir, "traces");
      fs.mkdirSync(dir, { recursive: true });
      const entries = loadExpectedInventory(DEFAULT_INVENTORY_PATH);
      const nowIso = new Date().toISOString();
      const validById = new Map();
      for (const entry of entries) {
        validById.set(entry.traceId, entry);
      }

      // Build a minimal 1-model inventory outside traceDir pointing to a real LocalPassAndroidAutofill trace
      const customInventory = path.join(rootDir, "inventory.json");
      fs.writeFileSync(
        customInventory,
        JSON.stringify({
          schemaVersion: "1.0.0",
          runner: "android",
          traces: [validById.get("android-feat07-native-autofill-success")],
        }),
        "utf8"
      );

      const tracePath = path.join(dir, "android-feat07-native-autofill-success.json");
      const realTrace = {
        schemaVersion: "1.0.0",
        traceId: "android-feat07-native-autofill-success",
        model: "LocalPassAndroidAutofill",
        feature: "FEAT-07",
        metadata: {
          runner: "android-junit",
          gitRev: `git:${TEST_GIT_HEX}`,
          buildId: TEST_BUILD_ID,
          generatedAtUtc: nowIso,
        },
        events: [
          {
            step: 0,
            action: "ReceiveFillRequest",
            decision: "allow",
            logicalTime: 0,
            ids: { appId: "appA", targetId: "fields1" },
            params: { cert: "cert1" },
          },
          { step: 1, action: "LaunchFillActivity", decision: "allow", logicalTime: 0 },
          { step: 2, action: "BiometricApprove", decision: "allow", logicalTime: 0 },
          { step: 3, action: "DeliverCredential", decision: "complete", logicalTime: 0 },
        ],
      };
      fs.writeFileSync(tracePath, JSON.stringify(realTrace, null, 2), "utf8");

      const passRes = validateAndroidTraces({
        traceDir: dir,
        inventoryPath: customInventory,
        expectedGitRev: TEST_GIT_HEX,
        expectedBuildId: TEST_BUILD_ID,
      });
      assert.equal(passRes.ok, true, `Real TLC validation failed: ${JSON.stringify(passRes.reports)}`);

      // Now deliver without BiometricApprove -> TLC must reject
      const badTrace = {
        ...realTrace,
        events: [
          realTrace.events[0],
          realTrace.events[1],
          { step: 2, action: "DeliverCredential", decision: "complete", logicalTime: 0 },
        ],
      };
      fs.writeFileSync(tracePath, JSON.stringify(badTrace, null, 2), "utf8");
      const failRes = validateAndroidTraces({
        traceDir: dir,
        inventoryPath: customInventory,
        expectedGitRev: TEST_GIT_HEX,
        expectedBuildId: TEST_BUILD_ID,
      });
      assert.equal(failRes.ok, false);
      assert.equal(failRes.reports[0]?.phase, "tlc");
    });
  });
}
