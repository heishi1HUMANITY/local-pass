import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const REPORT_SCRIPT = path.join(REPO_ROOT, "scripts", "generate-qa-report.mjs");
const LIB_PS1 = path.join(REPO_ROOT, "scripts", "verify-all-lib.ps1");

function resolvePowerShell() {
  const candidates =
    process.platform === "win32" ? ["powershell.exe", "pwsh"] : ["pwsh", "powershell"];
  for (const bin of candidates) {
    const probe = spawnSync(bin, ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.Major"], {
      encoding: "utf8",
    });
    if (probe.status === 0) {
      return bin;
    }
  }
  throw new Error("No PowerShell runtime (powershell.exe or pwsh) found on PATH");
}

const PS_BIN = resolvePowerShell();

function runPs(scriptBody) {
  const res = spawnSync(PS_BIN, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", scriptBody], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  return res;
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lp-verify-gate-"));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runReport(args) {
  return spawnSync(process.execPath, [REPORT_SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
}

function baseFullPassArgs(outPath) {
  return [
    "--profile", "full",
    "--guardrails", "PASS",
    "--fmt", "PASS",
    "--clippy", "PASS",
    "--rust-tests", "PASS",
    "--ext-typecheck", "PASS",
    "--ext-build", "PASS",
    "--ext-tests", "PASS",
    "--android-tests", "PASS",
    "--tla-status", "PASS",
    "--tla-model-count", "14",
    "--tlc-version", "TLC2 Version 2.19",
    "--conformance-status", "PASS",
    "--duration", "12.34",
    "--out", outPath,
  ];
}

test("generate-qa-report.mjs enforces strict full and no-android gate semantics", () => {
  withTempDir((dir) => {
    const out = path.join(dir, "report.md");

    const passRes = runReport(baseFullPassArgs(out));
    assert.equal(passRes.status, 0);
    const passText = fs.readFileSync(out, "utf8");
    assert.match(passText, /\*\*Profile\*\*:\s*`full`/);
    assert.match(passText, /\*\*Overall Gate\*\*:\s*\*\*PASS\*\*/);

    // Full profile must FAIL if Android tests are NOT_RUN, FAIL, or conformance is PARTIAL
    for (const [flag, val] of [
      ["--android-tests", "NOT_RUN"],
      ["--android-tests", "FAIL"],
      ["--conformance-status", "PARTIAL"],
    ]) {
      const args = [...baseFullPassArgs(out)];
      const idx = args.indexOf(flag);
      args[idx + 1] = val;
      const failRes = runReport(args);
      assert.equal(failRes.status, 0);
      const failText = fs.readFileSync(out, "utf8");
      assert.match(failText, /\*\*Overall Gate\*\*:\s*\*\*FAIL\*\*/, `${flag}=${val} must yield FAIL`);
    }

    // no-android profile yields PARTIAL iff non-Android layers are PASS and Android is NOT_RUN
    const noAndroidArgs = [
      "--profile", "no-android",
      "--guardrails", "PASS",
      "--fmt", "PASS",
      "--clippy", "PASS",
      "--rust-tests", "PASS",
      "--ext-typecheck", "PASS",
      "--ext-build", "PASS",
      "--ext-tests", "PASS",
      "--android-tests", "NOT_RUN",
      "--tla-status", "PASS",
      "--conformance-status", "PARTIAL",
      "--out", out,
    ];
    const partialRes = runReport(noAndroidArgs);
    assert.equal(partialRes.status, 0);
    const partialText = fs.readFileSync(out, "utf8");
    assert.match(partialText, /\*\*Overall Gate\*\*:\s*\*\*PARTIAL \(scoped: no-android — NOT a full PASS\)\*\*/);

    // no-android must FAIL if a non-Android layer is NOT_RUN
    const badPartial = [...noAndroidArgs];
    badPartial[badPartial.indexOf("--rust-tests") + 1] = "NOT_RUN";
    assert.equal(runReport(badPartial).status, 0);
    assert.match(fs.readFileSync(out, "utf8"), /\*\*Overall Gate\*\*:\s*\*\*FAIL\*\*/);
  });
});

test("generate-qa-report.mjs rejects invalid flags, profiles, statuses, and missing values", () => {
  for (const badArgs of [
    ["--profile", "bogus"],
    ["--guardrails", "GREEN"],
    ["--unknown-flag", "PASS"],
    ["--guardrails"],
    ["--guardrails", "--fmt", "PASS"],
  ]) {
    const res = runReport(badArgs);
    assert.equal(res.status, 2, `Expected exit 2 for ${badArgs.join(" ")}`);
  }
});

test("verify-all-lib.ps1 parses JUnit XML, Node tests, TLC version, and fails closed on errors", () => {
  withTempDir((dir) => {
    const xmlDir = path.join(dir, "junit");
    fs.mkdirSync(xmlDir, { recursive: true });
    fs.writeFileSync(
      path.join(xmlDir, "TEST-Sample.xml"),
      `<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="Sample" tests="5" skipped="1" failures="0" errors="0"></testsuite>\n`,
      "utf8"
    );

    const psOk = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      $j = Parse-JUnitXmlResults -ResultsDir '${xmlDir}'
      if ($j.Passed -ne 4 -or $j.Tests -ne 5 -or $j.Skipped -ne 1) { throw "Unexpected JUnit counts" }
      $n = Parse-NodeTestCounts -OutputText "# tests 10\`n# pass 10\`n# fail 0\`n# skipped 0"
      if ($n.Passed -ne 10) { throw "Unexpected Node counts" }
      $v = Parse-TlcVersion -OutputText "TLC2 Version 2.19 of 08 August 2024"
      if ($v -notmatch "2\\.19") { throw "Unexpected TLC version: $v" }
      $g = Parse-GenerationMatrixOutput -OutputText "59/59 checks returned their expected result"
      if ($g.Passed -ne 59 -or $g.Total -ne 59) { throw "Unexpected gen matrix" }
      $p = Parse-PolicyOracleOutput -OutputText "2480 reduced policies, 94 byte maps, default 157.0951 bits"
      if ($p.Policies -ne 2480 -or $p.ByteMaps -ne 94) { throw "Unexpected policy oracle" }
    `);
    assert.equal(psOk.status, 0, `PS helper test failed: ${psOk.stderr}\n${psOk.stdout}`);

    // Failing JUnit XML (failures=1) must throw
    fs.writeFileSync(
      path.join(xmlDir, "TEST-Fail.xml"),
      `<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="Fail" tests="2" skipped="0" failures="1" errors="0"></testsuite>\n`,
      "utf8"
    );
    const psFailJunit = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      Parse-JUnitXmlResults -ResultsDir '${xmlDir}'
    `);
    assert.notEqual(psFailJunit.status, 0);
  });
});

test("verify-all-lib.ps1 Invoke-AndroidUnitTests and Invoke-QaReportGeneration fail closed on non-zero exits", () => {
  withTempDir((dir) => {
    const mockGradle = path.join(dir, process.platform === "win32" ? "gradlew.bat" : "gradlew.sh");
    fs.writeFileSync(
      mockGradle,
      process.platform === "win32" ? "@echo off\r\nexit /b 1\r\n" : "#!/bin/sh\nexit 1\n",
      "utf8"
    );
    if (process.platform !== "win32") {
      fs.chmodSync(mockGradle, 0o755);
    }

    const traceDir = path.join(dir, "traces");
    const resultsDir = path.join(dir, "results");
    fs.mkdirSync(traceDir, { recursive: true });
    fs.mkdirSync(resultsDir, { recursive: true });

    const gradleFail = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      Invoke-AndroidUnitTests -RepoRoot '${dir}' -GradlewPath '${mockGradle}' -BuildId 'build:test-1' -GitRev 'git:${"a".repeat(40)}' -TraceDir '${traceDir}' -ResultsDir '${resultsDir}'
    `);
    assert.notEqual(gradleFail.status, 0);

    const failingScript = path.join(dir, "fail-report.mjs");
    fs.writeFileSync(failingScript, "process.exit(3);\n", "utf8");
    const reportFail = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      Invoke-QaReportGeneration -NodeExe '${process.execPath}' -ReportScriptPath '${failingScript}' -ReportArgs @()
    `);
    assert.notEqual(reportFail.status, 0);
  });
});

test("verify-all-lib.ps1 Resolve-AndroidSdk handles missing SDK and unescapes local.properties", () => {
  withTempDir((dir) => {
    const emptyRes = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      $env:ANDROID_HOME = ''
      $env:ANDROID_SDK_ROOT = ''
      $env:LOCALAPPDATA = '${path.join(dir, "no-localappdata")}'
      $env:USERPROFILE = '${path.join(dir, "no-profile")}'
      $sdk = Resolve-AndroidSdk -RepoRoot '${dir}'
      if ($null -ne $sdk) { throw "Expected null SDK, got $sdk" }
    `);
    assert.equal(emptyRes.status, 0, emptyRes.stderr);

    const sdkTarget = path.join(dir, "sdk-root");
    fs.mkdirSync(sdkTarget, { recursive: true });
    fs.mkdirSync(path.join(dir, "android"), { recursive: true });
    const escaped = sdkTarget.replace(/\\/g, "\\\\").replace(/:/g, "\\:");
    fs.writeFileSync(path.join(dir, "android", "local.properties"), `sdk.dir=${escaped}\n`, "utf8");

    const propsRes = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      $env:ANDROID_HOME = ''
      $env:ANDROID_SDK_ROOT = ''
      $sdk = Resolve-AndroidSdk -RepoRoot '${dir}'
      if (-not $sdk) { throw "Expected SDK from local.properties" }
    `);
    assert.equal(propsRes.status, 0, propsRes.stderr);
  });
});

test("verify-all-lib.ps1 Assert-ReportOverallGate rejects FAIL report under full profile", () => {
  withTempDir((dir) => {
    const out = path.join(dir, "latest-report.md");
    const genRes = runReport([
      "--profile", "full",
      "--guardrails", "PASS",
      "--android-tests", "NOT_RUN",
      "--out", out,
    ]);
    assert.equal(genRes.status, 0);

    const assertRes = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      Assert-ReportOverallGate -ReportPath '${out}' -Profile 'full'
    `);
    assert.notEqual(assertRes.status, 0);
  });
});
