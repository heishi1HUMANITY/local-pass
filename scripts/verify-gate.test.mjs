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

test("generate-qa-report.mjs and Assert-ReportOverallGate enforce strict affected profile semantics", () => {
  withTempDir((dir) => {
    const out = path.join(dir, "affected-report.md");

    const affectedPass = runReport([
      "--profile", "affected",
      "--guardrails", "PASS",
      "--fmt", "SKIPPED",
      "--clippy", "SKIPPED",
      "--rust-tests", "SKIPPED",
      "--ext-typecheck", "PASS",
      "--ext-build", "PASS",
      "--ext-tests", "PASS",
      "--android-tests", "SKIPPED",
      "--tla-status", "SKIPPED",
      "--conformance-status", "SKIPPED",
      "--out", out,
    ]);
    assert.equal(affectedPass.status, 0);
    const reportText = fs.readFileSync(out, "utf8");
    assert.match(reportText, /\*\*Overall Gate\*\*:\s*\*\*SCOPED PASS \(profile: affected — NOT a full PASS\)\*\*/);

    const psGateOk = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      Assert-ReportOverallGate -ReportPath '${out}' -Profile 'affected'
    `);
    assert.equal(psGateOk.status, 0, psGateOk.stderr);

    // Must never satisfy full profile gate assertion
    const psFullReject = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'
      Assert-ReportOverallGate -ReportPath '${out}' -Profile 'full'
    `);
    assert.notEqual(psFullReject.status, 0);

    // affected profile must FAIL if guardrails is SKIPPED or any executed layer is FAIL/NOT_RUN
    for (const [flag, val] of [
      ["--guardrails", "SKIPPED"],
      ["--ext-tests", "FAIL"],
      ["--android-tests", "NOT_RUN"],
    ]) {
      const badArgs = [
        "--profile", "affected",
        "--guardrails", "PASS",
        "--fmt", "SKIPPED",
        "--clippy", "SKIPPED",
        "--rust-tests", "SKIPPED",
        "--ext-typecheck", "PASS",
        "--ext-build", "PASS",
        "--ext-tests", "PASS",
        "--android-tests", "SKIPPED",
        "--tla-status", "SKIPPED",
        "--conformance-status", "SKIPPED",
        "--out", out,
      ];
      badArgs[badArgs.indexOf(flag) + 1] = val;
      assert.equal(runReport(badArgs).status, 0);
      assert.match(fs.readFileSync(out, "utf8"), /\*\*Overall Gate\*\*:\s*\*\*FAIL\*\*/);
    }
  });
});

test("verify-all-lib.ps1 Convert-ChangedFilesToVerificationScope and npm lockfile stamp helpers map dependencies accurately", () => {
  withTempDir((dir) => {
    const extDir = path.join(dir, "extension");
    fs.mkdirSync(path.join(extDir, "node_modules"), { recursive: true });
    fs.writeFileSync(path.join(extDir, "package-lock.json"), '{"lockfileVersion":3,"name":"t"}\n', "utf8");
    fs.writeFileSync(path.join(extDir, "node_modules", ".package-lock.json"), "{}\n", "utf8");

    const psRes = runPs(`
      $ErrorActionPreference = 'Stop'
      . '${LIB_PS1}'

      $docsOnly = Convert-ChangedFilesToVerificationScope -ChangedFiles @('docs/DEVELOPMENT_FLOW.md', 'scripts/guardrails.mjs')
      if ($docsOnly.Rust -or $docsOnly.Extension -or $docsOnly.Android -or $docsOnly.Formal -or $docsOnly.Conformance -or -not $docsOnly.Guardrails) {
        throw "Docs/guardrails change should only trigger Guardrails"
      }

      $extOnly = Convert-ChangedFilesToVerificationScope -ChangedFiles @('extension/src/popup/popup.ts')
      if (-not $extOnly.Extension -or $extOnly.Rust -or $extOnly.Android -or $extOnly.Formal) {
        throw "Extension-only change mapped incorrectly"
      }

      $coreChange = Convert-ChangedFilesToVerificationScope -ChangedFiles @('crates/localpass-core/src/origin.rs')
      if (-not ($coreChange.Rust -and $coreChange.Extension -and $coreChange.Android -and $coreChange.Conformance) -or $coreChange.Formal) {
        throw "localpass-core change must trigger Rust, Extension, Android, and Conformance"
      }

      $androidMainChange = Convert-ChangedFilesToVerificationScope -ChangedFiles @('android/app/src/main/java/com/localpass/app/MainActivity.kt')
      if (-not ($androidMainChange.Android -and $androidMainChange.Conformance) -or $androidMainChange.Rust -or $androidMainChange.Extension -or $androidMainChange.Formal) {
        throw "Android main source change must trigger both Android and Conformance"
      }

      $memberCargoToml = Convert-ChangedFilesToVerificationScope -ChangedFiles @('crates/pc-helper/Cargo.toml')
      if (-not ($memberCargoToml.SupplyChain -and $memberCargoToml.Rust -and $memberCargoToml.Extension)) {
        throw "Member Cargo.toml change must trigger SupplyChain, Rust, and downstream Extension"
      }

      $ffiCargoToml = Convert-ChangedFilesToVerificationScope -ChangedFiles @('crates/mobile-ffi/Cargo.toml')
      if (-not ($ffiCargoToml.SupplyChain -and $ffiCargoToml.Rust -and $ffiCargoToml.Android -and $ffiCargoToml.Conformance)) {
        throw "mobile-ffi Cargo.toml change must trigger SupplyChain, Rust, Android, and Conformance"
      }

      $specChange = Convert-ChangedFilesToVerificationScope -ChangedFiles @('spec/protocol.md')
      if (-not ($specChange.SupplyChain -and $specChange.Rust -and $specChange.Extension -and $specChange.Android -and $specChange.Formal -and $specChange.Conformance)) {
        throw "spec/ change must trigger all layers"
      }

      if (Test-ExtensionNodeModulesCurrent -ExtDir '${extDir}') {
        throw "Expected un-stamped node_modules to report false"
      }
      Save-ExtensionNodeModulesStamp -ExtDir '${extDir}'
      if (-not (Test-ExtensionNodeModulesCurrent -ExtDir '${extDir}')) {
        throw "Expected stamped node_modules to report true"
      }
      [System.IO.File]::WriteAllText('${path.join(extDir, "package-lock.json")}', '{"lockfileVersion":3,"name":"changed"}')
      if (Test-ExtensionNodeModulesCurrent -ExtDir '${extDir}') {
        throw "Expected modified package-lock.json to invalidate stamp"
      }
    `);
    assert.equal(psRes.status, 0, `${psRes.stderr}\n${psRes.stdout}`);
  });
});

test("resolve-verification-scope.mjs CLI --github-output matches PowerShell scope 1:1 and fails closed on non-PR or invalid git SHAs", async () => {
  const { formatGithubOutputLines, resolveVerificationScope } = await import("./resolve-verification-scope.mjs");
  const resolverCli = path.join(REPO_ROOT, "scripts", "resolve-verification-scope.mjs");

  const cases = [
    {
      files: ["docs/FEATURE_MAP.md", "scripts/guardrails/android.mjs"],
      expect: { supplyChain: false, rust: false, extension: false, android: false, formal: false, conformance: false },
    },
    {
      files: ["android/app/src/main/java/com/localpass/app/MainActivity.kt"],
      expect: { supplyChain: false, rust: false, extension: false, android: true, formal: false, conformance: true },
    },
    {
      files: ["crates/vault/src/vault.rs"],
      expect: { supplyChain: false, rust: true, extension: false, android: true, formal: false, conformance: true },
    },
    {
      files: ["crates/mobile-ffi/src/lib.rs"],
      expect: { supplyChain: false, rust: true, extension: false, android: true, formal: false, conformance: true },
    },
    {
      files: ["crates/localpass-core/src/noise.rs"],
      expect: { supplyChain: false, rust: true, extension: true, android: true, formal: false, conformance: true },
    },
    {
      files: ["crates/pc-helper/Cargo.toml"],
      expect: { supplyChain: true, rust: true, extension: true, android: false, formal: false, conformance: false },
    },
    {
      files: ["android/app/build.gradle.kts"],
      expect: { supplyChain: true, rust: false, extension: false, android: true, formal: false, conformance: true },
    },
    {
      files: ["extension/package.json"],
      expect: { supplyChain: true, rust: false, extension: true, android: false, formal: false, conformance: false },
    },
    {
      files: ["formal/LocalPassVault.tla"],
      expect: { supplyChain: false, rust: false, extension: false, android: false, formal: true, conformance: true },
    },
    {
      files: ["formal/models.manifest.json"],
      expect: { supplyChain: false, rust: false, extension: false, android: false, formal: true, conformance: true },
    },
    {
      files: ["formal/run-tla-models.mjs"],
      expect: { supplyChain: false, rust: false, extension: false, android: false, formal: true, conformance: true },
    },
  ];

  for (const c of cases) {
    const scope = resolveVerificationScope(c.files);
    for (const [k, v] of Object.entries(c.expect)) {
      assert.equal(scope[k], v, `Mismatch on ${k} for [${c.files.join(", ")}]`);
    }
    const ghLines = formatGithubOutputLines(scope, "ci");
    assert.ok(ghLines.includes(`supply_chain=${c.expect.supplyChain}`));
    assert.ok(ghLines.includes(`conformance=${c.expect.conformance}`));
  }

  // Non-PR push event and invalid SHA diff must both fail closed to all=true in GITHUB_OUTPUT
  withTempDir((dir) => {
    const pushOut = path.join(dir, "push-out.txt");
    const pushRes = spawnSync(
      process.execPath,
      [resolverCli, "--mode", "ci", "--event", "push", "--github-output", pushOut],
      { cwd: REPO_ROOT, encoding: "utf8" }
    );
    assert.equal(pushRes.status, 0);
    const pushLines = fs.readFileSync(pushOut, "utf8").trim().split(/\r?\n/);
    assert.deepEqual(pushLines, [
      "supply_chain=true",
      "rust=true",
      "extension=true",
      "android=true",
      "formal=true",
      "conformance=true",
    ]);

    const badDiffOut = path.join(dir, "bad-diff-out.txt");
    const badDiffRes = spawnSync(
      process.execPath,
      [
        resolverCli,
        "--mode",
        "pentest",
        "--event",
        "pull_request",
        "--base",
        "deadbeef00000000000000000000000000000000",
        "--head",
        "feedface00000000000000000000000000000000",
        "--github-output",
        badDiffOut,
      ],
      { cwd: REPO_ROOT, encoding: "utf8" }
    );
    assert.equal(badDiffRes.status, 0);
    assert.deepEqual(fs.readFileSync(badDiffOut, "utf8").trim().split(/\r?\n/), [
      "protocol=true",
      "extension=true",
      "android=true",
      "pc_ipc=true",
    ]);
  });
});

test("generate-qa-report.mjs enforces honest outer-loop profile semantics", () => {
  withTempDir((dir) => {
    const out = path.join(dir, "outer-loop-report.md");
    const validOuter = [
      "--profile", "outer-loop",
      "--guardrails", "PASS",
      "--fmt", "NOT_RUN",
      "--clippy", "NOT_RUN",
      "--rust-tests", "PASS",
      "--ext-typecheck", "NOT_RUN",
      "--ext-build", "NOT_RUN",
      "--ext-tests", "NOT_RUN",
      "--android-tests", "NOT_RUN",
      "--tla-status", "NOT_RUN",
      "--conformance-status", "NOT_RUN",
      "--out", out,
    ];
    assert.equal(runReport(validOuter).status, 0);
    assert.match(fs.readFileSync(out, "utf8"), /\*\*Overall Gate\*\*:\s*\*\*SCOPED PASS \(profile: outer-loop — NOT a full PASS\)\*\*/);

    // outer-loop must FAIL if an unexecuted check is marked PASS (fabricated) or FAIL
    for (const badStatus of ["PASS", "FAIL", "UNKNOWN"]) {
      const bad = [...validOuter];
      bad[bad.indexOf("--fmt") + 1] = badStatus;
      assert.equal(runReport(bad).status, 0);
      assert.match(fs.readFileSync(out, "utf8"), /\*\*Overall Gate\*\*:\s*\*\*FAIL\*\*/, `--fmt ${badStatus} must fail outer-loop`);
    }
  });
});

test("formal/run-tla-models.mjs expands models.manifest.json and evaluates nominal/fault TLC outcomes", async () => {
  const { loadModelsManifest, expandManifestChecks, buildCheckCfg, evaluateTlcOutcome } = await import(
    "../formal/run-tla-models.mjs"
  );
  const manifest = loadModelsManifest();
  assert.equal(manifest.models.length, 15);

  const checks = expandManifestChecks(manifest);
  const nominal = checks.filter((c) => c.kind === "nominal");
  const faults = checks.filter((c) => c.kind === "fault");
  const witnesses = checks.filter((c) => c.kind === "witness");
  assert.equal(nominal.length, 19);
  assert.equal(witnesses.length, 20);
  assert.equal(faults.length, 64);

  const cfg = 'SPECIFICATION Spec\nCONSTANT Route = "pc"\nCONSTANT Fault = "none"\nINVARIANTS Safe\n';
  assert.match(buildCheckCfg(cfg, { model: "M", fault: "bad", route: "pc", witness: null }), /CONSTANT Fault = "bad"/);
  assert.match(buildCheckCfg(cfg, { model: "M", fault: null, route: "editor", witness: "Reach" }), /INVARIANTS Reach Safe/);

  assert.equal(evaluateTlcOutcome({ expect: "PASS" }, 0, "Model checking completed. No error has been found."), true);
  assert.equal(evaluateTlcOutcome({ expect: "PASS" }, 12, "Error: Invariant Safe is violated."), false);
  assert.equal(evaluateTlcOutcome({ expect: "Safe" }, 12, "Error: Invariant Safe is violated."), true);
  assert.equal(evaluateTlcOutcome({ expect: "NoReplayAdmission" }, 13, "Error: Action property NoReplayAdmission is violated."), true);
  assert.equal(evaluateTlcOutcome({ expect: "Safe" }, 0, "Model checking completed. No error has been found."), false);
});

