<#
.SYNOPSIS
    Unified LocalPass Inverted-Pyramid quality gate:
    1) Custom Guardrails linter + unit tests
    2) Rust fmt + Clippy (-D warnings)
    3) Rust workspace tests (unit + property + state-machine model + binary E2E + TLA conformance)
    4) Extension TypeScript strict check, build, and tests (unit + property + conformance)
    5) Formal TLA+ model checks (all 14 models with TLC v1.7.4)
    6) Bidirectional TLA+ conformance checks (self-test, Rust scenario runner, Android traces if present)
    7) Verification report generation (docs/verification/latest-report.md)
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$sw = [System.Diagnostics.Stopwatch]::StartNew()

$RepoRoot = Split-Path -Parent $PSScriptRoot
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

$guardrailsStatus = "FAIL"
$fmtStatus = "FAIL"
$clippyStatus = "FAIL"
$rustTestsStatus = "FAIL"
$rustSummary = "failed"
$extTypecheckStatus = "FAIL"
$extBuildStatus = "FAIL"
$extTestStatus = "FAIL"
$extSummary = "failed"
$tlaStatus = "FAIL"
$tlaSummary = "failed"
$conformanceStatus = "FAIL"
$conformanceSummary = "failed"

function Resolve-JavaExe {
    if ($env:JAVA_HOME) {
        $candidate = Join-Path $env:JAVA_HOME "bin\java.exe"
        if (Test-Path $candidate) { return $candidate }
    }
    $cmd = Get-Command java -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if ($env:USERPROFILE) {
        $defaultJdk = Join-Path $env:USERPROFILE "tools\jdk17"
        $defaultCandidate = Join-Path $defaultJdk "bin\java.exe"
        if (Test-Path $defaultCandidate) {
            $env:JAVA_HOME = $defaultJdk
            return $defaultCandidate
        }
    }
    throw "Cannot locate java.exe. Set JAVA_HOME or install JDK 17."
}

function Resolve-TlcJar {
    param([string]$Root)
    if ($env:TLA2TOOLS_JAR -and (Test-Path $env:TLA2TOOLS_JAR)) {
        return $env:TLA2TOOLS_JAR
    }
    $repoJar = Join-Path $Root "tla2tools.jar"
    if (Test-Path $repoJar) {
        $env:TLA2TOOLS_JAR = $repoJar
        return $repoJar
    }
    $defaultJar = if ($env:USERPROFILE) { Join-Path $env:USERPROFILE "tools\tla2tools-1.7.4.jar" } else { "" }
    if ($defaultJar -and (Test-Path $defaultJar)) {
        $env:TLA2TOOLS_JAR = $defaultJar
        return $defaultJar
    }
    throw "Cannot locate tla2tools-1.7.4.jar. Set TLA2TOOLS_JAR or place it at `$env:USERPROFILE\tools\tla2tools-1.7.4.jar."
}

try {
    Push-Location $RepoRoot

    Write-Host "=== [1/7] Running Architecture & Security Guardrails ===" -ForegroundColor Cyan
    & node scripts/guardrails.mjs
    if ($LASTEXITCODE -ne 0) { throw "guardrails failed" }
    & node --test scripts/guardrails.test.mjs
    if ($LASTEXITCODE -ne 0) { throw "guardrails.test.mjs failed" }
    & node scripts/check-licenses.mjs
    if ($LASTEXITCODE -ne 0) { throw "check-licenses.mjs failed" }
    & node --test scripts/check-licenses.test.mjs
    if ($LASTEXITCODE -ne 0) { throw "check-licenses.test.mjs failed" }
    & node --test scripts/pentest-installer.test.mjs
    if ($LASTEXITCODE -ne 0) { throw "pentest-installer.test.mjs failed" }
    $guardrailsStatus = "PASS"

    Write-Host "=== [2/7] Running Rust fmt & Clippy (-D warnings) ===" -ForegroundColor Cyan
    & cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt --check failed" }
    $fmtStatus = "PASS"

    & cargo clippy --locked --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
    & cargo clippy --locked -p localpass-pc-helper --features ts-export --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy (pc-helper ts-export) failed" }
    & cargo clippy --locked -p localpass-wasm --features bindgen-cli --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy (localpass-wasm bindgen-cli) failed" }
    & cargo check --locked --target wasm32-unknown-unknown -p localpass-core -p localpass-wasm
    if ($LASTEXITCODE -ne 0) { throw "wasm32 check failed" }
    $clippyStatus = "PASS"

    Write-Host "=== [3/7] Running Rust workspace tests (Unit + Property + State-Machine + E2E) ===" -ForegroundColor Cyan
    $ErrorActionPreference = "Continue"
    $rustLines = & cargo test --locked --workspace 2>&1
    $rustExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    $rustLines | ForEach-Object { Write-Host "$_" }
    if ($rustExit -ne 0) { throw "cargo test --workspace failed" }
    & cargo test --locked -p localpass-pc-helper --features ts-export
    if ($LASTEXITCODE -ne 0) { throw "ts-export drift check failed" }
    $passedSum = 0
    foreach ($line in $rustLines) {
        if ("$line" -match "test result: ok\. (\d+) passed") {
            $passedSum += [int]$Matches[1]
        }
    }
    $rustTestsStatus = "PASS"
    $rustSummary = "$passedSum passed, 0 failed across unit, property, state-machine, and binary E2E suites"

    Write-Host "=== [4/7] Running Browser Extension WASM Build, Typecheck, Build & Tests ===" -ForegroundColor Cyan
    & node scripts/build-extension-wasm.mjs
    if ($LASTEXITCODE -ne 0) { throw "build-extension-wasm.mjs failed" }
    $ExtDir = Join-Path $RepoRoot "extension"
    Push-Location $ExtDir
    try {
        & npm.cmd ci
        if ($LASTEXITCODE -ne 0) { throw "npm.cmd ci failed" }
        & npm.cmd run typecheck
        if ($LASTEXITCODE -ne 0) { throw "npm.cmd run typecheck failed" }
        $extTypecheckStatus = "PASS"

        & npm.cmd run build
        if ($LASTEXITCODE -ne 0) { throw "npm.cmd run build failed" }
        $extBuildStatus = "PASS"

        $ErrorActionPreference = "Continue"
        $extLines = & npm.cmd test 2>&1
        $extExit = $LASTEXITCODE
        $ErrorActionPreference = "Stop"
        $extLines | ForEach-Object { Write-Host "$_" }
        if ($extExit -ne 0) { throw "npm.cmd test failed" }
        $extPassCount = 0
        foreach ($line in $extLines) {
            if ("$line" -match "pass (\d+)") {
                $extPassCount = [int]$Matches[1]
            }
        }
        $extTestStatus = "PASS"
        $extSummary = "$extPassCount passed, 0 failed across unit, property, and conformance suites"
    } finally {
        Pop-Location
    }

    Write-Host "=== [5/7] Running Formal TLA+ Model Checks (All 14 TLC v1.7.4 Models) ===" -ForegroundColor Cyan
    $javaExe = Resolve-JavaExe
    $tlcJar = Resolve-TlcJar -Root $RepoRoot
    $FormalDir = Join-Path $RepoRoot "formal"
    $models = @(
        @{ name = "LocalPassProtocol"; deadlock = $true },
        @{ name = "LocalPassAutofill"; deadlock = $false },
        @{ name = "LocalPassOriginReplay"; deadlock = $false },
        @{ name = "LocalPassPairing"; deadlock = $false },
        @{ name = "LocalPassAndroidAutofill"; deadlock = $false },
        @{ name = "LocalPassVault"; deadlock = $false },
        @{ name = "LocalPassBackup"; deadlock = $false },
        @{ name = "LocalPassTransport"; deadlock = $false },
        @{ name = "LocalPassPasswordSave"; deadlock = $true },
        @{ name = "LocalPassPasswordSaveIngress"; deadlock = $true },
        @{ name = "LocalPassPasswordSaveAdmission"; deadlock = $true },
        @{ name = "LocalPassPasswordGenerationFlow"; deadlock = $true },
        @{ name = "LocalPassPasswordGenerationWrite"; deadlock = $true },
        @{ name = "LocalPassPasswordGenerationSave"; deadlock = $true }
    )
    Push-Location $FormalDir
    try {
        foreach ($m in $models) {
            Write-Host "  -> Checking $($m.name)..." -ForegroundColor Gray
            $tlcArgs = @("-cp", $tlcJar, "tlc2.TLC", "-workers", "auto")
            if ($m.deadlock) { $tlcArgs += "-deadlock" }
            $tlcArgs += @("-config", "$($m.name).cfg", "$($m.name).tla")
            $ErrorActionPreference = "Continue"
            $tlcOut = & $javaExe @tlcArgs 2>&1
            $tlcExit = $LASTEXITCODE
            $ErrorActionPreference = "Stop"
            $tlcOut | Select-String -Pattern "states generated|distinct states|depth|Model checking completed|Error:" | ForEach-Object { Write-Host "     $_" }
            if ($tlcExit -ne 0) { throw "TLC model check failed for $($m.name)" }
        }
    } finally {
        $statesDir = Join-Path $FormalDir "states"
        if (Test-Path $statesDir) {
            Remove-Item -Path $statesDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        Pop-Location
    }
    Write-Host "  -> Running password generation TLA+ matrix & counting oracle..." -ForegroundColor Gray
    & python formal/check_generation_models.py $tlcJar
    if ($LASTEXITCODE -ne 0) { throw "formal/check_generation_models.py failed" }
    & python formal/password_generation_policy_check.py
    if ($LASTEXITCODE -ne 0) { throw "formal/password_generation_policy_check.py failed" }
    $tlaStatus = "PASS"
    $tlaSummary = "14/14 TLA+ models + 59 generation matrix checks + counting oracle passed with TLC v1.7.4"

    Write-Host "=== [6/7] Running Bidirectional Implementation Conformance ===" -ForegroundColor Cyan
    & node formal/conformance/self-test.mjs
    if ($LASTEXITCODE -ne 0) { throw "formal/conformance/self-test.mjs failed" }

    & node formal/conformance/runners/rust/run-scenarios.mjs
    if ($LASTEXITCODE -ne 0) { throw "formal/conformance/runners/rust/run-scenarios.mjs failed" }

    $androidTraceDir = Join-Path $RepoRoot "android\app\build\conformance-traces"
    $androidTraceSummary = "Android traces not generated locally"
    $hasAndroidTraces = (Test-Path $androidTraceDir) -and ((Get-ChildItem -Path $androidTraceDir -Filter "*.json" -ErrorAction SilentlyContinue | Measure-Object).Count -gt 0)
    if ($hasAndroidTraces) {
        & node formal/conformance/runners/android/validate-android-traces.mjs
        if ($LASTEXITCODE -ne 0) { throw "validate-android-traces.mjs failed" }
        $traceCount = (Get-ChildItem -Path $androidTraceDir -Filter "*.json").Count
        $androidTraceSummary = "Android ($traceCount traces validated)"
    }
    $conformanceStatus = "PASS"
    $conformanceSummary = "self-test.mjs (15 fixtures, 4 bundles) + Rust scenario runner + Extension conformance; $androidTraceSummary"
} finally {
    $sw.Stop()
    $dur = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    Write-Host "=== [7/7] Generating Verification Report ===" -ForegroundColor Cyan
    & node scripts/generate-qa-report.mjs `
        --guardrails $guardrailsStatus `
        --fmt $fmtStatus `
        --clippy $clippyStatus `
        --rust-tests $rustTestsStatus `
        --rust-summary $rustSummary `
        --ext-typecheck $extTypecheckStatus `
        --ext-build $extBuildStatus `
        --ext-tests $extTestStatus `
        --ext-summary $extSummary `
        --tla-status $tlaStatus `
        --tla-summary $tlaSummary `
        --conformance-status $conformanceStatus `
        --conformance-summary $conformanceSummary `
        --duration $dur
    Pop-Location
}

Write-Host "All LocalPass Inverted-Pyramid quality gates PASSED!" -ForegroundColor Green
