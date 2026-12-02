<#
.SYNOPSIS
    Unified LocalPass Inverted-Pyramid quality gate:
    1) Custom Guardrails linter
    2) Rust fmt + Clippy (-D warnings)
    3) Rust workspace tests (unit + property + state-machine model + binary E2E)
    4) Extension TypeScript strict check, build, and tests (unit + property)
    5) Verification report generation (docs/verification/latest-report.md)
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

try {
    Push-Location $RepoRoot

    Write-Host "=== [1/5] Running Architecture & Security Guardrails ===" -ForegroundColor Cyan
    & node scripts/guardrails.mjs
    if ($LASTEXITCODE -ne 0) { throw "guardrails failed" }
    $guardrailsStatus = "PASS"

    Write-Host "=== [2/5] Running Rust fmt & Clippy (-D warnings) ===" -ForegroundColor Cyan
    & cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt --check failed" }
    $fmtStatus = "PASS"

    & cargo clippy --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }
    $clippyStatus = "PASS"

    Write-Host "=== [3/5] Running Rust workspace tests (Unit + Property + State-Machine + E2E) ===" -ForegroundColor Cyan
    $ErrorActionPreference = "Continue"
    $rustLines = & cargo test --workspace 2>&1
    $rustExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    $rustLines | ForEach-Object { Write-Host "$_" }
    if ($rustExit -ne 0) { throw "cargo test --workspace failed" }
    $passedSum = 0
    foreach ($line in $rustLines) {
        if ("$line" -match "test result: ok\. (\d+) passed") {
            $passedSum += [int]$Matches[1]
        }
    }
    $rustTestsStatus = "PASS"
    $rustSummary = "$passedSum passed, 0 failed across unit, property, state-machine, and binary E2E suites"

    Write-Host "=== [4/5] Running Browser Extension Typecheck, Build & Tests ===" -ForegroundColor Cyan
    $ExtDir = Join-Path $RepoRoot "extension"
    Push-Location $ExtDir
    try {
        if (-not (Test-Path (Join-Path $ExtDir "node_modules"))) {
            & npm.cmd install
            if ($LASTEXITCODE -ne 0) { throw "npm.cmd install failed" }
        }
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
        $extSummary = "$extPassCount passed, 0 failed across unit and property suites"
    } finally {
        Pop-Location
    }
} finally {
    $sw.Stop()
    $dur = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    Write-Host "=== [5/5] Generating Verification Report ===" -ForegroundColor Cyan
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
        --duration $dur
    Pop-Location
}

Write-Host "All LocalPass Inverted-Pyramid quality gates PASSED!" -ForegroundColor Green
