<#
.SYNOPSIS
    Runs full workspace Rust tests and browser extension build + unit tests.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

Write-Host "=== [1/3] Running Rust workspace tests ===" -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    & cargo test --workspace
    if ($LASTEXITCODE -ne 0) {
        throw "cargo test --workspace failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

$ExtDir = Join-Path $RepoRoot "extension"
if (Test-Path (Join-Path $ExtDir "package.json")) {
    Write-Host "=== [2/3] Building browser extension ===" -ForegroundColor Cyan
    Push-Location $ExtDir
    try {
        if (-not (Test-Path (Join-Path $ExtDir "node_modules"))) {
            & npm.cmd install
            if ($LASTEXITCODE -ne 0) {
                throw "npm.cmd install failed with exit code $LASTEXITCODE"
            }
        }
        & npm.cmd run build
        if ($LASTEXITCODE -ne 0) {
            throw "npm.cmd run build failed with exit code $LASTEXITCODE"
        }

        Write-Host "=== [3/3] Running browser extension tests ===" -ForegroundColor Cyan
        & npm.cmd test
        if ($LASTEXITCODE -ne 0) {
            throw "npm.cmd test failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "Skipping extension build/tests (extension/package.json not found)." -ForegroundColor Yellow
}

Write-Host "All LocalPass E2E & workspace checks passed!" -ForegroundColor Green
