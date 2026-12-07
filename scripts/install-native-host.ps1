<#
.SYNOPSIS
    Builds localpass-pc-helper and registers the Chrome/Edge Native Messaging host on Windows.
.PARAMETER ExtensionId
    Chrome/Edge extension ID (32-character ID) allowed to connect via Native Messaging.
.PARAMETER AdditionalExtensionIds
    Optional extra extension IDs (e.g., Edge extension ID if different from Chrome).
.PARAMETER Release
    Build release binary instead of debug binary.
.PARAMETER Browser
    Target browser registry: All, Chrome, or Edge. Default: All.
.PARAMETER ManifestDir
    Directory where com.localpass.helper.json will be written. Defaults to $env:LOCALAPPDATA\LocalPass.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ExtensionId,

    [Parameter(Mandatory = $false)]
    [string[]]$AdditionalExtensionIds = @(),

    [switch]$Release,

    [ValidateSet("All", "Chrome", "Edge")]
    [string]$Browser = "All",

    [string]$ManifestDir = (Join-Path $env:LOCALAPPDATA "LocalPass"),

    [string]$BinaryPath
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

if ($ExtensionId -notmatch '^[a-p]{32}$' -or @($AdditionalExtensionIds | Where-Object { $_ -notmatch '^[a-p]{32}$' }).Count -gt 0) {
    throw "Extension IDs must be 32 lowercase characters from a to p."
}
if ($BinaryPath) {
    $ExePath = (Resolve-Path -LiteralPath $BinaryPath).Path
} else {
    $ProfileDir = if ($Release) { "release" } else { "debug" }
    $CargoArgs = @("build", "--locked", "-p", "localpass-pc-helper")
    if ($Release) { $CargoArgs += "--release" }
    Push-Location $RepoRoot
    try {
        & cargo @CargoArgs
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally { Pop-Location }
    $ExePath = (Resolve-Path (Join-Path $RepoRoot "target\$ProfileDir\localpass-pc-helper.exe")).Path
}

New-Item -ItemType Directory -Path $ManifestDir -Force | Out-Null
$ManifestPath = Join-Path $ManifestDir "com.localpass.helper.json"

$Origins = New-Object System.Collections.Generic.List[string]
$Origins.Add("chrome-extension://$ExtensionId/")
foreach ($ExtraId in $AdditionalExtensionIds) {
    if (-not [string]::IsNullOrWhiteSpace($ExtraId)) {
        $Origins.Add("chrome-extension://$ExtraId/")
    }
}

$ManifestObj = [ordered]@{
    name            = "com.localpass.helper"
    description     = "LocalPass Native Messaging Helper"
    path            = $ExePath
    type            = "stdio"
    allowed_origins = $Origins
}

$ManifestJson = $ManifestObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ManifestPath, $ManifestJson, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote Native Messaging manifest: $ManifestPath" -ForegroundColor Green

$RegTargets = @()
if ($Browser -eq "All" -or $Browser -eq "Chrome") {
    $RegTargets += "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.localpass.helper"
}
if ($Browser -eq "All" -or $Browser -eq "Edge") {
    $RegTargets += "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.localpass.helper"
}

foreach ($RegKey in $RegTargets) {
    if (-not (Test-Path $RegKey)) {
        New-Item -Path $RegKey -Force | Out-Null
    }
    Set-ItemProperty -Path $RegKey -Name "(Default)" -Value $ManifestPath
    Write-Host "Registered: $RegKey -> $ManifestPath" -ForegroundColor Green
}

Write-Host "LocalPass Native Messaging host installed successfully." -ForegroundColor Cyan
