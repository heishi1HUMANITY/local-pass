<#
.SYNOPSIS
    Unregisters the LocalPass Chrome/Edge Native Messaging host from HKCU and optionally removes the manifest.
.PARAMETER Browser
    Target browser registry: All, Chrome, or Edge. Default: All.
.PARAMETER ManifestDir
    Directory containing com.localpass.helper.json. Defaults to $env:LOCALAPPDATA\LocalPass.
.PARAMETER KeepManifest
    If set, preserves the JSON manifest file on disk.
#>
[CmdletBinding()]
param(
    [ValidateSet("All", "Chrome", "Edge")]
    [string]$Browser = "All",

    [string]$ManifestDir = (Join-Path $env:LOCALAPPDATA "LocalPass"),

    [switch]$KeepManifest
)

$ErrorActionPreference = "Stop"

$RegTargets = @()
if ($Browser -eq "All" -or $Browser -eq "Chrome") {
    $RegTargets += "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.localpass.helper"
}
if ($Browser -eq "All" -or $Browser -eq "Edge") {
    $RegTargets += "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.localpass.helper"
}

foreach ($RegKey in $RegTargets) {
    if (Test-Path $RegKey) {
        Remove-Item -Path $RegKey -Recurse -Force
        Write-Host "Removed registry key: $RegKey" -ForegroundColor Yellow
    } else {
        Write-Host "Registry key not present: $RegKey" -ForegroundColor DarkGray
    }
}

if (-not $KeepManifest) {
    $ManifestPath = Join-Path $ManifestDir "com.localpass.helper.json"
    if (Test-Path $ManifestPath) {
        Remove-Item -Path $ManifestPath -Force
        Write-Host "Removed manifest: $ManifestPath" -ForegroundColor Yellow
    }
}

Write-Host "LocalPass Native Messaging host uninstalled." -ForegroundColor Cyan
