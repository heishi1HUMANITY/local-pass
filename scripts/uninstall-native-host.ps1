<#
.SYNOPSIS
    Unregisters the LocalPass Chrome/Edge Native Messaging host from HKCU and optionally removes the manifest.
.PARAMETER Browser
    Target browser registry: All, Chrome, or Edge. Default: All.
.PARAMETER ManifestDir
    Directory containing com.localpass.helper.chrome.json and com.localpass.helper.edge.json. Defaults to $env:LOCALAPPDATA\LocalPass.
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

$ChromeRegKey = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.localpass.helper"
$EdgeRegKey = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.localpass.helper"

$Targets = @()
if ($Browser -eq "All" -or $Browser -eq "Chrome") {
    $Targets += [ordered]@{
        RegKey       = $ChromeRegKey
        ManifestName = "com.localpass.helper.chrome.json"
    }
}
if ($Browser -eq "All" -or $Browser -eq "Edge") {
    $Targets += [ordered]@{
        RegKey       = $EdgeRegKey
        ManifestName = "com.localpass.helper.edge.json"
    }
}

foreach ($Target in $Targets) {
    if (Test-Path -LiteralPath $Target.RegKey) {
        Remove-Item -LiteralPath $Target.RegKey -Recurse -Force
        Write-Host "Removed registry key: $($Target.RegKey)" -ForegroundColor Yellow
    } else {
        Write-Host "Registry key not present: $($Target.RegKey)" -ForegroundColor DarkGray
    }
}

if (-not $KeepManifest) {
    if ([string]::IsNullOrWhiteSpace($ManifestDir) -or $ManifestDir -match '[*?]' -or $ManifestDir.Trim() -match '^(?:[\\/]{2}|\\\?\?\\)') {
        throw "ManifestDir must be a valid local directory path."
    }
    $ResolvedManifestDir = [System.IO.Path]::GetFullPath($ManifestDir)
    foreach ($Target in $Targets) {
        $ManifestPath = Join-Path $ResolvedManifestDir $Target.ManifestName
        if (Test-Path -LiteralPath $ManifestPath) {
            Remove-Item -LiteralPath $ManifestPath -Force
            Write-Host "Removed manifest: $ManifestPath" -ForegroundColor Yellow
        }
    }

    $LegacyManifestPath = Join-Path $ResolvedManifestDir "com.localpass.helper.json"
    if (Test-Path -LiteralPath $LegacyManifestPath) {
        $RemoveLegacy = $Browser -eq "All"
        if (-not $RemoveLegacy) {
            $OtherRegKey = if ($Browser -eq "Chrome") { $EdgeRegKey } else { $ChromeRegKey }
            if (-not (Test-Path -LiteralPath $OtherRegKey)) {
                $RemoveLegacy = $true
            } else {
                $OtherDefault = (Get-ItemProperty -LiteralPath $OtherRegKey -Name "(Default)" -ErrorAction SilentlyContinue)."(Default)"
                if ($OtherDefault -ne $LegacyManifestPath) {
                    $RemoveLegacy = $true
                }
            }
        }
        if ($RemoveLegacy) {
            Remove-Item -LiteralPath $LegacyManifestPath -Force
            Write-Host "Removed legacy manifest: $LegacyManifestPath" -ForegroundColor Yellow
        }
    }
}

Write-Host "LocalPass Native Messaging host uninstalled." -ForegroundColor Cyan
