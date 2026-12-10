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
    Directory where com.localpass.helper.chrome.json and com.localpass.helper.edge.json will be written. Defaults to $env:LOCALAPPDATA\LocalPass.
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

function Assert-LocalPathNoAdsOrUnc {
    param(
        [string]$RawPath,
        [string]$ParamName
    )
    if ([string]::IsNullOrWhiteSpace($RawPath)) {
        throw "$ParamName must not be empty."
    }
    $trimmed = $RawPath.Trim()
    if ($trimmed -match '^(?:[\\/]{2}|\\\?\?\\)') {
        throw "$ParamName must be a local path, not a UNC or network path."
    }
    if (($trimmed.Contains(':') -and $trimmed -notmatch '^[A-Za-z]:[\\/]') -or
        ($trimmed.Length -gt 2 -and $trimmed.IndexOf(':', 2) -ge 0)) {
        throw "$ParamName must not contain NTFS alternate data streams or invalid drive syntax."
    }
}

function Assert-LocalDriveAndAncestors {
    param(
        [string]$FullPath,
        [string]$ParamName,
        [bool]$RejectLeafReparse,
        [int]$Depth = 0
    )
    if ($Depth -gt 16) {
        throw "$ParamName exceeds maximum reparse-point resolution depth."
    }
    if ($FullPath -notmatch '^[A-Za-z]:\\' -or ($FullPath.Length -gt 2 -and $FullPath.IndexOf(':', 2) -ge 0)) {
        throw "$ParamName must resolve to a local drive path."
    }
    $rootPath = [System.IO.Path]::GetPathRoot($FullPath)
    $driveInfo = New-Object System.IO.DriveInfo($rootPath)
    if ($driveInfo.DriveType -in @(
        [System.IO.DriveType]::Network,
        [System.IO.DriveType]::NoRootDirectory,
        [System.IO.DriveType]::Unknown
    )) {
        throw "$ParamName must reside on a local fixed/removable drive, not a network or unknown drive."
    }

    if ($RejectLeafReparse -and (Test-Path -LiteralPath $FullPath)) {
        $leaf = Get-Item -LiteralPath $FullPath -Force
        if (($leaf.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "$ParamName must not be a symlink or reparse point."
        }
    }

    $current = if ($RejectLeafReparse) { Split-Path -Parent $FullPath } else { $FullPath }
    while (-not [string]::IsNullOrEmpty($current) -and $current -ne $rootPath) {
        if (Test-Path -LiteralPath $current) {
            $dirItem = Get-Item -LiteralPath $current -Force
            if (($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $targets = @($dirItem.Target)
                if ($targets.Count -ne 1) {
                    throw "$ParamName contains a reparse-point directory with an unresolvable target."
                }
                $targetStr = ([string]$targets[0]).Trim()
                if ($targetStr -match '^(?:\\\?\?\\|\\\\\?\\)([A-Za-z]:[\\/].*)$') {
                    $targetStr = $Matches[1]
                }
                if ([string]::IsNullOrWhiteSpace($targetStr) -or
                    $targetStr -match '^(?:[\\/]{2}|\\\?\?\\|UNC[\\/]|Volume\{)' -or
                    ($targetStr.Contains(':') -and $targetStr -notmatch '^[A-Za-z]:[\\/]') -or
                    ($targetStr.Length -gt 2 -and $targetStr.IndexOf(':', 2) -ge 0)) {
                    throw "$ParamName contains a reparse-point directory pointing to a network or non-local path."
                }
                $resolvedTarget = if ($targetStr -match '^[A-Za-z]:[\\/]') {
                    [System.IO.Path]::GetFullPath($targetStr)
                } else {
                    [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $current) $targetStr))
                }
                Assert-LocalDriveAndAncestors -FullPath $resolvedTarget -ParamName $ParamName -RejectLeafReparse $false -Depth ($Depth + 1)
            }
        }
        $parent = Split-Path -Parent $current
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

if ([string]::IsNullOrEmpty($ExtensionId) -or $ExtensionId -cnotmatch '^[a-p]{32}$') {
    throw "Extension IDs must be 32 lowercase characters from a to p."
}
foreach ($ExtraId in $AdditionalExtensionIds) {
    if ([string]::IsNullOrEmpty($ExtraId) -or $ExtraId -cnotmatch '^[a-p]{32}$') {
        throw "Extension IDs must be 32 lowercase characters from a to p."
    }
}

if ($PSBoundParameters.ContainsKey("BinaryPath")) {
    Assert-LocalPathNoAdsOrUnc -RawPath $BinaryPath -ParamName "BinaryPath"
    if ($BinaryPath -match '[*?]') {
        throw "BinaryPath must not contain wildcard characters."
    }
    $CandidateBinary = [System.IO.Path]::GetFullPath($BinaryPath)
    Assert-LocalDriveAndAncestors -FullPath $CandidateBinary -ParamName "BinaryPath" -RejectLeafReparse $true
    if (-not (Test-Path -LiteralPath $CandidateBinary -PathType Leaf)) {
        throw "BinaryPath does not exist or is not a file: $BinaryPath"
    }
    $ResolvedBinary = Resolve-Path -LiteralPath $CandidateBinary
    if ($ResolvedBinary.Provider.Name -ne "FileSystem") {
        throw "BinaryPath must resolve to a local FileSystem path."
    }
    $ExePath = $ResolvedBinary.ProviderPath
    Assert-LocalDriveAndAncestors -FullPath $ExePath -ParamName "BinaryPath" -RejectLeafReparse $true
    if ([System.IO.Path]::GetExtension($ExePath) -ine ".exe") {
        throw "BinaryPath must point to a local .exe file."
    }
} else {
    $ProfileDir = if ($Release) { "release" } else { "debug" }
    $CargoArgs = @("build", "--locked", "-p", "localpass-pc-helper")
    if ($Release) { $CargoArgs += "--release" }
    Push-Location $RepoRoot
    try {
        & cargo @CargoArgs
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally { Pop-Location }
    $ExePath = (Resolve-Path -LiteralPath (Join-Path $RepoRoot "target\$ProfileDir\localpass-pc-helper.exe")).ProviderPath
}

Assert-LocalPathNoAdsOrUnc -RawPath $ManifestDir -ParamName "ManifestDir"
if ($ManifestDir -match '[*?]') {
    throw "ManifestDir must not contain wildcard characters."
}
$ResolvedManifestDir = [System.IO.Path]::GetFullPath($ManifestDir)
Assert-LocalDriveAndAncestors -FullPath $ResolvedManifestDir -ParamName "ManifestDir" -RejectLeafReparse $false
[System.IO.Directory]::CreateDirectory($ResolvedManifestDir) | Out-Null

$Origins = New-Object System.Collections.Generic.List[string]
$SeenOrigins = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($OriginId in @($ExtensionId) + @($AdditionalExtensionIds)) {
    $OriginUri = "chrome-extension://$OriginId/"
    if ($SeenOrigins.Add($OriginUri)) {
        $Origins.Add($OriginUri)
    }
}

$Targets = @()
if ($Browser -eq "All" -or $Browser -eq "Chrome") {
    $Targets += [ordered]@{
        ManifestPath = Join-Path $ResolvedManifestDir "com.localpass.helper.chrome.json"
        RegKey       = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.localpass.helper"
    }
}
if ($Browser -eq "All" -or $Browser -eq "Edge") {
    $Targets += [ordered]@{
        ManifestPath = Join-Path $ResolvedManifestDir "com.localpass.helper.edge.json"
        RegKey       = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.localpass.helper"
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
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

foreach ($Target in $Targets) {
    [System.IO.File]::WriteAllText($Target.ManifestPath, $ManifestJson, $Utf8NoBom)
    Write-Host "Wrote Native Messaging manifest: $($Target.ManifestPath)" -ForegroundColor Green

    if (-not (Test-Path -LiteralPath $Target.RegKey)) {
        New-Item -Path $Target.RegKey -Force | Out-Null
    }
    Set-ItemProperty -LiteralPath $Target.RegKey -Name "(Default)" -Value $Target.ManifestPath
    Write-Host "Registered: $($Target.RegKey) -> $($Target.ManifestPath)" -ForegroundColor Green
}

Write-Host "LocalPass Native Messaging host installed successfully." -ForegroundColor Cyan
