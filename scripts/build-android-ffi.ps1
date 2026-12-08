<#
.SYNOPSIS
    Cross-compiles localpass-core-ffi (.so) for Android ABIs (arm64-v8a, x86_64)
    with 16 KB page-size alignment and installs into android/app/src/main/jniLibs/.
#>
[CmdletBinding()]
param(
    [switch]$Release,
    [string]$NdkHome = $(if ($env:ANDROID_NDK_HOME) { $env:ANDROID_NDK_HOME } else { $env:ANDROID_NDK_ROOT })
)

$ErrorActionPreference = "Stop"
if (-not $NdkHome -or -not (Test-Path $NdkHome)) {
    throw "ANDROID_NDK_HOME or ANDROID_NDK_ROOT must point to a valid Android NDK installation."
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Prebuilt = Join-Path $NdkHome "toolchains\llvm\prebuilt"
$HostDir = Get-ChildItem -Path $Prebuilt -Directory | Select-Object -First 1 -ExpandProperty FullName
$BinDir = Join-Path $HostDir "bin"
$Profile = if ($Release) { "release" } else { "debug" }

$Targets = @(
    @{ RustTarget = "aarch64-linux-android"; Abi = "arm64-v8a"; Linker = "aarch64-linux-android29-clang.cmd"; EnvLinker = "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER" },
    @{ RustTarget = "x86_64-linux-android"; Abi = "x86_64"; Linker = "x86_64-linux-android29-clang.cmd"; EnvLinker = "CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER" }
)

Push-Location $RepoRoot
try {
    foreach ($t in $Targets) {
        $linkerPath = Join-Path $BinDir $t.Linker
        if (-not (Test-Path $linkerPath)) { throw "Missing NDK linker: $linkerPath" }
        [Environment]::SetEnvironmentVariable($t.EnvLinker, $linkerPath, "Process")
        $env:RUSTFLAGS = "-C link-arg=-Wl,-z,max-page-size=16384"

        $args = @("build", "--locked", "--target", $t.RustTarget, "-p", "localpass-core-ffi")
        if ($Release) { $args += "--release" }
        & cargo @args
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed for $($t.RustTarget)" }

        $srcSo = Join-Path $RepoRoot "target\$($t.RustTarget)\$Profile\liblocalpass_core_ffi.so"
        $dstDir = Join-Path $RepoRoot "android\app\src\main\jniLibs\$($t.Abi)"
        New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
        Copy-Item -Force $srcSo (Join-Path $dstDir "liblocalpass_core_ffi.so")
        Write-Host "Installed $($t.Abi)/liblocalpass_core_ffi.so"
    }
} finally {
    Pop-Location
}
