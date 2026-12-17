Set-StrictMode -Version Latest

function Test-IsWindowsPlatform {
    if ($env:OS -eq "Windows_NT") {
        return $true
    }
    if ($PSVersionTable.PSVersion.Major -ge 6 -and $IsWindows) {
        return $true
    }
    return $false
}

function Resolve-NpmExe {
    if (Test-IsWindowsPlatform) {
        return "npm.cmd"
    }
    return "npm"
}

function Resolve-PythonExe {
    foreach ($cand in @("python", "python3")) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if ($cmd) {
            return $cmd.Source
        }
    }
    return "python"
}

function Resolve-GradlewPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )
    if (Test-IsWindowsPlatform) {
        return (Join-Path $RepoRoot "android\gradlew.bat")
    }
    return (Join-Path $RepoRoot "android/gradlew")
}

function Escape-ProcessArguments {
    param(
        [string[]]$Arguments = @()
    )
    $escapedArgs = @()
    foreach ($arg in $Arguments) {
        if ($null -eq $arg -or $arg -eq "") {
            $escapedArgs += '""'
        } elseif ($arg -match '[\s"]') {
            $q = $arg -replace '(\\*)"', '$1$1\"'
            $q = $q -replace '(\\+)$', '$1$1'
            $escapedArgs += ('"' + $q + '"')
        } else {
            $escapedArgs += $arg
        }
    }
    return ($escapedArgs -join " ")
}

function Invoke-ExternalCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $false)]
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $false)]
        [string]$WorkingDirectory = "",
        [Parameter(Mandatory = $false)]
        [switch]$StreamOutput,
        [Parameter(Mandatory = $false)]
        [switch]$ShowOutputOnFailure
    )

    $resolvedExe = $FilePath
    if (-not (Test-Path -LiteralPath $resolvedExe -PathType Leaf)) {
        $cmd = Get-Command $FilePath -ErrorAction SilentlyContinue
        if ($cmd) {
            $resolvedExe = $cmd.Source
        }
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $resolvedExe
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    if ($WorkingDirectory) {
        $psi.WorkingDirectory = $WorkingDirectory
    }
    $psi.Arguments = Escape-ProcessArguments -Arguments $Arguments

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    [void]$proc.Start()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    [System.Threading.Tasks.Task]::WaitAll(@([System.Threading.Tasks.Task]$outTask, [System.Threading.Tasks.Task]$errTask))

    $stdout = $outTask.Result
    $stderr = $errTask.Result
    $exitCode = $proc.ExitCode
    $proc.Dispose()

    $shouldPrint = $StreamOutput -or ($ShowOutputOnFailure -and $exitCode -ne 0)
    if ($shouldPrint) {
        if ($stdout) { Write-Host $stdout.TrimEnd("`r", "`n") }
        if ($stderr) { Write-Host $stderr.TrimEnd("`r", "`n") }
    }

    $combined = ($stdout + "`n" + $stderr).Trim()
    return [pscustomobject]@{
        ExitCode = $exitCode
        StdOut   = $stdout
        StdErr   = $stderr
        Combined = $combined
    }
}

function Get-JavaExeNames {
    if (Test-IsWindowsPlatform) {
        return @{ Java = "java.exe"; Javac = "javac.exe" }
    }
    return @{ Java = "java"; Javac = "javac" }
}

function Test-JdkDirectory {
    param(
        [Parameter(Mandatory = $true)]
        [string]$JdkHome
    )
    if (-not $JdkHome -or -not (Test-Path -LiteralPath $JdkHome -PathType Container)) {
        return $null
    }
    $names = Get-JavaExeNames
    $javaExe = Join-Path (Join-Path $JdkHome "bin") $names.Java
    $javacExe = Join-Path (Join-Path $JdkHome "bin") $names.Javac
    if (-not (Test-Path -LiteralPath $javaExe -PathType Leaf)) { return $null }
    if (-not (Test-Path -LiteralPath $javacExe -PathType Leaf)) { return $null }

    $verRes = Invoke-ExternalCommand -FilePath $javaExe -Arguments @("-version")
    if ($verRes.ExitCode -ne 0) { return $null }
    if ($verRes.Combined -match 'version\s+"(\d+)(?:\.(\d+))?') {
        $major = [int]$Matches[1]
        if ($major -eq 1 -and $Matches[2]) {
            $major = [int]$Matches[2]
        }
        if ($major -lt 17) {
            return $null
        }
    } else {
        return $null
    }

    return [pscustomobject]@{
        JdkHome = (Resolve-Path -LiteralPath $JdkHome).Path
        JavaExe = (Resolve-Path -LiteralPath $javaExe).Path
    }
}

function Resolve-JavaExe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [switch]$AllowMissing
    )

    $candidates = New-Object System.Collections.Generic.List[string]
    if ($env:JAVA_HOME) {
        $candidates.Add($env:JAVA_HOME)
    }
    $cmd = Get-Command java -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) {
        $resolvedCmd = $cmd.Source
        $item = Get-Item -LiteralPath $resolvedCmd -ErrorAction SilentlyContinue
        if ($item -and $item.Target) {
            $targetPath = if ($item.Target -is [array]) { $item.Target[0] } else { $item.Target }
            if (Test-Path -LiteralPath $targetPath) {
                $resolvedCmd = (Resolve-Path -LiteralPath $targetPath).Path
            }
        }
        $binDir = Split-Path -Parent $resolvedCmd
        $maybeHome = Split-Path -Parent $binDir
        if ($maybeHome) {
            $candidates.Add($maybeHome)
        }
    }
    if ($env:USERPROFILE) {
        $candidates.Add((Join-Path $env:USERPROFILE "tools\jdk17"))
    }

    foreach ($cand in $candidates) {
        $validated = Test-JdkDirectory -JdkHome $cand
        if ($null -ne $validated) {
            $env:JAVA_HOME = $validated.JdkHome
            return $validated.JavaExe
        }
    }

    if ($AllowMissing) {
        return $null
    }
    throw "Cannot locate JDK 17+ (bin/java + bin/javac). Set JAVA_HOME or install JDK 17."
}

function Unescape-JavaPropertyPath {
    param([string]$Raw)
    if ($null -eq $Raw) { return "" }
    $val = $Raw.Trim()
    $val = $val -replace '\\:', ':'
    $val = $val -replace '\\\\', '\'
    return $val
}

function Resolve-AndroidSdk {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )

    $candidates = New-Object System.Collections.Generic.List[string]
    if ($env:ANDROID_HOME) { $candidates.Add($env:ANDROID_HOME) }
    if ($env:ANDROID_SDK_ROOT) { $candidates.Add($env:ANDROID_SDK_ROOT) }

    $localProps = Join-Path (Join-Path $RepoRoot "android") "local.properties"
    if (Test-Path -LiteralPath $localProps -PathType Leaf) {
        $lines = Get-Content -LiteralPath $localProps -Encoding UTF8
        foreach ($line in $lines) {
            if ($line -match '^\s*sdk\.dir\s*=\s*(.+)$') {
                $unescaped = Unescape-JavaPropertyPath -Raw $Matches[1]
                if ($unescaped) {
                    $candidates.Add($unescaped)
                }
            }
        }
    }

    if ($env:USERPROFILE) {
        $candidates.Add((Join-Path $env:USERPROFILE "tools\android-sdk"))
    }
    if ($env:LOCALAPPDATA) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Android\Sdk"))
    }

    foreach ($cand in $candidates) {
        if ($cand -and (Test-Path -LiteralPath $cand -PathType Container)) {
            $resolved = (Resolve-Path -LiteralPath $cand).Path
            $env:ANDROID_HOME = $resolved
            $env:ANDROID_SDK_ROOT = $resolved
            return $resolved
        }
    }

    return $null
}

function Resolve-TlcJar {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Root
    )
    if ($env:TLA2TOOLS_JAR -and (Test-Path -LiteralPath $env:TLA2TOOLS_JAR -PathType Leaf)) {
        return $env:TLA2TOOLS_JAR
    }
    $repoJar = Join-Path $Root "tla2tools.jar"
    if (Test-Path -LiteralPath $repoJar -PathType Leaf) {
        $env:TLA2TOOLS_JAR = $repoJar
        return $repoJar
    }
    if ($env:USERPROFILE) {
        $defaultJar = Join-Path $env:USERPROFILE "tools\tla2tools-1.7.4.jar"
        if (Test-Path -LiteralPath $defaultJar -PathType Leaf) {
            $env:TLA2TOOLS_JAR = $defaultJar
            return $defaultJar
        }
    }
    throw "Cannot locate tla2tools-1.7.4.jar. Set TLA2TOOLS_JAR or place it at `$env:USERPROFILE\tools\tla2tools-1.7.4.jar."
}

function Get-GitHeadRev {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )
    $res = Invoke-ExternalCommand -FilePath "git" -Arguments @("rev-parse", "HEAD") -WorkingDirectory $RepoRoot
    if ($res.ExitCode -ne 0) {
        throw "Failed to resolve git HEAD revision: $($res.Combined)"
    }
    $sha = $res.StdOut.Trim()
    if ($sha -notmatch '^[0-9a-fA-F]{40}$') {
        throw "Unexpected git HEAD revision format: '$sha'"
    }
    return "git:" + $sha.ToLowerInvariant()
}

function New-ConformanceBuildId {
    $utc = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $suffix = [guid]::NewGuid().ToString("N").Substring(0, 8)
    return "build:$utc-$PID-$suffix"
}

function Get-ExtensionLockfileSha256 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExtDir
    )
    $lockPath = Join-Path $ExtDir "package-lock.json"
    if (-not (Test-Path -LiteralPath $lockPath -PathType Leaf)) {
        return $null
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.IO.File]::ReadAllBytes($lockPath)
        $hashBytes = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hashBytes) -replace "-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Test-ExtensionNodeModulesCurrent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExtDir
    )
    $nodeModules = Join-Path $ExtDir "node_modules"
    $npmMarker = Join-Path $nodeModules ".package-lock.json"
    $stampPath = Join-Path $nodeModules ".lp-lock-sha256"
    if (-not (Test-Path -LiteralPath $npmMarker -PathType Leaf)) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $stampPath -PathType Leaf)) {
        return $false
    }
    $expected = Get-ExtensionLockfileSha256 -ExtDir $ExtDir
    if (-not $expected) {
        return $false
    }
    $actual = (Get-Content -LiteralPath $stampPath -Raw -Encoding UTF8).Trim().ToLowerInvariant()
    return ($actual -eq $expected)
}

function Save-ExtensionNodeModulesStamp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExtDir
    )
    $nodeModules = Join-Path $ExtDir "node_modules"
    if (-not (Test-Path -LiteralPath $nodeModules -PathType Container)) {
        return
    }
    $hash = Get-ExtensionLockfileSha256 -ExtDir $ExtDir
    if ($hash) {
        $stampPath = Join-Path $nodeModules ".lp-lock-sha256"
        [System.IO.File]::WriteAllText($stampPath, "$hash`n", (New-Object System.Text.UTF8Encoding($false)))
    }
}

function Convert-ChangedFilesToVerificationScope {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [string[]]$ChangedFiles = @()
    )

    $rust = $false
    $extension = $false
    $android = $false
    $formal = $false
    $conformance = $false

    foreach ($raw in $ChangedFiles) {
        if (-not $raw) { continue }
        $rel = ($raw.Trim() -replace '\\', '/').TrimStart('/')
        if (-not $rel) { continue }

        if ($rel -match '^spec/' -or
            $rel -eq 'scripts/verify-all.ps1' -or
            $rel -eq 'scripts/verify-all-lib.ps1' -or
            $rel -eq 'scripts/generate-qa-report.mjs') {
            $rust = $true
            $extension = $true
            $android = $true
            $formal = $true
            $conformance = $true
            continue
        }

        if ($rel -eq 'Cargo.toml' -or $rel -eq 'Cargo.lock' -or $rel -eq 'deny.toml' -or $rel -match '^crates/') {
            $rust = $true
        }
        if ($rel -match '^crates/localpass-core/') {
            $extension = $true
            $android = $true
        }
        if ($rel -match '^crates/vault/' -or $rel -match '^crates/mobile-ffi/' -or $rel -match '^android/' -or $rel -match '^scripts/build-android-ffi\.') {
            $android = $true
        }
        if ($rel -match '^crates/extension-wasm/' -or
            $rel -match '^crates/pc-helper/' -or
            $rel -match '^extension/' -or
            $rel -eq 'scripts/build-extension-wasm.mjs') {
            $extension = $true
        }
        if ($rel -match '^formal/[^/]+\.(?:tla|cfg|py)$') {
            $formal = $true
            $conformance = $true
        }
        if ($rel -match '^formal/conformance/') {
            $conformance = $true
            if ($rel -match '^formal/conformance/runners/rust/') { $rust = $true }
            if ($rel -match '^formal/conformance/runners/android/') { $android = $true }
        }
        if ($rel -match '^android/app/src/test/.*/conformance/') {
            $conformance = $true
        }
        if ($rel -match '^crates/e2e-tests/') {
            $conformance = $true
        }
    }

    return [pscustomobject]@{
        ChangedFiles = @($ChangedFiles)
        Guardrails   = $true
        Rust         = $rust
        Extension    = $extension
        Android      = $android
        Formal       = $formal
        Conformance  = $conformance
        FullFallback = $false
    }
}

function Get-AffectedVerificationScope {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,
        [Parameter(Mandatory = $false)]
        [string]$BaseRef = "origin/main"
    )

    $changedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)

    $mbRes = Invoke-ExternalCommand -FilePath "git" -Arguments @("merge-base", $BaseRef, "HEAD") -WorkingDirectory $RepoRoot
    if ($mbRes.ExitCode -ne 0) {
        # Fallback if BaseRef is absent locally (e.g. detached/shallow clone): try HEAD~1, otherwise fail closed to all layers
        $mbRes = Invoke-ExternalCommand -FilePath "git" -Arguments @("rev-parse", "HEAD~1") -WorkingDirectory $RepoRoot
        if ($mbRes.ExitCode -ne 0) {
            return [pscustomobject]@{
                ChangedFiles = @()
                Guardrails   = $true
                Rust         = $true
                Extension    = $true
                Android      = $true
                Formal       = $true
                Conformance  = $true
                FullFallback = $true
            }
        }
    }

    $baseSha = $mbRes.StdOut.Trim()
    $gitQueries = @(
        @("diff", "--name-only", "$baseSha..HEAD"),
        @("diff", "--name-only"),
        @("diff", "--name-only", "--cached"),
        @("ls-files", "--others", "--exclude-standard")
    )

    foreach ($q in $gitQueries) {
        $qRes = Invoke-ExternalCommand -FilePath "git" -Arguments $q -WorkingDirectory $RepoRoot
        if ($qRes.ExitCode -ne 0) {
            return [pscustomobject]@{
                ChangedFiles = @()
                Guardrails   = $true
                Rust         = $true
                Extension    = $true
                Android      = $true
                Formal       = $true
                Conformance  = $true
                FullFallback = $true
            }
        }
        foreach ($line in ($qRes.StdOut -split "`r?`n")) {
            $trimmed = $line.Trim()
            if ($trimmed -and $trimmed -ne "docs/verification/latest-report.md") {
                [void]$changedSet.Add($trimmed)
            }
        }
    }

    $fileArray = New-Object string[] $changedSet.Count
    $changedSet.CopyTo($fileArray)
    return Convert-ChangedFilesToVerificationScope -ChangedFiles $fileArray
}

function Invoke-ParallelTlaModels {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$JavaExe,
        [Parameter(Mandatory = $true)]
        [string]$TlcJar,
        [Parameter(Mandatory = $true)]
        [string]$FormalDir,
        [Parameter(Mandatory = $true)]
        [array]$Models,
        [Parameter(Mandatory = $false)]
        [int]$MaxConcurrency = 0,
        [Parameter(Mandatory = $false)]
        [switch]$VerboseOutput
    )

    $cpuCount = [Math]::Max(2, [Environment]::ProcessorCount)
    if ($MaxConcurrency -le 0) {
        $MaxConcurrency = [Math]::Min(6, [Math]::Max(2, [int][Math]::Floor($cpuCount / 2)))
    }
    $workersPerTlc = if ($MaxConcurrency -ge 4) { "1" } else { "2" }

    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("lp-tlc-gate-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    [void](New-Item -ItemType Directory -Path $tempRoot -Force)

    $running = New-Object System.Collections.ArrayList
    $resultsByModel = @{}
    $nextIdx = 0

    try {
        while ($nextIdx -lt $Models.Count -or $running.Count -gt 0) {
            while ($nextIdx -lt $Models.Count -and $running.Count -lt $MaxConcurrency) {
                $m = $Models[$nextIdx]
                $nextIdx++
                $modelTmp = Join-Path $tempRoot $m.name
                $metaDir = Join-Path $modelTmp "meta"
                [void](New-Item -ItemType Directory -Path $metaDir -Force)

                $tlcArgs = @(
                    "-Xmx512m",
                    "-XX:+UseParallelGC",
                    "-Djava.io.tmpdir=$modelTmp",
                    "-cp", $TlcJar,
                    "tlc2.TLC",
                    "-nowarning",
                    "-workers", $workersPerTlc,
                    "-metadir", $metaDir
                )
                if ($m.deadlock) { $tlcArgs += "-deadlock" }
                $tlcArgs += @("-config", "$($m.name).cfg", "$($m.name).tla")

                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $JavaExe
                $psi.WorkingDirectory = $FormalDir
                $psi.UseShellExecute = $false
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $true
                $psi.CreateNoWindow = $true
                $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
                $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
                $psi.Arguments = Escape-ProcessArguments -Arguments $tlcArgs

                $proc = New-Object System.Diagnostics.Process
                $proc.StartInfo = $psi
                [void]$proc.Start()
                $outTask = $proc.StandardOutput.ReadToEndAsync()
                $errTask = $proc.StandardError.ReadToEndAsync()

                [void]$running.Add([pscustomobject]@{
                    Model   = $m.name
                    Process = $proc
                    OutTask = $outTask
                    ErrTask = $errTask
                })
            }

            $finishedIdx = -1
            for ($i = 0; $i -lt $running.Count; $i++) {
                if ($running[$i].Process.HasExited) {
                    $finishedIdx = $i
                    break
                }
            }

            if ($finishedIdx -lt 0) {
                [void]$running[0].Process.WaitForExit(50)
                continue
            }

            $slot = $running[$finishedIdx]
            $running.RemoveAt($finishedIdx)
            $slot.Process.WaitForExit()
            [System.Threading.Tasks.Task]::WaitAll(@([System.Threading.Tasks.Task]$slot.OutTask, [System.Threading.Tasks.Task]$slot.ErrTask))
            $combined = ($slot.OutTask.Result + "`n" + $slot.ErrTask.Result).Trim()
            $exitCode = $slot.Process.ExitCode
            $slot.Process.Dispose()

            $resultsByModel[$slot.Model] = [pscustomobject]@{
                Model    = $slot.Model
                ExitCode = $exitCode
                Combined = $combined
            }
        }
    } finally {
        foreach ($rem in $running) {
            try {
                if (-not $rem.Process.HasExited) { $rem.Process.Kill() }
                $rem.Process.Dispose()
            } catch {}
        }
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $tlcVersion = "version not reported"
    $modelsPassed = 0
    foreach ($m in $Models) {
        $res = $resultsByModel[$m.name]
        if ($VerboseOutput) {
            Write-Host "  -> Checked $($m.name):" -ForegroundColor Gray
            $tlcLines = $res.Combined -split "`r?`n" | Where-Object {
                $_ -match "TLC2 Version|states generated|distinct states|depth|Model checking completed|Error:"
            }
            foreach ($tl in $tlcLines) {
                Write-Host "     $tl"
            }
        }
        if ($res.ExitCode -ne 0 -or ($res.Combined -notmatch "Model checking completed\.\s*No error has been found\.")) {
            Write-Host $res.Combined
            throw "TLC model check failed for $($m.name)"
        }
        if ($tlcVersion -eq "version not reported") {
            $tlcVersion = Parse-TlcVersion -OutputText $res.Combined
        }
        $modelsPassed++
    }

    return [pscustomobject]@{
        ModelsPassed = $modelsPassed
        TlcVersion   = $tlcVersion
    }
}

function Parse-NodeTestCounts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputText
    )
    $passed = 0
    $failed = 0
    $skipped = 0
    $lines = $OutputText -split "`r?`n"
    foreach ($line in $lines) {
        if ($line -match '^\s*(?:#|\u2139)\s*(pass|fail|skipped)\s+(\d+)\s*$') {
            $kind = $Matches[1]
            $num = [int]$Matches[2]
            if ($kind -eq "pass") { $passed = $num }
            elseif ($kind -eq "fail") { $failed = $num }
            elseif ($kind -eq "skipped") { $skipped = $num }
        }
    }
    if ($passed -le 0 -or $failed -gt 0) {
        throw "Failed to verify node --test counts (passed=$passed, failed=$failed, skipped=$skipped)"
    }
    return [pscustomobject]@{
        Passed  = $passed
        Failed  = $failed
        Skipped = $skipped
    }
}

function Parse-CargoTestCounts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputText
    )
    $passed = 0
    $failed = 0
    $ignored = 0
    $lines = $OutputText -split "`r?`n"
    foreach ($line in $lines) {
        if ($line -match 'test result:\s*ok\.\s*(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored') {
            $passed += [int]$Matches[1]
            $failed += [int]$Matches[2]
            $ignored += [int]$Matches[3]
        }
    }
    if ($passed -le 0 -or $failed -gt 0) {
        throw "Failed to verify cargo test counts (passed=$passed, failed=$failed, ignored=$ignored)"
    }
    return [pscustomobject]@{
        Passed  = $passed
        Failed  = $failed
        Ignored = $ignored
    }
}

function Parse-JUnitXmlResults {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ResultsDir
    )
    if (-not (Test-Path -LiteralPath $ResultsDir -PathType Container)) {
        throw "JUnit XML results directory not found: $ResultsDir"
    }
    $xmlFiles = @(Get-ChildItem -LiteralPath $ResultsDir -Filter "TEST-*.xml" -File)
    if ($xmlFiles.Count -eq 0) {
        throw "No JUnit XML files (TEST-*.xml) found in: $ResultsDir"
    }

    $totalTests = 0
    $totalSkipped = 0
    $totalFailures = 0
    $totalErrors = 0

    foreach ($file in $xmlFiles) {
        $doc = New-Object System.Xml.XmlDocument
        $doc.Load($file.FullName)
        $suite = $doc.SelectSingleNode("/testsuite")
        if ($null -eq $suite) {
            throw "Missing <testsuite> root element in JUnit XML: $($file.FullName)"
        }
        $totalTests += [int]$suite.GetAttribute("tests")
        $totalSkipped += [int]$suite.GetAttribute("skipped")
        $totalFailures += [int]$suite.GetAttribute("failures")
        $totalErrors += [int]$suite.GetAttribute("errors")
    }

    $passed = $totalTests - $totalSkipped - $totalFailures - $totalErrors
    if ($totalTests -le 0 -or $totalFailures -gt 0 -or $totalErrors -gt 0 -or $passed -le 0) {
        throw "Android JUnit XML validation failed (suites=$($xmlFiles.Count), tests=$totalTests, passed=$passed, failures=$totalFailures, errors=$totalErrors, skipped=$totalSkipped)"
    }

    return [pscustomobject]@{
        Suites   = $xmlFiles.Count
        Tests    = $totalTests
        Passed   = $passed
        Failures = $totalFailures
        Errors   = $totalErrors
        Skipped  = $totalSkipped
    }
}

function Parse-TlcVersion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputText
    )
    if ($OutputText -match '(TLC2\s+Version\s+[^\r\n|]+)') {
        return $Matches[1].Trim()
    }
    if ($OutputText -match '(Version\s+\d+\.\d+[^\r\n|]*)') {
        return ("TLC " + $Matches[1].Trim())
    }
    throw "Unable to extract TLC version from TLC output"
}

function Parse-GenerationMatrixOutput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputText
    )
    if ($OutputText -match '(\d+)/(\d+)\s+checks returned their expected result') {
        $passed = [int]$Matches[1]
        $total = [int]$Matches[2]
        if ($total -le 0 -or $passed -ne $total) {
            throw "Generation matrix check incomplete: $passed/$total"
        }
        return [pscustomobject]@{
            Passed = $passed
            Total  = $total
        }
    }
    throw "Unable to parse generation matrix output"
}

function Parse-PolicyOracleOutput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputText
    )
    if ($OutputText -match '(\d+)\s+reduced policies,\s*(\d+)\s+byte maps') {
        $policies = [int]$Matches[1]
        $byteMaps = [int]$Matches[2]
        if ($policies -le 0 -or $byteMaps -le 0) {
            throw "Invalid policy oracle counts: policies=$policies, byteMaps=$byteMaps"
        }
        return [pscustomobject]@{
            Policies = $policies
            ByteMaps = $byteMaps
        }
    }
    throw "Unable to parse password generation policy oracle output"
}

function Invoke-AndroidUnitTests {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,
        [Parameter(Mandatory = $true)]
        [string]$GradlewPath,
        [Parameter(Mandatory = $true)]
        [string]$BuildId,
        [Parameter(Mandatory = $true)]
        [string]$GitRev,
        [Parameter(Mandatory = $false)]
        [string]$TraceDir = "",
        [Parameter(Mandatory = $false)]
        [string]$ResultsDir = "",
        [Parameter(Mandatory = $false)]
        [switch]$StreamOutput
    )

    if (-not $TraceDir) {
        $TraceDir = Join-Path $RepoRoot "android\app\build\conformance-traces"
    }
    if (-not $ResultsDir) {
        $ResultsDir = Join-Path $RepoRoot "android\app\build\test-results\testDebugUnitTest"
    }

    if (Test-Path -LiteralPath $TraceDir) {
        Get-ChildItem -LiteralPath $TraceDir -Filter "*.json" -File -ErrorAction SilentlyContinue | Remove-Item -Force
    }
    if (Test-Path -LiteralPath $ResultsDir) {
        Get-ChildItem -LiteralPath $ResultsDir -Filter "TEST-*.xml" -File -ErrorAction SilentlyContinue | Remove-Item -Force
    }

    $env:LOCALPASS_CONFORMANCE_BUILD_ID = $BuildId
    $env:LOCALPASS_CONFORMANCE_GIT_REV = $GitRev
    $env:LOCALPASS_CONFORMANCE_TRACE_DIR = $TraceDir

    $gradleArgs = @(
        "-p", "android",
        "testDebugUnitTest",
        "--rerun",
        "-Plocalpass.conformance.buildId=$BuildId",
        "-Plocalpass.conformance.gitRev=$GitRev",
        "-Plocalpass.conformance.traceDir=$TraceDir",
        "-Dlocalpass.conformance.buildId=$BuildId",
        "-Dlocalpass.conformance.gitRev=$GitRev",
        "-Dlocalpass.conformance.traceDir=$TraceDir"
    )
    if ($env:CI -eq "true" -or $env:LOCALPASS_GRADLE_NO_DAEMON -eq "1") {
        $gradleArgs += "--no-daemon"
    }

    $res = Invoke-ExternalCommand -FilePath $GradlewPath -Arguments $gradleArgs -WorkingDirectory $RepoRoot -StreamOutput:$StreamOutput -ShowOutputOnFailure
    if ($res.ExitCode -ne 0) {
        throw "Android unit tests failed (exit code $($res.ExitCode))"
    }

    return Parse-JUnitXmlResults -ResultsDir $ResultsDir
}

function Invoke-QaReportGeneration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$NodeExe,
        [Parameter(Mandatory = $true)]
        [string]$ReportScriptPath,
        [Parameter(Mandatory = $true)]
        [string[]]$ReportArgs,
        [Parameter(Mandatory = $false)]
        [string]$WorkingDirectory = ""
    )
    $res = Invoke-ExternalCommand -FilePath $NodeExe -Arguments (@($ReportScriptPath) + $ReportArgs) -WorkingDirectory $WorkingDirectory -StreamOutput
    if ($res.ExitCode -ne 0) {
        throw "Report generator failed with exit code $($res.ExitCode): $($res.Combined)"
    }
    return $res.ExitCode
}

function Assert-ReportOverallGate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ReportPath,
        [Parameter(Mandatory = $true)]
        [ValidateSet("full", "no-android", "affected")]
        [string]$Profile
    )
    if (-not (Test-Path -LiteralPath $ReportPath -PathType Leaf)) {
        throw "Verification report missing: $ReportPath"
    }
    $content = Get-Content -LiteralPath $ReportPath -Raw -Encoding UTF8
    if ($Profile -eq "full") {
        if ($content -notmatch '\*\*Overall Gate\*\*:\s*\*\*PASS\*\*') {
            throw "Verification report does not record Overall Gate: PASS for full profile ($ReportPath)"
        }
    } elseif ($Profile -eq "no-android") {
        if ($content -notmatch '\*\*Overall Gate\*\*:\s*\*\*PARTIAL\s*\(scoped:\s*no-android') {
            throw "Verification report does not record Overall Gate: PARTIAL (scoped: no-android) ($ReportPath)"
        }
    } else {
        if ($content -notmatch '\*\*Overall Gate\*\*:\s*\*\*SCOPED PASS\s*\(profile:\s*affected') {
            throw "Verification report does not record Overall Gate: SCOPED PASS (profile: affected) ($ReportPath)"
        }
    }
}
