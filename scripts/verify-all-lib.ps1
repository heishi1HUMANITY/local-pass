Set-StrictMode -Version Latest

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
        [switch]$StreamOutput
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

    $escapedArgs = @()
    foreach ($arg in $Arguments) {
        if ($null -eq $arg) {
            $escapedArgs += '""'
        } elseif ($arg -eq "") {
            $escapedArgs += '""'
        } elseif ($arg -match '[\s"]') {
            $q = $arg -replace '(\\*)"', '$1$1\"'
            $q = $q -replace '(\\+)$', '$1$1'
            $escapedArgs += ('"' + $q + '"')
        } else {
            $escapedArgs += $arg
        }
    }
    $psi.Arguments = ($escapedArgs -join " ")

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

    if ($StreamOutput) {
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
    $isWin = $false
    if ($env:OS -eq "Windows_NT") {
        $isWin = $true
    } elseif ($PSVersionTable.PSVersion.Major -ge 6 -and $IsWindows) {
        $isWin = $true
    }
    if ($isWin) {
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
        $binDir = Split-Path -Parent $cmd.Source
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

    $localProps = Join-Path $RepoRoot "android\local.properties"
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
        [string]$ResultsDir = ""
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
        "-Dlocalpass.conformance.traceDir=$TraceDir",
        "--no-daemon"
    )

    $res = Invoke-ExternalCommand -FilePath $GradlewPath -Arguments $gradleArgs -WorkingDirectory $RepoRoot -StreamOutput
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
        [ValidateSet("full", "no-android")]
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
    } else {
        if ($content -notmatch '\*\*Overall Gate\*\*:\s*\*\*PARTIAL\s*\(scoped:\s*no-android') {
            throw "Verification report does not record Overall Gate: PARTIAL (scoped: no-android) ($ReportPath)"
        }
    }
}
