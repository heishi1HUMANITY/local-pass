<#
.SYNOPSIS
    Unified LocalPass Inverted-Pyramid quality gate:
    1) Custom Guardrails linter + unit tests + gate/validator unit tests
    2) Rust fmt + Clippy (-D warnings)
    3) Rust workspace tests (unit + property + state-machine model + binary E2E + TLA conformance)
    4) Extension TypeScript strict check, build, and tests (unit + property + conformance)
    5) Android host FFI build + Gradle JVM unit tests (fresh trace generation)
    6) Formal TLA+ model checks (all 14 models in parallel + generation matrix + policy oracle)
    7) Bidirectional TLA+ conformance checks (self-test, Rust scenarios, Android trace inventory)
    8) Verification report generation (docs/verification/latest-report.md)
#>
[CmdletBinding()]
param(
    [ValidateSet("full", "no-android", "affected")]
    [string]$Profile = "full",
    [string]$BaseRef = "origin/main",
    [switch]$VerboseOutput
)

$ErrorActionPreference = "Stop"
$sw = [System.Diagnostics.Stopwatch]::StartNew()

$RepoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "verify-all-lib.ps1")

$savedEnv = @{
    PATH                            = $env:PATH
    JAVA_HOME                       = $env:JAVA_HOME
    ANDROID_HOME                    = $env:ANDROID_HOME
    ANDROID_SDK_ROOT                = $env:ANDROID_SDK_ROOT
    TLA2TOOLS_JAR                   = $env:TLA2TOOLS_JAR
    LOCALPASS_CONFORMANCE_BUILD_ID  = $env:LOCALPASS_CONFORMANCE_BUILD_ID
    LOCALPASS_CONFORMANCE_GIT_REV   = $env:LOCALPASS_CONFORMANCE_GIT_REV
    LOCALPASS_CONFORMANCE_TRACE_DIR = $env:LOCALPASS_CONFORMANCE_TRACE_DIR
    LOCALPASS_REQUIRE_REAL_TLC      = $env:LOCALPASS_REQUIRE_REAL_TLC
}

if ($env:USERPROFILE) {
    $cargoBinDir = Join-Path $env:USERPROFILE ".cargo\bin"
    if (Test-Path -LiteralPath $cargoBinDir -PathType Container) {
        $pathSep = [System.IO.Path]::PathSeparator
        $env:PATH = "$cargoBinDir$pathSep$env:PATH"
    }
}

$npmExe = Resolve-NpmExe
$pythonExe = Resolve-PythonExe

$guardrailsStatus = "NOT_RUN"
$guardrailsSummary = "not executed"
$fmtStatus = "NOT_RUN"
$clippyStatus = "NOT_RUN"
$rustTestsStatus = "NOT_RUN"
$rustSummary = "not executed"
$extTypecheckStatus = "NOT_RUN"
$extBuildStatus = "NOT_RUN"
$extTestStatus = "NOT_RUN"
$extSummary = "not executed"
$androidTestsStatus = "NOT_RUN"
$androidSummary = "not executed"
$tlaStatus = "NOT_RUN"
$tlaSummary = "not executed"
$tlcVersion = "version not reported"
$conformanceStatus = "NOT_RUN"
$conformanceSummary = "not executed"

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

$runRust = $true
$runExtension = $true
$runAndroid = ($Profile -ne "no-android")
$runFormal = $true
$runConformance = $true

if ($Profile -eq "affected") {
    $scope = Get-AffectedVerificationScope -RepoRoot $RepoRoot -BaseRef $BaseRef
    $runRust = [bool]$scope.Rust
    $runExtension = [bool]$scope.Extension
    $runAndroid = [bool]$scope.Android
    $runFormal = [bool]$scope.Formal
    $runConformance = [bool]$scope.Conformance
    Write-Host ("Scoped profile 'affected' (vs {0}, {1} changed file(s)): Rust={2}, Ext={3}, Android={4}, Formal={5}, Conformance={6}" -f `
        $BaseRef, $scope.ChangedFiles.Count, $runRust, $runExtension, $runAndroid, $runFormal, $runConformance) -ForegroundColor Cyan
}

$gateError = $null
$reportExit = 0
$pushedRepo = $false

try {
    Push-Location $RepoRoot
    $pushedRepo = $true

    # -------------------------------------------------------------------------
    # [1/8] Guardrails (Always executed)
    # -------------------------------------------------------------------------
    $stepSw = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Host "=== [1/8] Running Architecture & Security Guardrails ===" -ForegroundColor Cyan
    $guardrailsStatus = "FAIL"
    $gRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("scripts/guardrails.mjs") -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
    if ($gRes.ExitCode -ne 0) { throw "guardrails.mjs failed" }

    $guardrailSuites = @(
        "scripts/guardrails.test.mjs",
        "scripts/check-licenses.test.mjs",
        "scripts/pentest-installer.test.mjs",
        "formal/conformance/runners/android/validate-android-traces.test.mjs",
        "scripts/verify-gate.test.mjs"
    )
    $lRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("scripts/check-licenses.mjs") -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
    if ($lRes.ExitCode -ne 0) { throw "check-licenses.mjs failed" }

    $guardrailPassSum = 0
    foreach ($suite in $guardrailSuites) {
        $tRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("--test", $suite) -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($tRes.ExitCode -ne 0) { throw "$suite failed" }
        $counts = Parse-NodeTestCounts -OutputText $tRes.Combined
        $guardrailPassSum += $counts.Passed
    }
    $guardrailsStatus = "PASS"
    $guardrailsSummary = "guardrails.mjs + check-licenses.mjs + $guardrailPassSum unit tests across $($guardrailSuites.Count) suites"
    Write-Host ("  [PASS] {0} ({1:N2}s)" -f $guardrailsSummary, $stepSw.Elapsed.TotalSeconds) -ForegroundColor Green

    # -------------------------------------------------------------------------
    # [2/8] & [3/8] Rust Format, Clippy & Workspace Tests
    # -------------------------------------------------------------------------
    if (-not $runRust) {
        $fmtStatus = "SKIPPED"
        $clippyStatus = "SKIPPED"
        $rustTestsStatus = "SKIPPED"
        $rustSummary = "Skipped by -Profile affected (no Rust/spec changes)"
        Write-Host "=== [2-3/8] Skipping Rust fmt, Clippy & tests (-Profile affected) ===" -ForegroundColor DarkGray
    } else {
        $stepSw = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Host "=== [2/8] Running Rust fmt & Clippy (-D warnings) ===" -ForegroundColor Cyan
        $fmtStatus = "FAIL"
        $fmtRes = Invoke-ExternalCommand -FilePath "cargo" -Arguments @("fmt", "--all", "--", "--check") -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($fmtRes.ExitCode -ne 0) { throw "cargo fmt --check failed" }
        $fmtStatus = "PASS"

        $clippyStatus = "FAIL"
        $clippyCmds = @(
            @("clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings"),
            @("clippy", "--locked", "-p", "localpass-pc-helper", "--features", "ts-export", "--all-targets", "--", "-D", "warnings"),
            @("clippy", "--locked", "-p", "localpass-wasm", "--features", "bindgen-cli", "--all-targets", "--", "-D", "warnings"),
            @("check", "--locked", "--target", "wasm32-unknown-unknown", "-p", "localpass-core", "-p", "localpass-wasm")
        )
        foreach ($cArgs in $clippyCmds) {
            $cRes = Invoke-ExternalCommand -FilePath "cargo" -Arguments $cArgs -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
            if ($cRes.ExitCode -ne 0) { throw "cargo $($cArgs[0]) failed" }
        }
        $clippyStatus = "PASS"
        Write-Host ("  [PASS] Rust fmt + Clippy + wasm32 check ({0:N2}s)" -f $stepSw.Elapsed.TotalSeconds) -ForegroundColor Green

        $stepSw = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Host "=== [3/8] Running Rust workspace tests (Unit + Property + State-Machine + E2E) ===" -ForegroundColor Cyan
        $rustTestsStatus = "FAIL"
        $r1 = Invoke-ExternalCommand -FilePath "cargo" -Arguments @("test", "--locked", "--workspace") -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($r1.ExitCode -ne 0) { throw "cargo test --locked --workspace failed" }
        $r2 = Invoke-ExternalCommand -FilePath "cargo" -Arguments @("test", "--locked", "-p", "localpass-pc-helper", "--features", "ts-export") -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($r2.ExitCode -ne 0) { throw "ts-export drift check failed" }
        $rustCounts1 = Parse-CargoTestCounts -OutputText $r1.Combined
        $rustCounts2 = Parse-CargoTestCounts -OutputText $r2.Combined
        $rustPassed = $rustCounts1.Passed + $rustCounts2.Passed
        $rustTestsStatus = "PASS"
        $rustSummary = "$rustPassed passed, 0 failed across workspace and ts-export drift suites"
        Write-Host ("  [PASS] {0} ({1:N2}s)" -f $rustSummary, $stepSw.Elapsed.TotalSeconds) -ForegroundColor Green
    }

    # -------------------------------------------------------------------------
    # [4/8] Browser Extension WASM, Typecheck, Build & Tests
    # -------------------------------------------------------------------------
    if (-not $runExtension) {
        $extTypecheckStatus = "SKIPPED"
        $extBuildStatus = "SKIPPED"
        $extTestStatus = "SKIPPED"
        $extSummary = "Skipped by -Profile affected (no Extension/WASM/DTO changes)"
        Write-Host "=== [4/8] Skipping Browser Extension checks (-Profile affected) ===" -ForegroundColor DarkGray
    } else {
        $stepSw = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Host "=== [4/8] Running Browser Extension WASM Build, Typecheck, Build & Tests ===" -ForegroundColor Cyan
        $wRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("scripts/build-extension-wasm.mjs") -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($wRes.ExitCode -ne 0) { throw "build-extension-wasm.mjs failed" }

        $ExtDir = Join-Path $RepoRoot "extension"
        if (-not (Test-ExtensionNodeModulesCurrent -ExtDir $ExtDir)) {
            $ciRes = Invoke-ExternalCommand -FilePath $npmExe -Arguments @("ci") -WorkingDirectory $ExtDir -StreamOutput:$VerboseOutput -ShowOutputOnFailure
            if ($ciRes.ExitCode -ne 0) { throw "$npmExe ci failed" }
            Save-ExtensionNodeModulesStamp -ExtDir $ExtDir
        }

        $extTypecheckStatus = "FAIL"
        $tcRes = Invoke-ExternalCommand -FilePath $npmExe -Arguments @("run", "typecheck") -WorkingDirectory $ExtDir -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($tcRes.ExitCode -ne 0) { throw "$npmExe run typecheck failed" }
        $extTypecheckStatus = "PASS"

        $extBuildStatus = "FAIL"
        $bRes = Invoke-ExternalCommand -FilePath $npmExe -Arguments @("run", "build") -WorkingDirectory $ExtDir -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($bRes.ExitCode -ne 0) { throw "$npmExe run build failed" }
        $extBuildStatus = "PASS"

        $extTestStatus = "FAIL"
        $etRes = Invoke-ExternalCommand -FilePath $npmExe -Arguments @("test") -WorkingDirectory $ExtDir -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($etRes.ExitCode -ne 0) { throw "$npmExe test failed" }
        $extCounts = Parse-NodeTestCounts -OutputText $etRes.Combined
        $extTestStatus = "PASS"
        $extSummary = "$($extCounts.Passed) passed, 0 failed ($($extCounts.Skipped) skipped) across unit, property, and conformance suites"
        Write-Host ("  [PASS] {0} ({1:N2}s)" -f $extSummary, $stepSw.Elapsed.TotalSeconds) -ForegroundColor Green
    }

    # -------------------------------------------------------------------------
    # [5/8] Android Host FFI & Gradle Unit Tests
    # -------------------------------------------------------------------------
    $gitRev = Get-GitHeadRev -RepoRoot $RepoRoot
    $buildId = New-ConformanceBuildId
    if ($Profile -eq "no-android") {
        $androidTestsStatus = "NOT_RUN"
        $androidSummary = "Excluded by -Profile no-android (scoped partial run; NOT a full PASS)"
        Write-Host "=== [5/8] Skipping Android FFI & Gradle tests (-Profile no-android) ===" -ForegroundColor Yellow
    } elseif (-not $runAndroid) {
        $androidTestsStatus = "SKIPPED"
        $androidSummary = "Skipped by -Profile affected (no Android/FFI/core/vault changes)"
        Write-Host "=== [5/8] Skipping Android FFI & Gradle tests (-Profile affected) ===" -ForegroundColor DarkGray
    } else {
        $stepSw = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Host "=== [5/8] Running Android Host FFI & Gradle Unit Tests ===" -ForegroundColor Cyan
        $javaForAndroid = Resolve-JavaExe -AllowMissing
        $androidSdk = Resolve-AndroidSdk -RepoRoot $RepoRoot
        $gradlewPath = Resolve-GradlewPath -RepoRoot $RepoRoot
        $missingPrereqs = @()
        if (-not $javaForAndroid) { $missingPrereqs += "JDK 17+ (JAVA_HOME)" }
        if (-not $androidSdk) { $missingPrereqs += "Android SDK (ANDROID_HOME / ANDROID_SDK_ROOT / android/local.properties)" }
        if (-not (Test-Path -LiteralPath $gradlewPath -PathType Leaf)) { $missingPrereqs += "android/gradlew" }
        if ($missingPrereqs.Count -gt 0) {
            $androidTestsStatus = "NOT_RUN"
            $androidSummary = "Missing Android prerequisites ($($missingPrereqs -join ', ')); use -Profile no-android for a scoped partial run"
            throw "Android prerequisites missing: $($missingPrereqs -join ', ')"
        }

        $androidTestsStatus = "FAIL"
        $ffiRes = Invoke-ExternalCommand -FilePath "cargo" -Arguments @("build", "--locked", "-p", "localpass-core-ffi") -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($ffiRes.ExitCode -ne 0) { throw "cargo build --locked -p localpass-core-ffi failed" }

        $androidCounts = Invoke-AndroidUnitTests -RepoRoot $RepoRoot -GradlewPath $gradlewPath -BuildId $buildId -GitRev $gitRev -StreamOutput:$VerboseOutput
        $androidTestsStatus = "PASS"
        $androidSummary = "$($androidCounts.Passed) passed, 0 failed ($($androidCounts.Skipped) skipped) across $($androidCounts.Suites) Gradle JUnit suites"
        Write-Host ("  [PASS] {0} ({1:N2}s)" -f $androidSummary, $stepSw.Elapsed.TotalSeconds) -ForegroundColor Green
    }

    # -------------------------------------------------------------------------
    # [6/8] Formal TLA+ Model Checks (All 14 Models in Parallel)
    # -------------------------------------------------------------------------
    if (-not $runFormal) {
        $tlaStatus = "SKIPPED"
        $tlaSummary = "Skipped by -Profile affected (no formal/*.tla or spec/ changes)"
        $tlcVersion = "skipped (-Profile affected)"
        Write-Host "=== [6/8] Skipping Formal TLA+ Model Checks (-Profile affected) ===" -ForegroundColor DarkGray
    } else {
        $stepSw = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Host "=== [6/8] Running Formal TLA+ Model Checks (All $($models.Count) Models in Parallel) ===" -ForegroundColor Cyan
        $tlaStatus = "FAIL"
        $javaExe = Resolve-JavaExe
        $tlcJar = Resolve-TlcJar -Root $RepoRoot
        $FormalDir = Join-Path $RepoRoot "formal"

        $tlaBatch = Invoke-ParallelTlaModels -JavaExe $javaExe -TlcJar $tlcJar -FormalDir $FormalDir -Models $models -VerboseOutput:$VerboseOutput
        $modelsPassed = $tlaBatch.ModelsPassed
        $tlcVersion = $tlaBatch.TlcVersion

        $genRes = Invoke-ExternalCommand -FilePath $pythonExe -Arguments @("formal/check_generation_models.py", $tlcJar) -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($genRes.ExitCode -ne 0) { throw "formal/check_generation_models.py failed" }
        $genCounts = Parse-GenerationMatrixOutput -OutputText $genRes.Combined

        $polRes = Invoke-ExternalCommand -FilePath $pythonExe -Arguments @("formal/password_generation_policy_check.py") -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
        if ($polRes.ExitCode -ne 0) { throw "formal/password_generation_policy_check.py failed" }
        $polCounts = Parse-PolicyOracleOutput -OutputText $polRes.Combined

        $tlaStatus = "PASS"
        $tlaSummary = "$modelsPassed/$($models.Count) TLA+ models + $($genCounts.Passed)/$($genCounts.Total) generation matrix checks + $($polCounts.Policies) policy oracle checks passed ($tlcVersion)"
        Write-Host ("  [PASS] {0} ({1:N2}s)" -f $tlaSummary, $stepSw.Elapsed.TotalSeconds) -ForegroundColor Green
    }

    # -------------------------------------------------------------------------
    # [7/8] Bidirectional Implementation Conformance
    # -------------------------------------------------------------------------
    if (-not $runConformance -and -not $runAndroid) {
        $conformanceStatus = "SKIPPED"
        $conformanceSummary = "Skipped by -Profile affected (no conformance/formal/Android trace changes)"
        Write-Host "=== [7/8] Skipping Bidirectional Conformance (-Profile affected) ===" -ForegroundColor DarkGray
    } else {
        $stepSw = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Host "=== [7/8] Running Bidirectional Implementation Conformance ===" -ForegroundColor Cyan
        $conformanceStatus = "FAIL"
        [void](Resolve-TlcJar -Root $RepoRoot)

        $parts = @()
        if ($runConformance) {
            $selfRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("formal/conformance/self-test.mjs") -WorkingDirectory $RepoRoot -ShowOutputOnFailure
            if ($selfRes.ExitCode -ne 0) {
                throw "formal/conformance/self-test.mjs failed"
            }
            $selfJson = $selfRes.StdOut | ConvertFrom-Json
            if (-not $selfJson.ok) { throw "self-test.mjs reported ok=false" }
            $fixtureCount = @($selfJson.direction1Fixtures).Count
            $selfBundleCount = [int]$selfJson.direction2Scenarios.bundleCount
            $selfScenarioCount = [int]$selfJson.direction2Scenarios.totalScenarios

            $rustScenRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("formal/conformance/runners/rust/run-scenarios.mjs") -WorkingDirectory $RepoRoot -ShowOutputOnFailure
            if ($rustScenRes.ExitCode -ne 0) {
                throw "formal/conformance/runners/rust/run-scenarios.mjs failed"
            }
            $rustScenJson = $rustScenRes.StdOut | ConvertFrom-Json
            if (-not $rustScenJson.ok) { throw "run-scenarios.mjs reported ok=false" }
            $rustBundleCount = @($rustScenJson.bundles).Count
            $rustScenarioPassed = 0
            foreach ($b in $rustScenJson.bundles) {
                $rustScenarioPassed += [int]$b.passed
            }

            $env:LOCALPASS_REQUIRE_REAL_TLC = "1"
            $realTlcTestRes = Invoke-ExternalCommand -FilePath "node" -Arguments @(
                "--test",
                "--test-name-pattern", "real TLC checkTrace",
                "formal/conformance/runners/android/validate-android-traces.test.mjs"
            ) -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
            if ($realTlcTestRes.ExitCode -ne 0) { throw "validate-android-traces.test.mjs (LOCALPASS_REQUIRE_REAL_TLC=1) failed" }

            $parts += "self-test ($fixtureCount fixtures, $selfBundleCount bundles / $selfScenarioCount scenarios)"
            $parts += "Rust runner ($rustScenarioPassed/$rustBundleCount scenarios/bundles)"
            $parts += "Extension conformance"
        }

        if ($runAndroid) {
            $valRes = Invoke-ExternalCommand -FilePath "node" -Arguments @(
                "formal/conformance/runners/android/validate-android-traces.mjs",
                "--json",
                "--expected-git-rev", $gitRev,
                "--expected-build-id", $buildId
            ) -WorkingDirectory $RepoRoot -ShowOutputOnFailure
            if ($valRes.ExitCode -ne 0) {
                throw "validate-android-traces.mjs failed (exit code $($valRes.ExitCode))"
            }
            $valJson = $valRes.StdOut | ConvertFrom-Json
            if (-not $valJson.ok -or [int]$valJson.totalExpected -le 0 -or [int]$valJson.passed -ne [int]$valJson.totalExpected) {
                throw "Android trace inventory validation incomplete: $($valJson.passed)/$($valJson.totalExpected)"
            }
            $parts += "Android ($($valJson.passed)/$($valJson.totalExpected) fresh traces validated)"
            $conformanceStatus = if ($Profile -eq "full") { "PASS" } elseif ($runConformance) { "PASS" } else { "PARTIAL" }
        } else {
            $parts += "Android traces NOT_RUN (-Profile $Profile)"
            $conformanceStatus = "PARTIAL"
        }

        $conformanceSummary = ($parts -join " + ")
        Write-Host ("  [{0}] {1} ({2:N2}s)" -f $conformanceStatus, $conformanceSummary, $stepSw.Elapsed.TotalSeconds) -ForegroundColor Green
    }
} catch {
    $gateError = $_
} finally {
    $sw.Stop()
    $dur = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    Write-Host "=== [8/8] Generating Verification Report ===" -ForegroundColor Cyan

    $reportArgs = @(
        "--profile", $Profile,
        "--guardrails", $guardrailsStatus,
        "--guardrails-summary", $guardrailsSummary,
        "--fmt", $fmtStatus,
        "--clippy", $clippyStatus,
        "--rust-tests", $rustTestsStatus,
        "--rust-summary", $rustSummary,
        "--ext-typecheck", $extTypecheckStatus,
        "--ext-build", $extBuildStatus,
        "--ext-tests", $extTestStatus,
        "--ext-summary", $extSummary,
        "--android-tests", $androidTestsStatus,
        "--android-summary", $androidSummary,
        "--tla-status", $tlaStatus,
        "--tla-summary", $tlaSummary,
        "--tla-model-count", "$($models.Count)",
        "--tlc-version", $tlcVersion,
        "--conformance-status", $conformanceStatus,
        "--conformance-summary", $conformanceSummary,
        "--duration", "$dur"
    )
    $reportRes = Invoke-ExternalCommand -FilePath "node" -Arguments (@("scripts/generate-qa-report.mjs") + $reportArgs) -WorkingDirectory $RepoRoot -StreamOutput:$VerboseOutput -ShowOutputOnFailure
    $reportExit = $reportRes.ExitCode

    if ($pushedRepo) {
        Pop-Location
    }
    foreach ($k in $savedEnv.Keys) {
        if ($null -eq $savedEnv[$k]) {
            Remove-Item "Env:$k" -ErrorAction SilentlyContinue
        } else {
            Set-Item "Env:$k" $savedEnv[$k]
        }
    }
}

if ($null -ne $gateError) {
    if ($reportExit -ne 0) {
        Write-Error "Verification report generator also failed with exit code $reportExit."
    }
    throw $gateError
}

if ($reportExit -ne 0) {
    throw "scripts/generate-qa-report.mjs failed with exit code $reportExit."
}

$reportPath = Join-Path $RepoRoot "docs\verification\latest-report.md"
Assert-ReportOverallGate -ReportPath $reportPath -Profile $Profile

if ($Profile -eq "full") {
    Write-Host ("All LocalPass Inverted-Pyramid quality gates PASSED in {0:N2}s!" -f $dur) -ForegroundColor Green
} elseif ($Profile -eq "affected") {
    Write-Host ("Scoped verification (-Profile affected) PASSED in {0:N2}s — unaffected layers skipped." -f $dur) -ForegroundColor Green
} else {
    Write-Host ("Scoped partial run (-Profile no-android) completed in {0:N2}s — NOT a full PASS (Android tests & traces NOT_RUN)." -f $dur) -ForegroundColor Yellow
}
