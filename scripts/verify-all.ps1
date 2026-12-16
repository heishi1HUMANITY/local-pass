<#
.SYNOPSIS
    Unified LocalPass Inverted-Pyramid quality gate:
    1) Custom Guardrails linter + unit tests + gate/validator unit tests
    2) Rust fmt + Clippy (-D warnings)
    3) Rust workspace tests (unit + property + state-machine model + binary E2E + TLA conformance)
    4) Extension TypeScript strict check, build, and tests (unit + property + conformance)
    5) Android host FFI build + Gradle JVM unit tests (fresh trace generation)
    6) Formal TLA+ model checks (all 14 models + generation matrix + policy oracle)
    7) Bidirectional TLA+ conformance checks (self-test, Rust scenarios, Android trace inventory)
    8) Verification report generation (docs/verification/latest-report.md)
#>
[CmdletBinding()]
param(
    [ValidateSet("full", "no-android")]
    [string]$Profile = "full"
)

$ErrorActionPreference = "Stop"
$sw = [System.Diagnostics.Stopwatch]::StartNew()

$RepoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "verify-all-lib.ps1")

$savedEnv = @{
    PATH                           = $env:PATH
    JAVA_HOME                      = $env:JAVA_HOME
    ANDROID_HOME                   = $env:ANDROID_HOME
    ANDROID_SDK_ROOT               = $env:ANDROID_SDK_ROOT
    TLA2TOOLS_JAR                  = $env:TLA2TOOLS_JAR
    LOCALPASS_CONFORMANCE_BUILD_ID = $env:LOCALPASS_CONFORMANCE_BUILD_ID
    LOCALPASS_CONFORMANCE_GIT_REV  = $env:LOCALPASS_CONFORMANCE_GIT_REV
    LOCALPASS_CONFORMANCE_TRACE_DIR = $env:LOCALPASS_CONFORMANCE_TRACE_DIR
    LOCALPASS_REQUIRE_REAL_TLC     = $env:LOCALPASS_REQUIRE_REAL_TLC
}

$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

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

$gateError = $null
$reportExit = 0
$pushedRepo = $false

try {
    Push-Location $RepoRoot
    $pushedRepo = $true

    Write-Host "=== [1/8] Running Architecture & Security Guardrails ===" -ForegroundColor Cyan
    $guardrailsStatus = "FAIL"
    $gRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("scripts/guardrails.mjs") -WorkingDirectory $RepoRoot -StreamOutput
    if ($gRes.ExitCode -ne 0) { throw "guardrails.mjs failed" }

    $guardrailSuites = @(
        "scripts/guardrails.test.mjs",
        "scripts/check-licenses.test.mjs",
        "scripts/pentest-installer.test.mjs",
        "formal/conformance/runners/android/validate-android-traces.test.mjs",
        "scripts/verify-gate.test.mjs"
    )
    $lRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("scripts/check-licenses.mjs") -WorkingDirectory $RepoRoot -StreamOutput
    if ($lRes.ExitCode -ne 0) { throw "check-licenses.mjs failed" }

    $guardrailPassSum = 0
    foreach ($suite in $guardrailSuites) {
        $tRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("--test", $suite) -WorkingDirectory $RepoRoot -StreamOutput
        if ($tRes.ExitCode -ne 0) { throw "$suite failed" }
        $counts = Parse-NodeTestCounts -OutputText $tRes.Combined
        $guardrailPassSum += $counts.Passed
    }
    $guardrailsStatus = "PASS"
    $guardrailsSummary = "guardrails.mjs + check-licenses.mjs + $guardrailPassSum unit tests across $($guardrailSuites.Count) suites"

    Write-Host "=== [2/8] Running Rust fmt & Clippy (-D warnings) ===" -ForegroundColor Cyan
    $fmtStatus = "FAIL"
    $fmtRes = Invoke-ExternalCommand -FilePath "cargo" -Arguments @("fmt", "--all", "--", "--check") -WorkingDirectory $RepoRoot -StreamOutput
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
        $cRes = Invoke-ExternalCommand -FilePath "cargo" -Arguments $cArgs -WorkingDirectory $RepoRoot -StreamOutput
        if ($cRes.ExitCode -ne 0) { throw "cargo $($cArgs[0]) failed" }
    }
    $clippyStatus = "PASS"

    Write-Host "=== [3/8] Running Rust workspace tests (Unit + Property + State-Machine + E2E) ===" -ForegroundColor Cyan
    $rustTestsStatus = "FAIL"
    $r1 = Invoke-ExternalCommand -FilePath "cargo" -Arguments @("test", "--locked", "--workspace") -WorkingDirectory $RepoRoot -StreamOutput
    if ($r1.ExitCode -ne 0) { throw "cargo test --locked --workspace failed" }
    $r2 = Invoke-ExternalCommand -FilePath "cargo" -Arguments @("test", "--locked", "-p", "localpass-pc-helper", "--features", "ts-export") -WorkingDirectory $RepoRoot -StreamOutput
    if ($r2.ExitCode -ne 0) { throw "ts-export drift check failed" }
    $rustCounts1 = Parse-CargoTestCounts -OutputText $r1.Combined
    $rustCounts2 = Parse-CargoTestCounts -OutputText $r2.Combined
    $rustPassed = $rustCounts1.Passed + $rustCounts2.Passed
    $rustTestsStatus = "PASS"
    $rustSummary = "$rustPassed passed, 0 failed across workspace and ts-export drift suites"

    Write-Host "=== [4/8] Running Browser Extension WASM Build, Typecheck, Build & Tests ===" -ForegroundColor Cyan
    $wRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("scripts/build-extension-wasm.mjs") -WorkingDirectory $RepoRoot -StreamOutput
    if ($wRes.ExitCode -ne 0) { throw "build-extension-wasm.mjs failed" }

    $ExtDir = Join-Path $RepoRoot "extension"
    $ciRes = Invoke-ExternalCommand -FilePath "npm.cmd" -Arguments @("ci") -WorkingDirectory $ExtDir -StreamOutput
    if ($ciRes.ExitCode -ne 0) { throw "npm.cmd ci failed" }

    $extTypecheckStatus = "FAIL"
    $tcRes = Invoke-ExternalCommand -FilePath "npm.cmd" -Arguments @("run", "typecheck") -WorkingDirectory $ExtDir -StreamOutput
    if ($tcRes.ExitCode -ne 0) { throw "npm.cmd run typecheck failed" }
    $extTypecheckStatus = "PASS"

    $extBuildStatus = "FAIL"
    $bRes = Invoke-ExternalCommand -FilePath "npm.cmd" -Arguments @("run", "build") -WorkingDirectory $ExtDir -StreamOutput
    if ($bRes.ExitCode -ne 0) { throw "npm.cmd run build failed" }
    $extBuildStatus = "PASS"

    $extTestStatus = "FAIL"
    $etRes = Invoke-ExternalCommand -FilePath "npm.cmd" -Arguments @("test") -WorkingDirectory $ExtDir -StreamOutput
    if ($etRes.ExitCode -ne 0) { throw "npm.cmd test failed" }
    $extCounts = Parse-NodeTestCounts -OutputText $etRes.Combined
    $extTestStatus = "PASS"
    $extSummary = "$($extCounts.Passed) passed, 0 failed ($($extCounts.Skipped) skipped) across unit, property, and conformance suites"

    Write-Host "=== [5/8] Running Android Host FFI & Gradle Unit Tests ===" -ForegroundColor Cyan
    $gitRev = Get-GitHeadRev -RepoRoot $RepoRoot
    $buildId = New-ConformanceBuildId
    if ($Profile -eq "no-android") {
        $androidTestsStatus = "NOT_RUN"
        $androidSummary = "Excluded by -Profile no-android (scoped partial run; NOT a full PASS)"
        Write-Host "  -> Skipping Android FFI & Gradle tests (-Profile no-android)" -ForegroundColor Yellow
    } else {
        $javaForAndroid = Resolve-JavaExe -AllowMissing
        $androidSdk = Resolve-AndroidSdk -RepoRoot $RepoRoot
        $gradlewPath = Join-Path $RepoRoot "android\gradlew.bat"
        $missingPrereqs = @()
        if (-not $javaForAndroid) { $missingPrereqs += "JDK 17+ (JAVA_HOME)" }
        if (-not $androidSdk) { $missingPrereqs += "Android SDK (ANDROID_HOME / ANDROID_SDK_ROOT / android/local.properties)" }
        if (-not (Test-Path -LiteralPath $gradlewPath -PathType Leaf)) { $missingPrereqs += "android/gradlew.bat" }
        if ($missingPrereqs.Count -gt 0) {
            $androidTestsStatus = "NOT_RUN"
            $androidSummary = "Missing Android prerequisites ($($missingPrereqs -join ', ')); use -Profile no-android for a scoped partial run"
            throw "Android prerequisites missing for full profile: $($missingPrereqs -join ', ')"
        }

        $androidTestsStatus = "FAIL"
        $ffiRes = Invoke-ExternalCommand -FilePath "cargo" -Arguments @("build", "--locked", "-p", "localpass-core-ffi") -WorkingDirectory $RepoRoot -StreamOutput
        if ($ffiRes.ExitCode -ne 0) { throw "cargo build --locked -p localpass-core-ffi failed" }

        $androidCounts = Invoke-AndroidUnitTests -RepoRoot $RepoRoot -GradlewPath $gradlewPath -BuildId $buildId -GitRev $gitRev
        $androidTestsStatus = "PASS"
        $androidSummary = "$($androidCounts.Passed) passed, 0 failed ($($androidCounts.Skipped) skipped) across $($androidCounts.Suites) Gradle JUnit suites"
    }

    Write-Host "=== [6/8] Running Formal TLA+ Model Checks (All $($models.Count) Models) ===" -ForegroundColor Cyan
    $tlaStatus = "FAIL"
    $javaExe = Resolve-JavaExe
    $tlcJar = Resolve-TlcJar -Root $RepoRoot
    $FormalDir = Join-Path $RepoRoot "formal"
    $modelsPassed = 0

    try {
        foreach ($m in $models) {
            Write-Host "  -> Checking $($m.name)..." -ForegroundColor Gray
            $tlcArgs = @("-cp", $tlcJar, "tlc2.TLC", "-workers", "auto")
            if ($m.deadlock) { $tlcArgs += "-deadlock" }
            $tlcArgs += @("-config", "$($m.name).cfg", "$($m.name).tla")
            $tlcRes = Invoke-ExternalCommand -FilePath $javaExe -Arguments $tlcArgs -WorkingDirectory $FormalDir
            $tlcLines = $tlcRes.Combined -split "`r?`n" | Where-Object {
                $_ -match "TLC2 Version|states generated|distinct states|depth|Model checking completed|Error:"
            }
            foreach ($tl in $tlcLines) {
                Write-Host "     $tl"
            }
            if ($tlcRes.ExitCode -ne 0 -or ($tlcRes.Combined -notmatch "Model checking completed\.\s*No error has been found\.")) {
                throw "TLC model check failed for $($m.name)"
            }
            if ($tlcVersion -eq "version not reported") {
                $tlcVersion = Parse-TlcVersion -OutputText $tlcRes.Combined
            }
            $modelsPassed++
        }
    } finally {
        $statesDir = Join-Path $FormalDir "states"
        if (Test-Path -LiteralPath $statesDir) {
            Remove-Item -LiteralPath $statesDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host "  -> Running password generation TLA+ matrix & counting oracle..." -ForegroundColor Gray
    $genRes = Invoke-ExternalCommand -FilePath "python" -Arguments @("formal/check_generation_models.py", $tlcJar) -WorkingDirectory $RepoRoot -StreamOutput
    if ($genRes.ExitCode -ne 0) { throw "formal/check_generation_models.py failed" }
    $genCounts = Parse-GenerationMatrixOutput -OutputText $genRes.Combined

    $polRes = Invoke-ExternalCommand -FilePath "python" -Arguments @("formal/password_generation_policy_check.py") -WorkingDirectory $RepoRoot -StreamOutput
    if ($polRes.ExitCode -ne 0) { throw "formal/password_generation_policy_check.py failed" }
    $polCounts = Parse-PolicyOracleOutput -OutputText $polRes.Combined

    $tlaStatus = "PASS"
    $tlaSummary = "$modelsPassed/$($models.Count) TLA+ models + $($genCounts.Passed)/$($genCounts.Total) generation matrix checks + $($polCounts.Policies) policy oracle checks passed ($tlcVersion)"

    Write-Host "=== [7/8] Running Bidirectional Implementation Conformance ===" -ForegroundColor Cyan
    $conformanceStatus = "FAIL"
    $selfRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("formal/conformance/self-test.mjs") -WorkingDirectory $RepoRoot
    if ($selfRes.ExitCode -ne 0) {
        Write-Host $selfRes.Combined
        throw "formal/conformance/self-test.mjs failed"
    }
    $selfJson = $selfRes.StdOut | ConvertFrom-Json
    if (-not $selfJson.ok) { throw "self-test.mjs reported ok=false" }
    $fixtureCount = @($selfJson.direction1Fixtures).Count
    $selfBundleCount = [int]$selfJson.direction2Scenarios.bundleCount
    $selfScenarioCount = [int]$selfJson.direction2Scenarios.totalScenarios

    $rustScenRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("formal/conformance/runners/rust/run-scenarios.mjs") -WorkingDirectory $RepoRoot
    if ($rustScenRes.ExitCode -ne 0) {
        Write-Host $rustScenRes.Combined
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
    $realTlcTestRes = Invoke-ExternalCommand -FilePath "node" -Arguments @("--test", "formal/conformance/runners/android/validate-android-traces.test.mjs") -WorkingDirectory $RepoRoot -StreamOutput
    if ($realTlcTestRes.ExitCode -ne 0) { throw "validate-android-traces.test.mjs (LOCALPASS_REQUIRE_REAL_TLC=1) failed" }

    if ($Profile -eq "full") {
        $valRes = Invoke-ExternalCommand -FilePath "node" -Arguments @(
            "formal/conformance/runners/android/validate-android-traces.mjs",
            "--json",
            "--expected-git-rev", $gitRev,
            "--expected-build-id", $buildId
        ) -WorkingDirectory $RepoRoot
        if ($valRes.ExitCode -ne 0) {
            Write-Host $valRes.Combined
            throw "validate-android-traces.mjs failed (exit code $($valRes.ExitCode))"
        }
        $valJson = $valRes.StdOut | ConvertFrom-Json
        if (-not $valJson.ok -or [int]$valJson.totalExpected -le 0 -or [int]$valJson.passed -ne [int]$valJson.totalExpected) {
            throw "Android trace inventory validation incomplete: $($valJson.passed)/$($valJson.totalExpected)"
        }
        $conformanceStatus = "PASS"
        $conformanceSummary = "self-test ($fixtureCount fixtures, $selfBundleCount bundles / $selfScenarioCount scenarios) + Rust runner ($rustScenarioPassed/$rustBundleCount scenarios/bundles) + Extension conformance + Android ($($valJson.passed)/$($valJson.totalExpected) fresh traces validated)"
    } else {
        $conformanceStatus = "PARTIAL"
        $conformanceSummary = "self-test ($fixtureCount fixtures, $selfBundleCount bundles / $selfScenarioCount scenarios) + Rust runner ($rustScenarioPassed/$rustBundleCount scenarios/bundles) + Extension conformance; Android traces NOT_RUN (-Profile no-android)"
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
    $reportRes = Invoke-ExternalCommand -FilePath "node" -Arguments (@("scripts/generate-qa-report.mjs") + $reportArgs) -WorkingDirectory $RepoRoot -StreamOutput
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
    Write-Host "All LocalPass Inverted-Pyramid quality gates PASSED!" -ForegroundColor Green
} else {
    Write-Host "Scoped partial run (-Profile no-android) completed — NOT a full PASS (Android tests & traces NOT_RUN)." -ForegroundColor Yellow
}
