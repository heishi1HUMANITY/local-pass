# Formal Verification & Bidirectional Conformance (TLA+)

LocalPass verifies all security-critical protocols, state machines, and vault/transport boundaries using **14 TLA+ specifications** checked by **TLC v1.7.4**, paired with a **bidirectional conformance harness** in `formal/conformance/` linking the formal models to the Rust, MV3 Extension, and Android implementations.

See [docs/verification/tla-coverage-report.md](../docs/verification/tla-coverage-report.md) for live TLC state-space metrics and requirement-by-requirement coverage across `FEAT-01` through `FEAT-09`.

## 1. Running All 14 TLC v1.7.4 Models & Fault Mutations

Download and verify the pinned TLC v1.7.4 jar (`SHA-256: 936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`):

```bash
curl --fail --silent --show-error --location --output tla2tools.jar \
  https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar && \
printf '%s  %s\n' '936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88' tla2tools.jar | sha256sum --check
```

All 14 TLA+ specifications, `-deadlock` flags, multi-route matrices, reachability witnesses, and `Fault` mutation expectations are defined in a single manifest: [`formal/models.manifest.json`](models.manifest.json).

Run all 14 nominal models, reachability witnesses, and `Fault` mutation checks across FEAT-01 through FEAT-09 via the unified parallel runner (plus the FEAT-09 password-generation policy counting oracle):

```bash
node formal/run-tla-models.mjs --manifest formal/models.manifest.json --tlc-jar tla2tools.jar
python formal/password_generation_policy_check.py
```

Both `scripts/verify-all.ps1` (using JDK 17+ via `JAVA_HOME` / `PATH` and `TLA2TOOLS_JAR` or `$env:USERPROFILE\tools\tla2tools-1.7.4.jar`) and GitHub Actions CI (`formal-tla` in `.github/workflows/ci.yml`) execute this exact manifest runner automatically and clean up temporary TLC state directories.

## 2. Direction 1: Implementation Trace -> TLA+ Model Conformance

Direction 1 validates canonical synthetic-ID traces (`schemaVersion: "1.0.0"`) against schema, secret hygiene (`hygiene.mjs`), and the target TLA+ model via TLC v1.7.4.

Run the conformance harness self-test (hygiene unit tests, 10 valid + negative fixtures, and 3 scenario bundles):

```bash
node formal/conformance/self-test.mjs
```

Validate individual valid and negative fixtures with `trace-checker.mjs`:

```bash
# Valid fixtures (expected PASS)
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/valid-protocol-biometric-fill.json
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/valid-protocol-replay-rejected.json
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/valid-ingress-ttl-reject.json
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/valid-save-replace.json

# Negative fixtures (expected FAIL at exact phase / divergingStep)
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/neg-approval-without-biometric.json
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/neg-delivery-after-target-change.json
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/neg-delivery-after-ttl-expiry.json
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/neg-hygiene-secret-leak.json
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/neg-replay-acceptance.json
node formal/conformance/trace-checker.mjs formal/conformance/fixtures/neg-schema-non-synthetic-id.json
```

## 3. Direction 2: Model -> Implementation Scenario Runners

Direction 2 executes TLC-verified scenario bundles (`formal/conformance/scenarios/*.scenarios.json`) against the real implementation runners and checks first-divergence reporting:

- **Rust** (executable scenario runner + trace-emitting E2E conformance tests + BFS model mirror):
  ```bash
  node formal/conformance/runners/rust/run-scenarios.mjs
  cargo test -p localpass-e2e-tests --test tla_conformance --test state_machine_model
  ```

- **MV3 Extension** (conformance scenario runner + autofill/origin/save trace tests):
  ```bash
  cd extension
  npm ci
  npm run build
  node build.mjs --test
  node --test .test-dist/conformance-autofill.test.mjs .test-dist/conformance-scenarios.test.mjs
  ```

- **Android** (Kotlin conformance unit tests + trace emission + TLC validation):
  ```bash
  gradle -p android testDebugUnitTest --tests "com.localpass.app.conformance.*" --no-daemon
  node formal/conformance/runners/android/validate-android-traces.mjs
  ```
