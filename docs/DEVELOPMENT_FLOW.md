# LocalPass Development Flow & Quality Assurance

This repository follows the **Inverted Pyramid** engineering model: invest primarily in deterministic code/type/lint/verification guardrails, and keep natural-language rules minimal.

---

## 1. The Inverted Pyramid

1. **Layer 1 — Deterministic Codebase & Types (Highest Priority)**:
   - Strict Rust workspace (`unsafe_code = "deny"`, `clippy` correctness/suspicious/todo/dbg denied).
   - Strict TypeScript (`strict`, `noUncheckedIndexedAccess`, `noUnusedLocals`, `noUnusedParameters`, `noImplicitReturns`).
   - Hard crate/context boundaries: `pc-helper` cannot depend on `localpass-vault`; extension `content` / `background` / `popup` cannot cross-import.
2. **Layer 2 — Custom Guardrails & Automated Linters (`scripts/guardrails.mjs`)**:
   - `LP-ARCH-001` / `LP-ARCH-002`: Crate & extension context boundary enforcement.
   - `LP-SEC-001` / `LP-SEC-002` / `LP-SEC-003` / `LP-SEC-004` / `LP-SEC-005`: Zero clipboard/persistent-storage/innerHTML in extension (with `chrome.storage.session` strictly scoped to non-secret save receipt metadata in `extension/src/background-save.ts`); `allowBackup="false"`, `AUTH_BIOMETRIC_STRONG` (`timeout=0`), `BiometricPrompt.CryptoObject`, sensitive surfaces, and encrypted `PairingStore` on Android; extension sender verification; conformance fixture, scenario, and runner hygiene; CSPRNG enforcement (`crypto.getRandomValues` / OS-seeded `SecureRandom` / Rust `OsRng`) and test-RNG isolation in production extension, Android, and Rust code.
   - `LP-SLOP-001`: Bans raw `setTimeout`/`setInterval` outside `extension/src/shared/timers.ts`, `println!`/`print!` in production Rust crates (including `crates/pc-helper/src/main.rs`), hand-written `unsafe` outside DPAPI FFI, `std::thread::sleep`, `todo!()`, `dbg!()`, and excuse comments (`HACK:`, `FIXME:`, `workaround`).
   - `LP-SPEC-001`: Verifies protocol constants, UniFFI (`localpass-core-ffi`), WASM (`localpass-wasm`), and generated Native Messaging types (`extension/src/shared/generated/native-protocol.ts`) remain synchronized across `spec/protocol.md`, Rust, Extension, and Android.
   - `LP-DOC-001`: Model & document reference integrity — keeps all `formal/*.tla` (and matching `.cfg`) models synchronized across `scripts/verify-all.ps1`, `.github/workflows/ci.yml`, `docs/FEATURE_MAP.md`, and `docs/verification/tla-coverage-report.md`, and validates `docs/FEATURE_MAP.md` links, file/directory paths, `LP-*` rule IDs, and referenced TLA+ symbols.
   - `LP-DOC-002`: English-only repository documentation — enforces English across all repository `.md` files except `README.ja.md`.
   - `LP-CI-001`: Supply-chain baseline — enforces 40-char commit SHA pinning for GitHub Actions, `--locked` on Cargo build/test/clippy commands, `npm ci` (banning `npm install`), `./android/gradlew` usage in CI, committed `Cargo.lock`, and scheduled `.github/dependabot.yml` updates (`cargo`, `npm`, `gradle`, `github-actions`).
3. **Layer 3 — Multi-Tier Verification**:
   - **Unit & Binary E2E** (`crates/e2e-tests/tests/e2e_security.rs`, extension tests, Android JUnit tests).
   - **Property-Based Testing** (`crates/e2e-tests/tests/property_invariants.rs` via `proptest`, `extension/tests/property.test.ts`).
   - **Formal & Exhaustive State-Machine Verification**: All **14** TLA+ models in `formal/*.tla` checked with TLC v1.7.4 (`scripts/verify-all.ps1` and CI `formal-tla`), plus the executable BFS model in `crates/e2e-tests/tests/state_machine_model.rs`.
   - **Bidirectional TLA+ Conformance** (`formal/conformance/`): Direction 1 validates Rust, Extension, and Android implementation traces against TLA+ adapters via `formal/conformance/trace-checker.mjs`; Direction 2 executes TLC-derived scenario bundles (`formal/conformance/scenarios/*.scenarios.json`) against Rust, Extension, and Android runners (`scripts/verify-all.ps1` and CI `formal-conformance`).
4. **Layer 4 — Minimal Natural Language (`AGENTS.md`)**:
   - Kept concise (under 75 lines), pointing only to the Feature Map, Spec, and unified verification gate.

---

## 2. Inner Loop (Local Development & Gardening)

1. Identify target `FEAT-xx` in `docs/FEATURE_MAP.md`.
2. Make minimal, boundary-respecting changes (never duplicate crypto/origin logic; never add workaround comments or raw timers).
3. Run the verification gate (`-Profile affected` during scoped ticket iteration to skip unaffected layers, or `-Profile full` for cross-cutting/formal/release verification):
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1 -Profile affected
   powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1 -Profile full
   ```
4. **Promote Downward Rule (Codebase Gardening)**:
   Whenever a bug or agent mistake occurs, resolve it at the lowest feasible pyramid layer:
   - Can an API or type make the mistake unrepresentable? -> **Refactor API / Type**
   - Can a static rule catch the whole bug class? -> **Add rule to `scripts/guardrails.mjs`**
   - Is it a protocol/security invariant? -> **Add property test or TLA+/state-machine check**
   - Only if none of the above apply -> Add a brief note to `AGENTS.md`.

---

## 3. Artifact-First Code Review

Reviewers inspect verification artifacts before reading line-by-line diffs:
- [docs/verification/latest-report.md](verification/latest-report.md): Auto-generated pass/fail report from `scripts/verify-all.ps1` across guardrails, Clippy, Rust unit/property/state-machine/E2E/conformance tests, extension build/tests, Android JUnit unit tests and fresh trace inventory validation, all 14 TLC v1.7.4 TLA+ models, and bidirectional TLA+ conformance checks (with `-Profile affected` and `-Profile no-android` clearly marked as scoped `SCOPED PASS` / `PARTIAL` runs rather than an unqualified `full` `PASS`).
- [docs/verification/tla-coverage-report.md](verification/tla-coverage-report.md): Live TLC v1.7.4 state-space metrics and requirement-by-requirement coverage across all 14 TLA+ models (`FEAT-01` through `FEAT-09`).
- [docs/verification/state-chart.md](verification/state-chart.md): Verified protocol & approval gate state transitions.
- [docs/verification/mutation-testing-pilot.md](verification/mutation-testing-pilot.md): Advisory Rust (`cargo-mutants`) production mutation testing baseline, equivalence dispositions, and Extension/Android pilot feasibility notes.
- [docs/security/THREAT_MODEL.md](security/THREAT_MODEL.md): Architecture-level threat model across all 4 trust boundaries, STRIDE traceability, and Rust FFI/WASM boundary contracts.
- GitHub Actions CI checks (`.github/workflows/ci.yml` and `.github/workflows/security-pentest.yml`): `guardrails`, `supply-chain-audit`, `rust-qa` on Ubuntu + Windows, `extension-qa`, `android-unit-tests`, `formal-tla` (all 14 models), `formal-conformance` (Rust, Extension, and Android bidirectional TLA+ conformance), and the 4 continuous penetration test suites (`pentest-protocol-crypto`, `pentest-extension-dom`, `pentest-android-surface`, `pentest-pc-ipc-installer`).

---

## 4. Outer Loop (Automated Fuzzing & Regression)

- `.github/workflows/outer-loop-fuzz.yml` runs nightly (and on manual dispatch) with `PROPTEST_CASES=2000` and `PROPTEST_KDF_CASES=32`, validating invariants under extended randomized stress.
- `.github/workflows/security-pentest.yml` runs daily at `04:00 UTC` (and on pull requests, `v*` tags, and manual dispatch) to continuously verify protocol/crypto, extension/DOM, Android security surface, and PC IPC/installer defenses.
- Any failure found by Outer Loop MUST be promoted into a deterministic regression test and/or guardrail rule.
