# Production Mutation Testing Pilot Report (Issue #118)

- **Date (UTC)**: `2026-12-18`
- **Baseline Commit**: `450e0d6` (`origin/main`)
- **Tooling**: `cargo-mutants` `v27.1.0`, `rustc` `1.100.0`, 4-vCPU Ubuntu 24.04 runner
- **Feature Coverage**: Cross-cutting (`FEAT-01`..`FEAT-09`, Test Effectiveness / Layer 1–3 Verification)
- **Gate Status**: **Advisory pilot** — `scripts/verify-all.ps1` default verification gate remains fast and unaffected.

---

## 1. Scope, Exclusions & Provisional Tier Targets

### 1.1 Phase 1 Rust Pilot Scope

Six deterministic, security-critical modules across `crates/localpass-core` and `crates/vault`:

| Module | Tier | Security Responsibilities |
| :--- | :--- | :--- |
| `crates/localpass-core/src/origin.rs` | Critical Decisions (Tier 1) | HTTPS canonicalization, Dev Localhost restriction, iframe origin matching, PSL eTLD+1 subdomain matching (`FEAT-02`, `FEAT-03`, `FEAT-08`) |
| `crates/localpass-core/src/replay.rs` | Critical Decisions (Tier 1) | `±30s` clock-skew bounds, monotonic `>= 60s` replay retention, fail-closed capacity & per-owner caps (`FEAT-02`, `FEAT-03`, `FEAT-08`) |
| `crates/localpass-core/src/password_gen.rs` | Critical Decisions (Tier 1) | Unbiased rejection sampling, required-class bitmask enforcement, exact `BigUint` inclusion-exclusion counting, `>= 128`-bit space floor (`FEAT-09`) |
| `crates/vault/src/crypto.rs` | Vault & State Consistency (Tier 2) | `DeviceKeyWrapper` / `LocalSoftwareKeyWrapper`, HKDF-SHA256 entry/index key derivation, AES-256-GCM AAD binding (`FEAT-04`) |
| `crates/vault/src/password_history.rs` | Vault & State Consistency (Tier 2) | Pinned anchor preservation, `<= 2` recent cap, `<= 4096` B CBOR encoding/trimming invariants (`FEAT-08`, `FEAT-09`) |
| `crates/vault/src/backup.rs` | Vault & State Consistency (Tier 2) | 56-char Base32 Recovery Key + 20-bit BLAKE2s checksum, `LPBK\x01\x00` header/KDF validation, Argon2id + HKDF + AES-256-GCM restore (`FEAT-05`) |

### 1.2 Explicit Exclusions (`.cargo/mutants.toml`)

- `crates/mobile-ffi/**` and `crates/extension-wasm/**`: Generated UniFFI / `wasm-bindgen` bindings and thin FFI/WASM glue delegating to `localpass-core` and `localpass-vault` (`LP-SPEC-001`).
- `crates/e2e-tests/**`, `crates/phone-sim/**`, and `**/tests/**`: Test harnesses, simulator CLI, and integration test utilities.
- `scripts/verify-all.ps1`: Unchanged; mutation runs remain opt-in/advisory until CI budget and incremental caching are promoted.

### 1.3 Metric Schema & Provisional Advisory Targets

Every generated mutant is classified into exactly **one** mutually exclusive bucket (`total = killed + survived + uncovered + timed_out + invalid + reviewed_equivalent`):

- `killed`: Detected by a failing test (`cargo-mutants` `CaughtMutant`).
- `survived`: Uncaught actionable mutant (`MissedMutant` excluding proven equivalents).
- `uncovered`: `0` separately reported (`cargo-mutants` does not run a separate line-coverage pre-pass; unexecuted branches appear in `survived`).
- `timed_out`: Stopped by `--timeout` (`Timeout`, e.g., infinite loop on loop-termination mutation).
- `invalid`: Failed compilation or type checking (`Unviable`).
- `reviewed_equivalent`: Manually audited `MissedMutant` with a mathematical proof of semantic equivalence.

Effective mutation score (excluding `invalid` and `reviewed_equivalent`):
- **Actionable Kill Rate**: `killed / (killed + survived)`
- **Strict Non-Timeout Rate**: `killed / (killed + survived + timed_out)`
- **Combined Detection Rate** (counting infinite-loop timeouts as detected): `(killed + timed_out) / (killed + survived + timed_out)`

Provisional advisory targets during pilot:
- **Tier 1 (Critical Decisions)**: `>= 95%`
- **Tier 2 (Vault & State Consistency)**: `>= 90%`
- **Tier 3 (General Logic)**: `>= 80%`

---

## 2. Measured Baseline vs. Post-Remediation Results

### 2.1 Initial Baseline (Before Pilot Regression Tests)

| Module | Total | `killed` | `survived` | `uncovered` | `timed_out` | `invalid` | `reviewed_equivalent` | Actionable Kill Rate | Strict Rate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `localpass-core/src/origin.rs` | 65 | 36 | 22 | 0 | 0 | 7 | 0 | 62.1% | 62.1% |
| `localpass-core/src/replay.rs` | 28 | 20 | 8 | 0 | 0 | 0 | 0 | 71.4% | 71.4% |
| `localpass-core/src/password_gen.rs` | 236 | 155 | 30 | 0 | 13 | 28 | 10 | 83.8% | 78.3% |
| `vault/src/crypto.rs` | 65 | 36 | 8 | 0 | 0 | 21 | 0 | 81.8% | 81.8% |
| `vault/src/password_history.rs` | 90 | 50 | 30 | 0 | 0 | 8 | 2 | 62.5% | 62.5% |
| `vault/src/backup.rs` | 95 | 67 | 15 | 0 | 0 | 9 | 4 | 81.7% | 81.7% |
| **Total (Baseline)** | **579** | **364** | **113** | **0** | **13** | **73** | **16** | **76.3%** | **74.3%** |

*Note: Before manual equivalence review, raw `cargo-mutants` output reported 129 missed mutants (70 in `localpass-core`, 59 in `localpass-vault`), which decomposed into 113 actionable survivors plus 16 mathematically equivalent mutants.*

### 2.2 Post-Remediation (After Permanent Regression Tests)

| Module | Total | `killed` | `survived` | `uncovered` | `timed_out` | `invalid` | `reviewed_equivalent` | Actionable Kill Rate | Combined Detection | Target |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `localpass-core/src/origin.rs` | 65 | 58 | 0 | 0 | 0 | 7 | 0 | **100.0%** | **100.0%** | `>= 95%` |
| `localpass-core/src/replay.rs` | 28 | 28 | 0 | 0 | 0 | 0 | 0 | **100.0%** | **100.0%** | `>= 95%` |
| `localpass-core/src/password_gen.rs` | 236 | 185 | 0 | 0 | 13 | 28 | 10 | **100.0%** | **100.0%** (93.4% strict) | `>= 95%` |
| `vault/src/crypto.rs` | 65 | 44 | 0 | 0 | 0 | 21 | 0 | **100.0%** | **100.0%** | `>= 90%` |
| `vault/src/password_history.rs` | 90 | 80 | 0 | 0 | 0 | 8 | 2 | **100.0%** | **100.0%** | `>= 90%` |
| `vault/src/backup.rs` | 95 | 82 | 0 | 0 | 0 | 9 | 4 | **100.0%** | **100.0%** | `>= 90%` |
| **Total (Post-Remediation)** | **579** | **477** | **0** | **0** | **13** | **73** | **16** | **100.0%** | **100.0%** (97.3% strict) | **PASS** |

### 2.3 Measured Runtime & Build Optimization Findings

- **`crates/localpass-core` (329 mutants, `--jobs 4`)**:
  - Baseline (`--timeout 30`): `7m 16s` wall clock (unmutated test suite: `0.09s`, ~2–3s incremental compile per mutant).
  - Post-remediation (`--timeout 10`): `6m 21s` wall clock; tightening `--timeout` from 30s to 10s cuts infinite-loop overhead by 3x without false timeouts.
  - Single-file (`origin.rs`, 65 mutants): `2m 08s`.
- **`crates/vault` (250 mutants, `--jobs 4`)**:
  - Plain `dev` profile: `cargo test -p localpass-vault` takes `26.75s` (Argon2id `65536 KiB`, `t=3` unoptimized) -> projected ~28m for 250 mutants.
  - Plain `--release` profile: tests drop to `2.14s`, but LLVM optimization raises per-mutant incremental compile time to `~22s` -> projected ~23m.
  - **Optimal hybrid (`dev` + `--config profile.dev.package.argon2.opt-level=3`)**: compiles `localpass-vault` in `~2–4s` while executing Argon2id tests in `~2–3s` (`~6s` total per mutant), completing all 250 mutants in **`6m 08s`–`6m 37s`** (~4x faster than both plain `dev` and `--release`) while retaining Rust debug overflow checks. Encoded in `.cargo/mutants.toml`.

---

## 3. Key Security-Critical Survivors Promoted to Regression Tests

All **113 actionable survivors** were converted into permanent unit regression tests (`+113 killed`, zero production regressions):

1. **Required-class bitmask shift (`crates/localpass-core/src/password_gen.rs:671`)**:
   - Mutant: `required_mask |= 1u8 << class_index(cls)` -> `1u8 >> class_index(cls)` **survived**.
   - Impact: Because uppercase is `class_index == 0` (`1 >> 0 == 1`) while lowercase/digits/punctuation are indices `1..=3` (`1 >> idx == 0`), mutating `<<` to `>>` silently disabled enforcement of lowercase, digit, and punctuation requirements whenever uppercase was present.
   - Fix: Added deterministic generator test (`mutation_regression_required_classes_counting_biguint_and_policy_bounds`) forcing all-uppercase draws when digits are required, plus exact inclusion-exclusion decimal counts, `BigUint` multi-limb carry/borrow vectors, byte-mapping bounds (`0`, `256`, `257`), and policy bounds (`15/16/128/129`, `94/95` exclusions).
2. **Constant vault index KDF (`crates/vault/src/crypto.rs:141`)**:
   - Mutant: replacing `derive_index_key` with constant `[0; 32]` or `[1; 32]` **survived** because roundtrip encrypt/decrypt tests reused the same mocked key.
   - Fix: Added explicit HKDF-SHA256 vector check, cross-DEK decryption isolation (`encrypt_vault_index(dek1)` must fail `decrypt_vault_index(dek2)`), nested `from_or_create_key_file` directory creation/reload/corrupt-length tests, and `Debug` redaction checks (`mutation_regression_key_wrapper_file_debug_and_index_kdf`).
3. **Origin validation & scheme-without-`://` defense-in-depth (`crates/localpass-core/src/origin.rs`)**:
   - Survivors included `is_dev_localhost`, `is_registrable_domain`, `OriginErrorCode::OriginMismatch -> ProtocolError`, `validate_frame_urls_detailed`, `.localhost`/`.local`/empty-label/unlisted-TLD PSL checks, backslash extra-component detection, and post-parse userinfo/path checks (`https:user@example.com`, `https:example.com/login`).
   - Fix: Added `mutation_regression_origin_validation_and_psl_boundaries`.
4. **Scoped replay clock-skew boundary (`crates/localpass-core/src/replay.rs:179`)**:
   - Mutant: `>` -> `>=` and `==` in `ScopedReplayGuard::check_and_record` survived because exact `±30_000 ms` vs `±30_001 ms` skew had not been tested on `ScopedReplayGuard`, alongside `ReplayGuard::{now_ms, check_and_record_now, is_empty, len}`.
   - Fix: Added `mutation_regression_replay_helpers_and_scoped_skew_boundaries`.
5. **Backup header bounds & individual KDF parameter validation (`crates/vault/src/backup.rs`)**:
   - Survivors included 10-byte prefix boundary (`9` vs `10`), ciphertext truncation (`15` vs `16` bytes GCM tag), individual KDF field tampering (`kdf`, `m_kib`, `t`, `p`), ASCII wrong-length recovery key, `Debug` redaction, and `bstr_fixed` `expecting`/`visit_byte_buf` paths.
   - Fix: Added `mutation_regression_backup_header_validation_debug_and_visitors`.
6. **Password history `displace()` & exact 4096-byte trimming boundary (`crates/vault/src/password_history.rs`)**:
   - Survivors included `displace()` deduplication/eviction/trimming, `is_empty`, `Debug` redaction, oversized pre-populated `recent` drain math (`len - 2` vs `len / 2`), and exact `4096` vs `4097` byte CBOR limits with both empty and non-empty `recent` lists.
   - Fix: Added `mutation_regression_displace_debug_is_empty_and_exact_4096_boundaries`.

---

## 4. Documented Equivalence Dispositions (`reviewed_equivalent = 16`) & Timeouts (`timed_out = 13`)

### 4.1 Mathematically Proven Equivalent Mutants (16 total)

| Location | Mutation | Equivalence Proof |
| :--- | :--- | :--- |
| `password_gen.rs:256:18` | `BigUint::add_assign`: `if carry > 0` -> `>=` | When `carry == 0`, pushing `0u64` is immediately popped by `self.trim()` on the very next line. |
| `password_gen.rs:273:22` | `BigUint::checked_sub`: `diff += 1i128 << 64` -> `-=` | Immediately truncated via `diff as u64`; adding or subtracting `2^64` leaves bits `0..64` identical in two's complement. |
| `password_gen.rs:273:31` | `BigUint::checked_sub`: `1i128 << 64` -> `>>` | `1i128 >> 64 == 0`; `diff as u64` already yields the low 64 bits modulo `2^64`. |
| `password_gen.rs:289:27` | `BigUint::mul`: `self.is_zero() \|\| other.is_zero()` -> `&&` | Performance fast-path only: when either operand has empty `limbs`, the nested loop does 0 writes and `res.trim()` still yields `BigUint::zero()`. |
| `password_gen.rs:322:18` | `BigUint::pow`: `if e > 0` -> `>=` | Always true for `usize`; when `e == 0`, squares unused local `b` once before `while e > 0` exits and returns unchanged `result`. |
| `password_gen.rs:350:35` | `BigUint::div_rem_u32`: `(rem << 32) \| (*limb >> 32)` -> `^` | `rem < d <= u32::MAX` occupies bits `32..64` and `*limb >> 32` occupies bits `0..32` (disjoint bitfields). |
| `password_gen.rs:353:36` | `BigUint::div_rem_u32`: `(rem << 32) \| (*limb & 0xffff_ffff)` -> `^` | Disjoint bitfields (`32..64` vs `0..32`). |
| `password_gen.rs:356:34` | `BigUint::div_rem_u32`: `(q_hi << 32) \| q_lo` -> `^` | Both quotients satisfy `< 2^32`, so `(q_hi << 32)` (`32..64`) and `q_lo` (`0..32`) are disjoint. |
| `password_gen.rs:383:42` | `count_from_counts`: `alphabet_size == 0 \|\| length < required_sizes.len()` -> `&&` | Fast-path only: when `alphabet_size == 0`, every subset has `remaining == 0`; when `length < required_sizes.len()`, inclusion-exclusion over disjoint required sets mathematically evaluates to `pos_sum - neg_sum == 0`. |
| `password_gen.rs:394:34` | `count_from_counts`: `(mask & (1 << i)) != 0` -> `==` | Complementing every bit of `mask` is a bijection on `0..(1 << k)` and `popcount` is accumulated inside the same `if`, so all `2^k` subsets are summed with identical signs in reverse order. |
| `backup.rs:189:44` | `compute_checksum_chars`: `((d[0] as u32) << 12) \| ((d[1] as u32) << 4)` -> `^` | Disjoint bitfields (`12..20` vs `4..12`). |
| `backup.rs:189:67` | `compute_checksum_chars`: `... \| ((d[2] as u32) >> 4)` -> `^` | Disjoint bitfields (`4..20` vs `0..4`). |
| `backup.rs:267:30` (x2) | `OfflineBackup::export_deterministic`: `header_cbor.len() > MAX_BACKUP_HEADER_BYTES` -> `==`, `>=` | `BackupHeader` inside `export_deterministic` has fixed constant-size fields (~88 CBOR bytes, strictly `< 4096`), so all three comparisons are unconditionally `false`. |
| `password_history.rs:80:38` | `PasswordHistory::displace`: `next_recent.len() > MAX_RECENT_HISTORY` -> `>=` | At `len == 2`, `drop_count = 2 - 2 = 0` and `drain(0..0)` is a semantic no-op. |
| `password_history.rs:131:38` | `PasswordHistory::displace_strict`: `next_recent.len() > MAX_RECENT_HISTORY` -> `>=` | Same as above: `drain(0..0)` at `len == 2` is a no-op. |

### 4.2 Infinite-Loop Timeouts (`timed_out = 13`)

All 13 `Timeout` outcomes occur in `crates/localpass-core/src/password_gen.rs` on `BigUint` loop-termination invariants (`trim` lines `236`, `is_zero` line `242`, `pow` lines `317`/`321`, `div_rem_u32` lines `347`/`350`/`351`/`352`/`353`/`354`) where the mutation prevents `while !tmp.is_zero()` or `while e > 0` from converging. They are reliably caught by `--timeout 10` and accounted for separately in `timed_out` so they never inflate `killed`.

---

## 5. Advisory PR Diff-Filtered Check (`cargo-mutants --in-diff`) Evaluation

### 5.1 Measured Benchmark

Tested against a realistic 1-hunk PR diff touching `ScopedReplayGuard::check_and_record` (`crates/localpass-core/src/replay.rs:179`):
- **Generated mutants**: 4 (all 4 caught).
- **Measured runtime**: **`81s`** wall clock (`21s` unmutated baseline build + `~15s/mutant` with `--jobs 4`).
- **Projected PR budget**: Typical 1–3 hunk PR touching 10–25 mutants in `localpass-core` or `localpass-vault` finishes in **`~2–4 minutes`** on 4-vCPU GitHub Actions Ubuntu runners with warm `Swatinem/rust-cache` and `.cargo/mutants.toml`.

### 5.2 Recommendation

- **Default `scripts/verify-all.ps1` / blocking PR gate**: **NO-GO** (full 579-mutant pilot takes ~12.5m; even diff-filtered adds 1.5–4m + external `cargo-mutants` binary installation). Keep `verify-all.ps1` fast and unaffected.
- **Advisory PR diff-filtered workflow (`.github/workflows/mutation-advisory.yml`, non-blocking / `continue-on-error: true` or nightly scheduled run)**: **GO** for Phase 1B. Pin the `cargo-mutants` release binary with SHA-256 verification (`LP-CI-001`), pass `--in-diff` against `origin/main...HEAD`, restrict to `crates/localpass-core` and `crates/vault`, and upload `mutants.out/outcomes.json` as an artifact.

---

## 6. Phase 2 & Phase 3 Feasibility Evaluation (Extension & Android)

### 6.1 Phase 2: Extension Mutation Pilot (`StrykerJS` Incremental Mode)

- **Target Policy Scope** (8 pure-TS files, `3,672` LOC):
  - `extension/src/background-core.ts` (1,189), `extension/src/background-save.ts` (979), `extension/src/background-sender.ts` (252), `extension/src/background-localhost.ts` (105), `extension/src/content-core.ts` (343), `extension/src/content-save.ts` (496), `extension/src/content-save-policy.ts` (87), `extension/src/content/dom-safe.ts` (221).
- **Mandatory Exclusions**:
  - `extension/src/shared/generated/native-protocol.ts` (auto-generated via `ts-rs`).
  - `extension/src/shared/origin.ts`, `extension/src/shared/password-generator.ts`, `extension/src/shared/wasm-*.ts` (thin WASM delegates whose logic is already mutated in Rust `crates/localpass-core`).
  - `extension/src/shared/timers.ts` (timer wrapper) and `extension/src/popup/*` (DOM presentation wiring).
- **Measured Test Suite Baseline**:
  - Full `npm test` (139 tests across 19 suites including `esbuild` + TLA+ conformance checks): **`14.98s`** wall clock.
  - 9-suite policy/DOM unit subset (`save-policy`, `content-save`, `background-save`, `background`, `background-wiring`, `content`, `content-lifecycle`, `dom-safe`, `pentest-dom-extension`, 96 tests): **`3.78s`** wall clock (~`2.4s` excluding the 1.3s TLA+ conformance test inside `save-policy.test.ts`).
- **Technical Constraints & Risks**:
  1. **Custom test harness**: `extension/package.json` uses `esbuild` (`extension/build.mjs --test` with custom `nodeWasmLoaderPlugin` swapping `wasm-loader.browser.ts` -> `wasm-loader.node.ts`) + Node 22 built-in `node:test` + TypeScript `7.0.2`. StrykerJS lacks a first-class `node:test` + custom `esbuild` plugin runner; using Stryker's `command` runner disables per-test coverage analysis, meaning each mutant re-runs the configured command (~`3–4s` per mutant -> ~`25–40m` uncached for ~500–800 mutants unless sharded or incremental).
  2. **Supply-chain / license hygiene (`LP-CI-001`, `scripts/check-licenses.mjs`)**: Adding `@stryker-mutator/core` as a workspace `devDependency` pulls ~100+ transitive npm packages into `extension/package-lock.json` and requires license allowlist auditing.
- **Go / No-Go Verdict**: **CONDITIONAL GO** (advisory / nightly only, **not** blocking PR CI). Proceed in a dedicated follow-up issue by:
  1. Starting with a narrow 3-file pilot (`content-save-policy.ts`, `background-sender.ts`, `content/dom-safe.ts`, 560 LOC) using `--incremental` with a cached `stryker-incremental.json`.
  2. Separating the 1.3s TLA+ conformance test out of the mutation test command so each mutant evaluates in `< 1.5s`.
  3. Installing Stryker only in an isolated advisory CI tool directory (or after auditing transitive licenses under `scripts/check-licenses.mjs`) so production `extension/package-lock.json` stays lean.

### 6.2 Phase 3: Android Mutation Pilot (`PIT` Bytecode Mutation)

- **Target Policy Scope** (11 pure-Kotlin coordinator/policy files, `1,479` LOC):
  - `save/RemoteSaveCoordinator.kt` (277), `save/BrowserSaveCoordinator.kt` (283), `save/SaveReplayWindow.kt` (23), `save/GeneratedDraftController.kt` (441), `FillApprovalLifecycle.kt` (122), `FillSessionCoordinator.kt` (128), `autofill/NativeFieldPolicy.kt` (9), `autofill/BrowserSaveProvenance.kt` (36), `vault/PasswordHistory.kt` (69), `vault/VaultBackupCodec.kt` (34), `security/SensitiveSurfaceCoordinator.kt` (57).
- **Mandatory Exclusions**:
  - `uniffi.localpass_core_ffi.*` (generated UniFFI bindings under `build/generated/source/uniffi`).
  - `crypto/*` and `protocol/*` thin Rust/UniFFI wrappers (`OriginMatcher.kt`, `ReplayGuard.kt`, `VaultCrypto.kt`, `BackupCrypto.kt`, `PasswordGenerator.kt`, `NoiseSession.kt`), Compose UI screens (`ui/*`), Android framework services/activities (`LocalPassAutofillService.kt`, `MainActivity.kt`, `KeystoreManager.kt`), and `conformance/*` tests.
- **Technical Constraints & Risks**:
  1. **AGP `8.7.2` + Kotlin `2.4.21` plugin lag**: `android/app` is a `com.android.application` module. Upstream `info.solidsoft.pitest` does not support Android application variants, and community Android wrappers (`pl.droidsonroids.gradle:gradle-pitest-plugin`) historically lag behind AGP 8.7+ and Kotlin 2.4+ bytecode/Compose compiler plugins.
  2. **Native JNA UniFFI dependency**: Unit tests load `target/debug/liblocalpass_core_ffi.so` via `-Djna.library.path`, and `app.cash.licensee` enforces strict APK license allowlists.
- **Go / No-Go Verdict**: **CONDITIONAL GO** (advisory / nightly only, contingent on build architecture). Do **not** add unmaintained AGP PIT plugins to `android/app/build.gradle.kts`. Instead, choose one of two clean follow-up paths:
  1. **Preferred**: Extract the 11 pure Kotlin/JVM policy & coordinator classes (which have zero Android framework imports) into a pure `kotlin("jvm")` Gradle subproject (`android/policy-core`), where standard `info.solidsoft.pitest` (`pitest-junit5` / JUnit 4) works natively on JVM 17 with fast incremental runs and zero impact on `app:licensee`.
  2. **Alternative (no module split)**: Run PIT's standalone `org.pitest.mutationtest.commandline.MutationCoverageReport` CLI in an advisory CI job directly against compiled `app/build/tmp/kotlin-classes/debugUnitTest` with `--targetClasses` restricted to the 11 classes and `--jvmArgs -Djna.library.path=...`.

---

## 7. Reproducible Local Commands

Run from repository root after installing `cargo-mutants` (`v27.1.0`; configuration is picked up automatically from `.cargo/mutants.toml`):

```bash
# Phase 1 localpass-core pilot (329 mutants, ~6m on 4 vCPUs)
cargo mutants -p localpass-core \
  --file crates/localpass-core/src/origin.rs \
  --file crates/localpass-core/src/replay.rs \
  --file crates/localpass-core/src/password_gen.rs \
  --jobs 4 --timeout 10

# Phase 1 localpass-vault pilot (250 mutants, ~6m on 4 vCPUs with argon2 opt-level=3 from .cargo/mutants.toml)
cargo mutants -p localpass-vault \
  --file crates/vault/src/crypto.rs \
  --file crates/vault/src/password_history.rs \
  --file crates/vault/src/backup.rs \
  --jobs 4 --timeout 25

# Advisory PR diff-filtered check (~1.5-4m depending on diff size)
git diff origin/main...HEAD > /tmp/pr.diff
cargo mutants --in-diff /tmp/pr.diff --jobs 4 --timeout 20
```
