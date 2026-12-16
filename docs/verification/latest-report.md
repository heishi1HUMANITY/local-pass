# LocalPass Verification Report

- **Generated (UTC)**: `2026-12-16T04:05:40.379Z`
- **Profile**: `full`
- **Overall Gate**: **PASS** (532.33s)
- **State Machine Artifact**: [docs/verification/state-chart.md](state-chart.md)
- **TLA+ Coverage Report**: [docs/verification/tla-coverage-report.md](tla-coverage-report.md)
- **Formal TLA+ Spec**: [formal/LocalPassProtocol.tla](../../formal/LocalPassProtocol.tla)

## 1. Layer Summary (Inverted Pyramid)

| Layer | Check | Status | Details |
| :--- | :--- | :--- | :--- |
| **Layer 2 (Guardrails)** | `node scripts/guardrails.mjs` | **PASS** | guardrails.mjs + check-licenses.mjs + 84 unit tests across 5 suites |
| **Layer 1/2 (Rust Format)** | `cargo fmt --all -- --check` | **PASS** | Workspace formatting |
| **Layer 1/2 (Rust Clippy)** | `cargo clippy --locked --workspace --all-targets -- -D warnings` | **PASS** | `unsafe_code = "deny"`, correctness/suspicious/todo/dbg denied |
| **Layer 3 (Rust Tests)** | `cargo test --locked --workspace` | **PASS** | 200 passed, 0 failed across workspace and ts-export drift suites |
| **Layer 1 (TS Strict)** | `npm.cmd run typecheck` | **PASS** | `strict`, `noUncheckedIndexedAccess`, `noUnusedLocals`, `noUnusedParameters` |
| **Layer 1 (Ext Bundle)** | `npm.cmd run build` | **PASS** | Bundled MV3 extension in `extension/dist/` |
| **Layer 3 (Ext Tests)** | `npm.cmd test` | **PASS** | 136 passed, 0 failed (0 skipped) across unit, property, and conformance suites |
| **Layer 3 (Android Tests)** | `gradlew.bat -p android testDebugUnitTest` | **PASS** | 179 passed, 0 failed (0 skipped) across 37 Gradle JUnit suites |
| **Formal TLA+ Model Checks** | `tlc2.TLC` (14 specs, TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)) | **PASS** | 14/14 TLA+ models + 59/59 generation matrix checks + 2480 policy oracle checks passed (TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)) ([tla-coverage-report.md](tla-coverage-report.md)) |
| **Implementation Conformance** | Bidirectional TLA+ Conformance | **PASS** | self-test (15 fixtures, 4 bundles / 11 scenarios) + Rust runner (11/4 scenarios/bundles) + Extension conformance + Android (18/18 fresh traces validated) |

## 2. Feature Coverage Matrix

| Feature ID | Verified By |
| :--- | :--- |
| **FEAT-01** (QR Pairing & SAS) | `LocalPassPairing.tla`, `LocalPassProtocol.tla`, `localpass-core` Noise_IK tests, `e2e_security::test_1_pairing_and_noise_kk_e2e`, `tla_conformance::feat01_pairing_traces_conform`, `Feat0107ConformanceTest`, `LP-ARCH-002`, `LP-SPEC-001` |
| **FEAT-02** (Biometric Autofill) | `LocalPassProtocol.tla`, `LocalPassAutofill.tla`, `e2e_security::test_4_native_messaging_binary_e2e`, `property_invariants::prop_cbor_fill_messages_and_replay_guard`, `extension/tests/property.test.ts`, `conformance-autofill.test.ts`, `conformance-scenarios.test.ts`, `state_machine_model`, `Feat0203ConformanceTest`, `LP-SEC-001/002` |
| **FEAT-03** (Anti-Phishing & Replay) | `LocalPassOriginReplay.tla`, `LocalPassProtocol.tla`, `e2e_security::test_2_negative_security_cases`, `property_invariants::prop_origin_validator_never_panics_and_enforces_security`, `extension/tests/origin.test.ts`, `tla_conformance::pilot_feat03_origin_mismatch_and_replay_rejection`, `Feat0203ConformanceTest` |
| **FEAT-04** (Zero-Knowledge Vault) | `LocalPassVault.tla`, `LocalPassProtocol.tla`, `localpass-vault` unit tests, `property_invariants::prop_vault_zero_knowledge_and_aad_integrity`, `tla_conformance::feat04_05_06_vault_backup_transport_traces_conform`, `Feat040506ConformanceTest`, `LP-ARCH-001`, `LP-SEC-002` |
| **FEAT-05** (Offline LPBK Backup) | `LocalPassBackup.tla`, `e2e_security::test_3_offline_backup_and_restore_e2e`, `property_invariants::prop_recovery_key_roundtrip_and_single_char_typo_detection`, `prop_lpbk_backup_tamper_resistance`, `lpbk_backup_tests.rs`, `Feat040506ConformanceTest` |
| **FEAT-06** (Transport LAN/BLE) | `LocalPassTransport.tla`, `localpass-core` / `localpass-transport` TCP/BLE tests, `property_invariants::prop_ble_chunk_roundtrip_any_mtu`, `prop_ble_chunk_rejects_corrupted_seq_without_panic`, `tla_conformance::feat04_05_06_vault_backup_transport_traces_conform`, `Feat040506ConformanceTest` |
| **FEAT-07** (Android App Autofill) | `LocalPassAndroidAutofill.tla`, `NativeAppBindingTest`, `NativeFieldPolicyTest`, `SensitiveSurfaceCoordinatorTest`, `SensitiveWindowTest`, `Feat0107ConformanceTest`, `LP-SEC-002` |
| **FEAT-08** (Password Save & Update) | `LocalPassPasswordSave.tla`, `LocalPassPasswordSaveIngress.tla`, `LocalPassPasswordSaveAdmission.tla`, `crates/localpass-core/src/save.rs`, `crates/pc-helper/tests/integration_tests.rs`, `extension/tests/background-save.test.ts`, `extension/tests/content-save.test.ts`, `extension/tests/save-policy.test.ts`, `conformance-scenarios.test.ts`, `tla_conformance::feat08_password_save_cross_model_traces_conform`, `Feat08ConformanceTest`, `LP-SEC-001/002/003/004`, `LP-SPEC-001` |
| **FEAT-09** (Password Generation) | `LocalPassPasswordGenerationFlow.tla`, `LocalPassPasswordGenerationWrite.tla`, `LocalPassPasswordGenerationSave.tla`, `check_generation_models.py`, `password_generation_policy_check.py`, `extension/tests/password-generator.test.ts`, `extension/tests/background-generate.test.ts`, `extension/tests/content-generate.test.ts`, `PasswordGeneratorTest`, `GeneratedDraftControllerTest`, `PasswordHistoryTest`, `VaultWriterTest`, `LP-SEC-005` |
