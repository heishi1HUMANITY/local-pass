# LocalPass Verification Report

- **Generated (UTC)**: `2026-12-02T07:46:07.566Z`
- **Overall Gate**: **PASS** (70.96s)
- **State Machine Artifact**: [docs/verification/state-chart.md](state-chart.md)
- **Formal TLA+ Spec**: [formal/LocalPassProtocol.tla](../../formal/LocalPassProtocol.tla)

## 1. Layer Summary (Inverted Pyramid)

| Layer | Check | Status | Details |
| :--- | :--- | :--- | :--- |
| **Layer 2 (Guardrails)** | `node scripts/guardrails.mjs` | **PASS** | `LP-ARCH-001/002`, `LP-SEC-001/002`, `LP-SLOP-001`, `LP-SPEC-001` |
| **Layer 1/2 (Rust Format)** | `cargo fmt --all -- --check` | **PASS** | Workspace formatting |
| **Layer 1/2 (Rust Clippy)** | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | `unsafe_code = "deny"`, correctness/suspicious/todo/dbg denied |
| **Layer 3 (Rust Tests)** | `cargo test --workspace` | **PASS** | 45 passed, 0 failed across unit, property, state-machine, and binary E2E suites |
| **Layer 1 (TS Strict)** | `npm.cmd run typecheck` | **PASS** | `strict`, `noUncheckedIndexedAccess`, `noUnusedLocals`, `noUnusedParameters` |
| **Layer 1 (Ext Bundle)** | `npm.cmd run build` | **PASS** | Bundled MV3 extension in `extension/dist/` |
| **Layer 3 (Ext Tests)** | `npm.cmd test` | **PASS** | 19 passed, 0 failed across unit and property suites |

## 2. Feature Coverage Matrix

| Feature ID | Verified By |
| :--- | :--- |
| **FEAT-01** (QR Pairing & SAS) | `localpass-protocol` Noise_IK tests, `e2e_security::test_1_pairing_and_noise_kk_e2e`, `LP-ARCH-002`, `LP-SPEC-001` |
| **FEAT-02** (Biometric Autofill) | `e2e_security::test_4_native_messaging_binary_e2e`, `property_invariants::prop_cbor_fill_messages_and_replay_guard`, `extension/tests/property.test.ts`, `state_machine_model`, `LP-SEC-001/002` |
| **FEAT-03** (Anti-Phishing & Replay) | `e2e_security::test_2_negative_security_cases`, `property_invariants::prop_origin_validator_never_panics_and_enforces_security`, `extension/tests/origin.test.ts` |
| **FEAT-04** (Zero-Knowledge Vault) | `localpass-vault` unit tests, `property_invariants::prop_vault_zero_knowledge_and_aad_integrity`, `LP-ARCH-001`, `LP-SEC-002` |
| **FEAT-05** (Offline LPBK Backup) | `e2e_security::test_3_offline_backup_and_restore_e2e`, `property_invariants::prop_recovery_key_roundtrip_and_single_char_typo_detection`, `prop_lpbk_backup_tamper_resistance` |
| **FEAT-06** (Transport LAN/BLE) | `localpass-protocol` TCP/BLE tests, `property_invariants::prop_ble_chunk_roundtrip_any_mtu`, `prop_ble_chunk_rejects_corrupted_seq_without_panic` |
