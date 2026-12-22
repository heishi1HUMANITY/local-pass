# LocalPass Feature Map

Canonical vocabulary shared between developers, AI agents, verification reports, and formal specifications.

For every security-critical feature (`FEAT-01` through `FEAT-09`), this map links:
1. **TLA+ Module & Actions** (`formal/*.tla`, digest-pinned via `formal/SPEC_MANIFEST.json` and `LP-FORMAL-001`)
2. **Checked Safety & Liveness Properties** (`formal/*.cfg`)
3. **Implementation & Conformance Tests** (Rust, MV3 Extension, Android)
4. **Abstractions Covered by Other Test Layers** (byte-level crypto, framing, DOM, OS keystore, guardrails)

## Quick Feature Index (Read Target Slice Only)

| Feature ID | Feature | Guardrails | Section Lines |
| :--- | :--- | :--- | :--- |
| **FEAT-01** | [QR Pairing & 6-Digit SAS](#feat-01-qr-pairing-6-digit-sas) | `LP-ARCH-002`, `LP-SPEC-001` | `L27-L47` |
| **FEAT-02** | [Biometric-Gated Autofill (`Noise_KK`, DOM Direct Injection)](#feat-02-biometric-gated-autofill-noise-kk-dom-direct-injection) | `LP-ARCH-001`, `LP-ARCH-002`, `LP-SEC-001`, `LP-SEC-002`, `LP-SLOP-001` | `L51-L78` |
| **FEAT-03** | [Anti-Phishing, IDN/Punycode & Replay Defense](#feat-03-anti-phishing-idnpunycode-replay-defense) | `LP-SPEC-001` | `L82-L104` |
| **FEAT-04** | [Zero-Knowledge Vault & Keystore Protection](#feat-04-zero-knowledge-vault-keystore-protection) | `LP-ARCH-001`, `LP-SEC-002` | `L108-L127` |
| **FEAT-05** | [Offline `LPBK` Backup & Recovery Key](#feat-05-offline-lpbk-backup-recovery-key) | `LP-SPEC-001`, `LP-SEC-002` | `L131-L149` |
| **FEAT-06** | [Transport Abstraction (LAN TCP / mDNS / BLE Chunking)](#feat-06-transport-abstraction-lan-tcp-mdns-ble-chunking) | `LP-ARCH-001`, `LP-SPEC-001` | `L153-L173` |
| **FEAT-07** | [Device-local Android App Autofill](#feat-07-device-local-android-app-autofill) | `LP-SEC-002` | `L177-L192` |
| **FEAT-08** | [Password Save & Update](#feat-08-password-save-update) | `LP-ARCH-001`, `LP-ARCH-002`, `LP-SEC-001`, `LP-SEC-002`, `LP-SEC-003`, `LP-SLOP-001`, `LP-SPEC-001` | `L196-L239` |
| **FEAT-09** | [CSPRNG Password Generation & Controlled Handoff](#feat-09-csprng-password-generation-controlled-handoff) | `LP-ARCH-001`, `LP-ARCH-002`, `LP-SEC-001`, `LP-SEC-002`, `LP-SEC-003`, `LP-SEC-005`, `LP-SLOP-001`, `LP-SPEC-001` | `L243-L274` |

---

## FEAT-01: QR Pairing & 6-Digit SAS

- **Primary Code Paths**:
  - [crates/localpass-core/src/noise.rs](../crates/localpass-core/src/noise.rs)
  - [crates/mobile-ffi/src/lib.rs](../crates/mobile-ffi/src/lib.rs)
  - [crates/pc-helper/src/pairing.rs](../crates/pc-helper/src/pairing.rs)
  - [extension/src/shared/generated/native-protocol.ts](../extension/src/shared/generated/native-protocol.ts)
  - [extension/src/popup/popup.ts](../extension/src/popup/popup.ts)
  - [QrPairingScreen.kt](../android/app/src/main/java/com/localpass/app/ui/QrPairingScreen.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassPairing.tla](../formal/LocalPassPairing.tla) (`TickClock`, `StartQrPairing`, `PhoneConnectAndRequest`, `PcDecideSas`, `PhoneDecideSas`, `RejectPairing`, `PcCommitTrust`, `PhoneCommitTrust`, `InterruptDuringCommit`, `PcRollbackHalfTrust`, `ExpireSession`, `AttemptFillSession`, `PcUnpair`, `PhoneUnpair`) | `LocalPassPairing.cfg`: `TypeOK`, `NoTrustWithoutDualSas`, `NoHalfTrustedFillPrivilege`, `PhoneNeverCommitsBeforePc`, `PairedImpliesMutualTrust`, `CleanFailureState`, `PairingTerminates` |
| [LocalPassProtocol.tla](../formal/LocalPassProtocol.tla) (`PairStart`, `PairDecision`, `PairCommit`, `PairAbort`) | `LocalPassProtocol.cfg`: `NoUnconfirmedPairing`, `NoUnpairedPendingRequest` |

- **Implementation & Conformance Tests**:
  - **Rust**: `noise_ik_pairing_handshake_and_sas_match`, `test_1_pairing_and_noise_kk_e2e`, `pairing_rejection_never_persists_either_trust_record`, `feat01_pairing_traces_conform` (`tla_conformance.rs`)
  - **Android**: `NoiseAndProtocolTest`, `PairingStoreTest`, `Feat0107ConformanceTest`
- **Abstractions Covered by Other Layers**: Byte-level `Noise_IK` handshake, HKDF, and 6-digit SAS (`localpass-sas-v1`) verified by `noise_transport_vectors_match_rust_snow` and `NoiseTransportVectorsTest`
- **Guardrail Rules**: `LP-ARCH-002`, `LP-SPEC-001`

---

## FEAT-02: Biometric-Gated Autofill (`Noise_KK`, DOM Direct Injection)

- **Primary Code Paths**:
  - [crates/pc-helper/src/fill.rs](../crates/pc-helper/src/fill.rs)
  - [crates/mobile-ffi/src/lib.rs](../crates/mobile-ffi/src/lib.rs)
  - [crates/extension-wasm/src/lib.rs](../crates/extension-wasm/src/lib.rs)
  - [crates/phone-sim/src/server.rs](../crates/phone-sim/src/server.rs)
  - [extension/src/shared/generated/native-protocol.ts](../extension/src/shared/generated/native-protocol.ts)
  - [extension/src/background-core.ts](../extension/src/background-core.ts)
  - [extension/src/background-localhost.ts](../extension/src/background-localhost.ts)
  - [extension/src/content/dom-safe.ts](../extension/src/content/dom-safe.ts)
  - [extension/src/content-core.ts](../extension/src/content-core.ts)
  - [KeystoreManager.kt](../android/app/src/main/java/com/localpass/app/crypto/KeystoreManager.kt)
  - [ApprovalGateScreen.kt](../android/app/src/main/java/com/localpass/app/ui/ApprovalGateScreen.kt)
  - [FillApprovalLifecycle.kt](../android/app/src/main/java/com/localpass/app/FillApprovalLifecycle.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassProtocol.tla](../formal/LocalPassProtocol.tla) (`SendFillRequest`, `DenyConcurrentFill`, `PhoneDeny`, `PhoneBiometricApprove`) | `LocalPassProtocol.cfg`: `TypeOK`, `ZeroPcDiskPersistence`, `NoSecretWithoutBiometricApproval`, `ApprovalRemainsBound` |
| [LocalPassAutofill.tla](../formal/LocalPassAutofill.tla) (`StartFillRequest`, `PhoneApprove`, `PhoneDeny`, `PhoneNotFound`, `PhoneExpire`, `CancelRequest`, `ExpireRequest`, `ReceivePhoneResponse`, `ChangeTab`, `ChangeOrigin`, `ChangeFrame`, `ChangeField`, `DeliverCredential`, `DiscardCredential`, `Tick`) | `LocalPassAutofill.cfg`: `TypeOK`, `ZeroPcDiskPersistence`, `BoundDeliveryOnly`, `NoLateResultAccepted`, `TransientSecretCleared`, `ActiveRequestBinding`, `ActiveRequestTerminates`, `ActiveRequestIdCleared` |

- **Implementation & Conformance Tests**:
  - **Rust**: `test_4_native_messaging_binary_e2e`, `prop_cbor_fill_messages_and_replay_guard`, `exhaustive_state_machine_safety_and_liveness`, `pilot_feat02_autofill_approval_and_delivery_traces`, `pilot_feat02_timeout_cancellation_target_change_and_ttl_discard`, `scenario_runner_executes_all_tlc_bundles_without_divergence`
  - **Extension**: `background.test.ts`, `content.test.ts`, `dom-safe.test.ts`, `pentest-dom-extension.test.ts`, `property.test.ts`, `conformance-autofill.test.ts`, `conformance-scenarios.test.ts`
  - **Android**: `Feat0203ConformanceTest`, `FillApprovalLifecycleTest`
- **Abstractions Covered by Other Layers**: Native Messaging 4-byte LE framing, CBOR serialization, `Noise_KK` AEAD encryption (`noise_transport_vectors_match_rust_snow`), and clipboard-free DOM native setter (`content.test.ts`)
- **Guardrail Rules**: `LP-ARCH-001`, `LP-ARCH-002`, `LP-SEC-001`, `LP-SEC-002`, `LP-SLOP-001`

---

## FEAT-03: Anti-Phishing, IDN/Punycode & Replay Defense

- **Primary Code Paths**:
  - [crates/localpass-core/src/origin.rs](../crates/localpass-core/src/origin.rs)
  - [crates/localpass-core/src/replay.rs](../crates/localpass-core/src/replay.rs)
  - [crates/mobile-ffi/src/lib.rs](../crates/mobile-ffi/src/lib.rs)
  - [crates/extension-wasm/src/lib.rs](../crates/extension-wasm/src/lib.rs)
  - [extension/src/shared/origin.ts](../extension/src/shared/origin.ts)
  - [OriginMatcher.kt](../android/app/src/main/java/com/localpass/app/protocol/OriginMatcher.kt)
  - [ReplayGuard.kt](../android/app/src/main/java/com/localpass/app/protocol/ReplayGuard.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassOriginReplay.tla](../formal/LocalPassOriginReplay.tla) (`AdmitRequest`, `BiometricApprove`, `BiometricDeny`, `ExpirePending`, `Tick`) | `LocalPassOriginReplay.cfg`: `TypeOK`, `PairedAndNoiseRequiredForPending`, `OriginPolicyEnforcedBeforePending`, `ReplayGuardRecordedForPending`, `PunycodeAlwaysFlagged`, `ReleaseRequiresFullAdmissionAndBiometric`, `NoReplayAdmission`, `NoPendingSlotOverwrite`, `PendingRequestTerminates` |
| [LocalPassProtocol.tla](../formal/LocalPassProtocol.tla) (`SendFillRequest`, `AttackerReplay`, `PhoneBiometricApprove`) | `LocalPassProtocol.cfg`: `NoPhishingOrCrossOriginRelease`, `NoUnpairedPendingRequest` |

- **Implementation & Conformance Tests**:
  - **Rust**: `test_2_negative_security_cases`, `prop_origin_validator_never_panics_and_enforces_security`, `pilot_feat03_origin_mismatch_and_replay_rejection`
  - **Extension**: `origin.test.ts`, `property.test.ts`, `conformance-autofill.test.ts`
  - **Android**: `OriginMatcherTest`, `ReplayGuardTest`, `Feat0203ConformanceTest`
- **Abstractions Covered by Other Layers**: URL canonicalization, `xn--` Punycode parsing, port/scheme/userinfo rejection, and cross-origin iframe checks (`prop_origin_validator_never_panics_and_enforces_security`, `origin.test.ts`, `OriginMatcherTest`)
- **Guardrail Rules**: `LP-SPEC-001`

---

## FEAT-04: Zero-Knowledge Vault & Keystore Protection

- **Primary Code Paths**:
  - [crates/vault/src/vault.rs](../crates/vault/src/vault.rs)
  - [crates/vault/src/crypto.rs](../crates/vault/src/crypto.rs)
  - [crates/mobile-ffi/src/lib.rs](../crates/mobile-ffi/src/lib.rs)
  - [VaultRepository.kt](../android/app/src/main/java/com/localpass/app/vault/VaultRepository.kt)
  - [VaultCrypto.kt](../android/app/src/main/java/com/localpass/app/crypto/VaultCrypto.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassVault.tla](../formal/LocalPassVault.tla) (`Unlock`, `Relock`, `TickClock`, `ExpireSession`, `KeystoreInvalidate`, `BeginWrite`, `CommitWrite`, `AbortWrite`, `UncertainWriteOutcome`, `BeginRecovery`, `CommitRecovery`, `AbortRecovery`) | `LocalPassVault.cfg`: `TypeOK`, `ZeroPcDiskPersistence`, `NoPartialOrCorruptedDiskVault`, `LockedMeansZeroizedDek`, `UnlockedRequiresValidKeyAndActiveSession`, `StagingNeverOverwritesDiskUntilCommit`, `WriteTerminates`, `UnlockSessionTerminates` |
| [LocalPassProtocol.tla](../formal/LocalPassProtocol.tla) (`ZeroPcDiskPersistence`) | — |

- **Implementation & Conformance Tests**:
  - **Rust**: `zero_knowledge_disk_persistence_and_lock_unlock`, `prop_vault_zero_knowledge_and_aad_integrity`, `feat04_05_06_vault_backup_transport_traces_conform`
  - **Android**: `VaultCryptoTest`, `VaultWriterTest`, `VaultRecoveryTest`, `Feat040506ConformanceTest`
- **Abstractions Covered by Other Layers**: XChaCha20-Poly1305 / AES-256-GCM AEAD, AAD binding, Argon2id KDF, and DPAPI/Keystore wrapping (`prop_vault_zero_knowledge_and_aad_integrity`, `verify_spec_test_vectors`, `TestVectorsTest`)
- **Guardrail Rules**: `LP-ARCH-001`, `LP-SEC-002`

---

## FEAT-05: Offline `LPBK` Backup & Recovery Key

- **Primary Code Paths**:
  - [crates/vault/src/backup.rs](../crates/vault/src/backup.rs)
  - [crates/mobile-ffi/src/lib.rs](../crates/mobile-ffi/src/lib.rs)
  - [BackupCrypto.kt](../android/app/src/main/java/com/localpass/app/crypto/BackupCrypto.kt)
  - [BackupRestoreScreen.kt](../android/app/src/main/java/com/localpass/app/ui/BackupRestoreScreen.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassBackup.tla](../formal/LocalPassBackup.tla) (`UnlockSession`, `LockSession`, `LaunchPicker`, `CompletePicker`, `CommitRestore`, `FailRestore`, `UncertainRestore`) | `LocalPassBackup.cfg`: `TypeOK`, `ZeroPcDiskPersistence`, `NoPartialOrCorruptedVault`, `RestoreRequiresCurrentSessionAndAuth`, `LockedClearsDraft`, `PickerTerminates`, `RestoreTerminates` |
| [LocalPassBackupMerge.tla](../formal/LocalPassBackupMerge.tla) (`UnlockSession`, `LockSession`, `LocalUpdate`, `PlanMerge`, `ChooseResolution`, `CommitMerge`, `CancelMerge`) | `LocalPassBackupMerge.cfg`: `TypeOK`, `ZeroPcDiskPersistence`, `LockedClearsPendingMerge`, `NoSilentOverwriteWithoutConfirmation`, `KeepLocalPreservesLocalMetadata`, `OriginChangeClearsNativeBinding`, `CommitRequiresFreshGenerationAndSession`, `MergePlanTerminates` |

- **Implementation & Conformance Tests**:
  - **Rust**: `test_3_offline_backup_and_restore_e2e`, `prop_recovery_key_roundtrip_and_single_char_typo_detection`, `prop_lpbk_backup_tamper_resistance`, `lpbk_backup_tests.rs`, `feat04_05_06_vault_backup_transport_traces_conform`
  - **Android**: `BackupCryptoTest`, `BackupDraftTest`, `Feat040506ConformanceTest`
- **Abstractions Covered by Other Layers**: Crockford Base32 recovery key encoding/checksum, single-char typo detection, HKDF/AEAD `LPBK` envelope framing, and tamper detection (`lpbk_backup_tests.rs`, `BackupCryptoTest`)
- **Guardrail Rules**: `LP-SPEC-001`, `LP-SEC-002`

---

## FEAT-06: Transport Abstraction (LAN TCP / mDNS / BLE Chunking)

- **Primary Code Paths**:
  - [crates/localpass-transport/src/transport.rs](../crates/localpass-transport/src/transport.rs)
  - [crates/localpass-transport/src/session.rs](../crates/localpass-transport/src/session.rs)
  - [crates/localpass-transport/src/resolver.rs](../crates/localpass-transport/src/resolver.rs)
  - [crates/localpass-core/src/ble.rs](../crates/localpass-core/src/ble.rs)
  - [crates/mobile-ffi/src/lib.rs](../crates/mobile-ffi/src/lib.rs)
  - [crates/localpass-transport/src/mdns.rs](../crates/localpass-transport/src/mdns.rs)
  - [BleGattTransport.kt](../android/app/src/main/java/com/localpass/app/transport/BleGattTransport.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassTransport.tla](../formal/LocalPassTransport.tla) (`MdnsDiscover`, `SelectEndpoint`, `SendDemux`, `AdmitFrame`, `BlePushChunk`, `Disconnect`) | `LocalPassTransport.cfg`: `TypeOK`, `NeverSelectRoutableEndpoint`, `SaveNeverUsesBle`, `DisconnectedMeansCleanState`, `BleBufferConsistentWithInProgress`, `ConnectionTerminates`, `BleReassemblyTerminates` |

- **Implementation & Conformance Tests**:
  - **Rust**: `prop_ble_chunk_roundtrip_any_mtu`, `prop_ble_chunk_rejects_corrupted_seq_without_panic`, `tcp_frame_transport_roundtrip_and_demux`, `feat04_05_06_vault_backup_transport_traces_conform`
  - **Android**: `Feat040506ConformanceTest`
- **Abstractions Covered by Other Layers**: Byte-level BLE MTU segmentation/reassembly, corrupted sequence rejection, and 4-byte length-prefixed TCP framing (`MAX_FRAME_LEN = 65536`) (`prop_ble_chunk_*`, `noise_transport_vectors_match_rust_snow`)
- **Guardrail Rules**: `LP-ARCH-001`, `LP-SPEC-001`

---

## FEAT-07: Device-local Android App Autofill

- **Primary Code Paths**:
  - `android/app/src/main/java/com/localpass/app/autofill/`
  - [VaultRepository.kt](../android/app/src/main/java/com/localpass/app/vault/VaultRepository.kt)
  - [FillApprovalLifecycle.kt](../android/app/src/main/java/com/localpass/app/FillApprovalLifecycle.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassAndroidAutofill.tla](../formal/LocalPassAndroidAutofill.tla) (`TickClock`, `ChangeTargetApp`, `ChangeTargetCert`, `ChangeTargetFields`, `RotateWrapEpoch`, `ReceiveFillRequest`, `LaunchFillActivity`, `BiometricApprove`, `BiometricCancelOrError`, `DeliverCredential`, `ExpireRequest`) | `LocalPassAndroidAutofill.cfg`: `TypeOK`, `StrongBiometricAndCryptoObjectRequired`, `AppIdentityAndFieldBindingPreserved`, `NoDeliveryAfterExpiry`, `NoDeliveryAfterTargetChange`, `NoResidualDekAfterTermination`, `AutofillTerminates` |

- **Implementation & Conformance Tests**:
  - **Android**: `NativeAppBindingTest`, `NativeFieldPolicyTest`, `SensitiveSurfaceCoordinatorTest`, `SensitiveWindowTest`, `Feat0107ConformanceTest`, `FillApprovalLifecycleTest`
- **Abstractions Covered by Other Layers**: Android `PackageManager` signing-certificate digest verification, `AutofillId` field classification, `FLAG_SECURE` / `setHideOverlayWindows(true)`, and `BiometricPrompt.CryptoObject` hardware binding (`NativeAppBindingTest`, `NativeFieldPolicyTest`, `LP-SEC-002`)
- **Guardrail Rules**: `LP-SEC-002`

---

## FEAT-08: Password Save & Update

- **Primary Code Paths**:
  - [crates/localpass-core/src/save.rs](../crates/localpass-core/src/save.rs)
  - [crates/mobile-ffi/src/lib.rs](../crates/mobile-ffi/src/lib.rs)
  - [crates/extension-wasm/src/lib.rs](../crates/extension-wasm/src/lib.rs)
  - [crates/pc-helper/src/save.rs](../crates/pc-helper/src/save.rs)
  - [crates/pc-helper/src/save_native.rs](../crates/pc-helper/src/save_native.rs)
  - [crates/phone-sim/src/save.rs](../crates/phone-sim/src/save.rs)
  - [crates/vault/src/vault.rs](../crates/vault/src/vault.rs)
  - [crates/vault/src/password_history.rs](../crates/vault/src/password_history.rs)
  - [extension/src/shared/generated/native-protocol.ts](../extension/src/shared/generated/native-protocol.ts)
  - [extension/src/background-save.ts](../extension/src/background-save.ts)
  - [extension/src/content-save.ts](../extension/src/content-save.ts)
  - [extension/src/content/dom-safe.ts](../extension/src/content/dom-safe.ts)
  - [extension/src/content-save-policy.ts](../extension/src/content-save-policy.ts)
  - [extension/src/popup/popup.ts](../extension/src/popup/popup.ts)
  - [VaultRepository.kt](../android/app/src/main/java/com/localpass/app/vault/VaultRepository.kt)
  - [PasswordHistory.kt](../android/app/src/main/java/com/localpass/app/vault/PasswordHistory.kt)
  - [PairingStore.kt](../android/app/src/main/java/com/localpass/app/vault/PairingStore.kt)
  - [SaveWire.kt](../android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt)
  - [RemoteSaveCoordinator.kt](../android/app/src/main/java/com/localpass/app/save/RemoteSaveCoordinator.kt)
  - [BrowserSaveCoordinator.kt](../android/app/src/main/java/com/localpass/app/save/BrowserSaveCoordinator.kt)
  - [SaveReviewScreen.kt](../android/app/src/main/java/com/localpass/app/save/SaveReviewScreen.kt)
  - [BrowserSaveReviewActivity.kt](../android/app/src/main/java/com/localpass/app/autofill/BrowserSaveReviewActivity.kt)
  - [SensitiveSurfaceCoordinator.kt](../android/app/src/main/java/com/localpass/app/security/SensitiveSurfaceCoordinator.kt)
  - [SensitiveWindow.kt](../android/app/src/main/java/com/localpass/app/security/SensitiveWindow.kt)
  - [BrowserSaveProvenance.kt](../android/app/src/main/java/com/localpass/app/autofill/BrowserSaveProvenance.kt)
  - [BrowserSaveSessions.kt](../android/app/src/main/java/com/localpass/app/autofill/BrowserSaveSessions.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassPasswordSave.tla](../formal/LocalPassPasswordSave.tla) (`Quote`, `Capture`, `ConfirmServiceSuccess`, `Biometric`, `UseCachedKey`, `Commit`, `FailOrExpire`, `Cancel`, `Receipt`, `OtherVaultWrite`, `RestorePrevious`, `Restart`) | `LocalPassPasswordSave.cfg`: `TypeOK`, `CommitRequiresBoundApproval`, `CommitRequiresVerifiedSource`, `CommitRequiresFreshVersion`, `CommitPreservesTargetAndHistory`, `AnchorSurvivesAutomaticReplacement`, `AtMostOneCommit`, `DoneRequiresApprovedResolution`, `StatusIsOwnerOnlyAndGeneric`, `PreApprovalStatusIsVaultIndependent`, `PreviousPasswordRequiresLocalApproval`, `AcceptedCancellationExcludesCompletion`, `OnlyOwnerCanCancel`, `VersionAccountsForAllResolutions`, `ManualDraftMustBeCurrent`, `ActiveOperationTerminates` |
| [LocalPassPasswordSaveIngress.tla](../formal/LocalPassPasswordSaveIngress.tla) (`Enable`, `PageFocus`, `Arm`, `Invalidate`, `Capture`, `Tick`, `Deliver`) | `LocalPassPasswordSaveIngress.cfg`: `QuoteNeedsConsent`, `PcSecretWithinBudget`, `PcSecretEventuallyLeaves` |
| [LocalPassPasswordSaveAdmission.tla](../formal/LocalPassPasswordSaveAdmission.tla) (`GrantLocally`, `RemoteOffer`, `LocalAutofillOffer`) | `LocalPassPasswordSaveAdmission.cfg`: `PhoneMustOptInByPeer`, `SaveIsLanOnly`, `OnlyVerifiedBrowsersStartLocalSave` |
| [LocalPassSaveReceipt.tla](../formal/LocalPassSaveReceipt.tla) (`Prepare`, `BeginPersist`, `DeadlineTick`, `PersistInitialSuccess`, `PersistInitialFail`, `AbortPersistOnDeadline`, `SendPassword`, `ReceiveInitialAck`, `LoseInitialAck`, `PhoneResolve`, `QueryStatus`, `CancelOperation`, `DismissReceipt`, `WorkerRestart`, `Hydrate`) | `LocalPassSaveReceipt.cfg`: `TypeOK`, `NoSendWithoutPersistedReceipt`, `NoSendAfterDeadline`, `AtMostOnePasswordTransmission`, `SecretZeroizedAfterHandoffOrDeadline`, `PendingPhoneAlwaysRecoverable`, `NoMemoryStorageSplitBrain`, `ActivePersistTerminates` |

- **Implementation & Conformance Tests**:
  - **Rust**: `crates/localpass-core/src/save.rs`, `crates/pc-helper/tests/integration_tests.rs`, `crates/vault/tests/test_vectors.rs`, `feat08_password_save_cross_model_traces_conform`, `scenario_runner_executes_all_tlc_bundles_without_divergence`, `formal/conformance/adapters/localpass-password-save.mjs` (`UseCachedKey`), `formal/conformance/scenarios/LocalPassPasswordSave.scenarios.json`
  - **Extension**: `background-save.test.ts`, `content-save.test.ts`, `dom-safe.test.ts`, `save-policy.test.ts`, `background-wiring.test.ts`, `conformance-scenarios.test.ts`
  - **Android**: `SaveWireTest`, `RemoteSaveCoordinatorTest`, `BrowserSaveCoordinatorTest`, `SaveReplayWindowTest`, `SaveReviewScreenTest`, `BrowserSaveProvenanceTest`, `BrowserSaveSessionsTest`, `SensitiveSurfaceCoordinatorTest`, `SensitiveWindowTest`, `PasswordHistoryTest`, `VaultWriterTest`, `PairingStoreTest`, `BackupCryptoTest`, `Feat08ConformanceTest`
- **Abstractions Covered by Other Layers**: Wire demux `0x03`, `localpass-v1-save` prologue, UTF-8/byte-length bounds (`512`/`1024`/`120_000`), lone-surrogate rejection, and CBOR round-trip (`crates/localpass-core/src/save.rs`, `SaveWireTest`, `LP-SPEC-001`)
- **Guardrail Rules**: `LP-ARCH-001`, `LP-ARCH-002`, `LP-SEC-001`, `LP-SEC-002`, `LP-SEC-003`, `LP-SLOP-001`, `LP-SPEC-001`

---

## FEAT-09: CSPRNG Password Generation & Controlled Handoff

- **Primary Code Paths**:
  - [crates/localpass-core/src/password_gen.rs](../crates/localpass-core/src/password_gen.rs)
  - [crates/mobile-ffi/src/lib.rs](../crates/mobile-ffi/src/lib.rs)
  - [crates/extension-wasm/src/lib.rs](../crates/extension-wasm/src/lib.rs)
  - [extension/src/shared/password-generator.ts](../extension/src/shared/password-generator.ts)
  - [extension/src/background-save.ts](../extension/src/background-save.ts)
  - [extension/src/content-save.ts](../extension/src/content-save.ts)
  - [extension/src/content/dom-safe.ts](../extension/src/content/dom-safe.ts)
  - [extension/src/content-save-policy.ts](../extension/src/content-save-policy.ts)
  - [extension/src/popup/popup.ts](../extension/src/popup/popup.ts)
  - [PasswordGenerator.kt](../android/app/src/main/java/com/localpass/app/crypto/PasswordGenerator.kt)
  - [GeneratedDraftController.kt](../android/app/src/main/java/com/localpass/app/save/GeneratedDraftController.kt)
  - [GeneratedPasswordScreen.kt](../android/app/src/main/java/com/localpass/app/ui/GeneratedPasswordScreen.kt)
  - [VaultRepository.kt](../android/app/src/main/java/com/localpass/app/vault/VaultRepository.kt)
  - [PasswordHistory.kt](../android/app/src/main/java/com/localpass/app/vault/PasswordHistory.kt)
- **Formal TLA+ Specification & Checked Properties**:

| TLA+ Module & Actions | Checked Safety / Liveness Properties |
| :--- | :--- |
| [LocalPassPasswordGenerationFlow.tla](../formal/LocalPassPasswordGenerationFlow.tla) (`Arm`, `Draw`, `PlaceFirst`, `FinishPlacement`, `Edit`, `Capture`, `Change`, `Invalidate`, `ServiceAccepts`, `Close`, `RetryPartial`) | `LocalPassPasswordGenerationFlow.cfg`: `ArmedWithConsent`, `RevocationClearsCustody`, `StrongOutput`, `OnePlacement`, `Custody`, `CaptureBound`, `CompletePlacement`, `FirstWriteBound`, `SecondWriteBound`, `NoUndoExposure`, `Terminates` |
| [LocalPassPasswordGenerationWrite.tla](../formal/LocalPassPasswordGenerationWrite.tla) (`Issue`, `Reply`, `Revise`, `StartOther`, `OtherWrite`, `Commit`, `Reject`, `Close`, `SpuriousCallback`, `PrematureWrite`, `LateWrite`) | `LocalPassPasswordGenerationWrite.cfg`: `EveryWriteAuthorized`, `CompatibleWrites`, `VaultOnlyAfterCommit`, `RecoverableReplacement`, `Terminates` |
| [LocalPassPasswordGenerationSave.tla](../formal/LocalPassPasswordGenerationSave.tla) (`FlowStep`, `WriterStep`, `AbortFlow`, `AbortWrite`, `RaceBeforeCapture`) | `LocalPassPasswordGenerationSave.cfg`: `StoredMatchesHandoff`, `VaultAwaitsHandoff`, `Settles` |

- **Implementation & Conformance Tests**:
  - **Rust**: `crates/pc-helper/tests/integration_tests.rs` (`save_quote_and_save_lifecycle_rejects_trailing_dot_and_writes_zero_canaries`), `scenario_runner_executes_all_tlc_bundles_without_divergence`
  - **Extension**: `password-generator.test.ts`, `background-generate.test.ts`, `content-generate.test.ts`, `background-save.test.ts`, `content-save.test.ts`, `dom-safe.test.ts`
  - **Android**: `PasswordGeneratorTest`, `PasswordHistoryTest`, `VaultWriterTest`, `GeneratedDraftControllerTest`
  - **Formal**: `formal/check_generation_models.py`, `formal/password_generation_policy_check.py`, `formal/conformance/adapters/localpass-password-generation.mjs`, `formal/conformance/self-test.mjs`, `formal/conformance/scenarios/LocalPassPasswordGenerationFlow.scenarios.json`, `formal/conformance/scenarios/LocalPassPasswordGenerationWrite.scenarios.json`, `formal/conformance/scenarios/LocalPassPasswordGenerationSave.scenarios.json`
- **Abstractions Covered by Other Layers**: 128-bit inclusion-exclusion policy counting (`>= 2^128`), unbiased `256 - (256 % n)` rejection sampling over OS CSPRNG (`crypto.getRandomValues` / `SecureRandom`), strict `displaceStrict` history retention (`<= 4096` CBOR bytes, `<= 2` recent, preserved `pinned` anchor), and `SensitiveSurfaceCoordinator.Kind.GENERATED_EDITOR` lease (`formal/password_generation_policy_check.py`, `LP-SEC-005`)
- **Guardrail Rules**: `LP-ARCH-001`, `LP-ARCH-002`, `LP-SEC-001`, `LP-SEC-002`, `LP-SEC-003`, `LP-SEC-005`, `LP-SLOP-001`, `LP-SPEC-001`, `LP-DOC-001`, `LP-FORMAL-001`
