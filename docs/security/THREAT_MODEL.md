# LocalPass Architecture Threat Model

This document defines the architecture-level threat model for **LocalPass** across all four trust boundaries, maps STRIDE threats and threat actors to concrete mitigations, formal TLA+ invariants, guardrail rules, and automated penetration tests, and specifies the security contracts at the Rust FFI (`localpass-core-ffi`) and WASM (`localpass-wasm`) boundaries.

> [!IMPORTANT]
> **Status Honesty**: Each threat mitigation below is classified as either **`Enforced & Tested`** (verified on `main` by the continuous pentest suite in [security-pentest.yml](../../.github/workflows/security-pentest.yml) and [ci.yml](../../.github/workflows/ci.yml)) or **`Tracked Open Gap (#N)`** (documented architectural gap tracked for dedicated remediation).

---

## 1. System Architecture & Trust Boundaries

LocalPass splits credential custody and browser automation across an untrusted host browser, a stateless PC Native Messaging helper, a local-network transport, and a hardware-backed Android vault:

```mermaid
flowchart LR
  subgraph B1["Boundary 1: Browser & Extension"]
    WebPage["Untrusted Web Page DOM"]
    Content["Content Script (content.ts)"]
    SW["MV3 Service Worker (background.ts + localpass-wasm)"]
    Popup["Extension Popup (popup.ts)"]
  end

  subgraph B2["Boundary 2: PC Local IPC & OS User Boundary"]
    Helper["PC Native Helper (localpass-pc-helper)"]
    DPAPI["Windows DPAPI / Local Keystore"]
  end

  subgraph B3["Boundary 3: Local Network Transport"]
    Transport["LAN TCP / mDNS / BLE GATT (Noise_IK 0x01, Noise_KK 0x02/0x03)"]
  end

  subgraph B4["Boundary 4: Android Device & Vault"]
    AndroidTransport["LanTcpServer / BleGattTransport"]
    Autofill["LocalPassAutofillService / NativeFillActivity"]
    FFI["UniFFI Core (localpass-core-ffi)"]
    Keystore["Android Keystore (StrongBox / TEE + BiometricPrompt)"]
    Vault["Encrypted Vault & Offline LPBK Backups"]
  end

  WebPage <-->|"DOM / Events"| Content
  Content <-->|"chrome.runtime (origin-checked)"| SW
  Popup <-->|"chrome.runtime (popup-only)"| SW
  SW <-->|"Native Messaging [u32 LE][JSON]"| Helper
  Helper <-->|"DPAPI Protect/Unprotect"| DPAPI
  Helper <-->|"Length-prefixed Noise frames"| Transport
  Transport <-->|"Length-prefixed Noise frames"| AndroidTransport
  AndroidTransport <-->|"localpass-core-ffi"| FFI
  Autofill <-->|"localpass-core-ffi"| FFI
  FFI <-->|"Wrapped DEK / CryptoObject"| Keystore
  FFI <-->|"AES-256-GCM / Argon2id"| Vault
```

### 1.1 Boundary 1 — Untrusted Web Page <-> Extension Content Script <-> MV3 Service Worker (WASM)

- **Trust Assumptions**: The web page DOM, page scripts, subframes, and form elements are fully untrusted and adversarial. The MV3 Service Worker (`extension/src/background.ts`) and Popup (`extension/src/popup/popup.ts`) are trusted extension contexts isolated by Chromium's extension origin and strict CSP (`script-src 'self' 'wasm-unsafe-eval'; object-src 'self'`).
- **Data Flows**:
  1. **Autofill (`FEAT-02`, `FEAT-03`)**: Triggered by content script (`LOCALPASS_REQUEST_FILL`) or popup (`LOCALPASS_FILL_ACTIVE_TAB`). `BackgroundController` (`extension/src/background-core.ts`) derives canonical origin and `topLevelOrigin` strictly from `sender` / `chrome.tabs` (never trusting payload origin strings), validates via `localpass-wasm` (`crates/extension-wasm/src/lib.rs`), calls `localpass-pc-helper`, re-checks tab URL/origin after approval, and sends `LOCALPASS_INJECT_CREDENTIALS` to the exact `(tabId, frameId)` with a `<= 5000 ms` TTL. Content script (`extension/src/content-core.ts`) injects via native `HTMLInputElement.prototype.value` setter and immediately scrubs `secret`/`username`.
  2. **Save & Generate (`FEAT-08`, `FEAT-09`)**: Coordinated by `SaveBroker` (`extension/src/background-save.ts`) requiring popup opt-in, `frameId === 0`, matching `documentId` and `operationId`, HTTPS origin, and a `<= 5000 ms` handoff deadline.
- **Hard Invariants**: Zero clipboard access (`navigator.clipboard`, `execCommand`), zero extension disk/persistent storage (`chrome.storage.local`, `chrome.storage.sync`, `chrome.storage.managed`, `localStorage`, `sessionStorage`, `indexedDB`, `navigator.storage`), zero `innerHTML`/`eval`, and zero WASM/Native Messaging access in content scripts (`LP-ARCH-002`, `LP-SEC-001`, `LP-SEC-003`). `chrome.storage.session` (browser-process RAM-only, `TRUSTED_CONTEXTS`) is permitted strictly in `extension/src/background-save.ts` for non-secret save receipt metadata (`phoneId`, `operationId`, `status`).

### 1.2 Boundary 2 — Browser Extension <-> Native Messaging Host (`localpass-pc-helper`)

- **Trust Assumptions**: Only Chromium/Edge Native Messaging manifests registered under `HKCU` (`scripts/install-native-host.ps1`) with explicitly allowlisted 32-character lowercase `[a-p]{32}` extension IDs may launch `localpass-pc-helper`. Co-resident unprivileged processes under the same OS user account are treated as potential local attackers; `localpass-pc-helper` is stateless with respect to credentials and never persists passwords or vault data (`LP-ARCH-001`).
- **Data Flows**:
  - `[u32 LE length][UTF-8 JSON]` frames on `stdin`/`stdout`, bounded by `MAX_NATIVE_MSG_BYTES = 1048576` (1 MiB) (`crates/pc-helper/src/native_messaging.rs`).
  - `crates/pc-helper/src/main.rs` validates `caller_origin` (`chrome-extension://<32 a..p>/`) when supplied by Chromium, routes save commands (`save_quote`, `save_status`, `save_cancel`, `save_password`) to `crates/pc-helper/src/save_native.rs`, and routes other `NativeRequest` commands to `crates/pc-helper/src/service.rs`.
  - **Deserialization Note**: `SaveStartRequest` and `SaveSessionRequest` enforce `#[serde(deny_unknown_fields)]`, whereas `NativeRequest` currently ignores unknown JSON fields (`crates/pc-helper/src/native_messaging.rs`).
  - **PC Keystore**: On Windows, `crates/pc-helper/src/keystore.rs` wraps PC X25519 static keys and paired device metadata via Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`). On Unix/macOS, key wrapping currently falls back to a `0600` local key file (tracked in `#69`).

### 1.3 Boundary 3 — `pc-helper` <-> Local Network <-> Android App / `phone-sim`

- **Trust Assumptions**: The local network (Wi-Fi/LAN) and nearby BLE radio space are untrusted; an active attacker can observe, inject, replay, or MITM packets, spoof mDNS announcements, or flood TCP/BLE sockets.
- **Data Flows**:
  - Reliable framing (`crates/localpass-core/src/framing.rs`): `[u32 BE length][payload]` with `1 <= length <= MAX_FRAME_BYTES` (`65536` bytes), preceded by a 1-byte session demux frame:
    - `0x01`: Pairing (`Noise_IK_25519_ChaChaPoly_BLAKE2s`, prologue `localpass-v1-pair`, Phone = Initiator, PC = Responder, 6-digit SAS `BLAKE2s256(h || "localpass-sas-v1")`).
    - `0x02`: Authenticated Fill (`Noise_KK_25519_ChaChaPoly_BLAKE2s`, prologue `localpass-v1-sess`, PC = Initiator, Phone = Responder, mutual static keys required).
    - `0x03`: Authenticated Password Save (`Noise_KK_25519_ChaChaPoly_BLAKE2s`, prologue `localpass-v1-save`, LAN TCP only; rejected over BLE prior to handshake).
  - Non-routable endpoint enforcement (`is_local_endpoint` / `parse_local_endpoint`): only loopback, RFC1918 private, or link-local IPv4/IPv6 addresses with non-zero ports are permitted (`NeverSelectRoutableEndpoint` in `LocalPassTransport.tla`).
  - Replay and skew protection (`crates/localpass-core/src/replay.rs`): 16-byte random `request_id` + UTC `timestamp_ms` checked against `±30_000 ms` skew and a monotonic `>= 60_000 ms` replay window.

### 1.4 Boundary 4 — Android App <-> Android Keystore <-> Encrypted Vault & `.lpbk` Backups

- **Trust Assumptions**: The Android OS kernel, Verified Boot, and StrongBox/TEE hardware Keystore are trusted. Physical theft of a locked/unlocked device, malicious co-installed Android apps (overlay/tapjacking, intent spoofing, fake Autofill targets), and cloud/D2D backup extraction are in-scope threats.
- **Data Flows**:
  - **Keystore & Biometric Binding (`FEAT-04`, `FEAT-07`)**: `KeystoreManager.kt` (`android/app/src/main/java/com/localpass/app/crypto/KeystoreManager.kt`) binds the AES-256-GCM Device KEK with `AUTH_BIOMETRIC_STRONG`, `setUserAuthenticationParameters(0, ...)` (`timeout = 0`), and `BiometricPrompt.CryptoObject`, verifying hardware backing via `SECURITY_LEVEL_STRONGBOX` (API 31+) or `isInsideSecureHardware` (API 29-30) (`LP-SEC-002`).
  - **Zero-Knowledge Vault (`FEAT-04`)**: Entire entry index and per-entry secrets are encrypted with `AES-256-GCM` using HKDF-SHA256 keys derived from the 256-bit DEK and AAD `"{entry_id}|{canonical_origin}|v1"` (`crates/vault/src/crypto.rs`, `crates/vault/src/vault.rs`).
  - **Offline Backup (`FEAT-05`)**: `LPBK\x01\x00` format (`crates/vault/src/backup.rs`) derives a 32-byte KEK via HKDF-SHA256 over `recovery_key (32 B) || Argon2id(passphrase, m=65536 KiB, t=3, p=1)` and authenticates the header in AAD.
  - **Surface & Component Hardening**: `android/app/src/main/AndroidManifest.xml` enforces `android:allowBackup="false"`, `dataExtractionRules`, `fullBackupContent`, sole exported `.MainActivity`, `exported="false"` + `excludeFromRecents="true"` on `NativeFillActivity` and `BrowserSaveReviewActivity`, and `BIND_AUTOFILL_SERVICE` on `LocalPassAutofillService`. `SensitiveWindow.kt` enforces `FLAG_SECURE`, `setHideOverlayWindows(true)`, and `FLAG_WINDOW_IS_OBSCURED` / `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` touch rejection.

---

## 2. STRIDE Threat Actor Analysis & Mitigation Traceability

### Threat Actors
1. **Actor A — Untrusted / Malicious Website**: Hostile JS, hidden/overlapping forms, DOM Clobbering, cross-origin iframes, IDN homographs, TOTP focus hijacking.
2. **Actor B — Same-LAN / Nearby-BLE Active Attacker**: Packet sniffing/tampering, Noise downgrade/MITM, replay flooding, malformed CBOR/framing DoS, rogue mDNS endpoints.
3. **Actor C — Co-resident PC Process / Rogue Extension**: Unauthorized Native Messaging caller, IPC framing/JSON DoS, local keystore/memory inspection, installer abuse.
4. **Actor D — Lost / Stolen Android Device & Malicious Co-installed App**: Cloud/ADB backup extraction, exported Intent hijacking, overlay/tapjacking, malicious Autofill target app, `.lpbk` backup tampering.

| Threat ID | Actor & STRIDE | Threat Scenario | Primary Mitigations & Code Paths | TLA+ & Guardrails | Automated Verification | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TM-B1-01** | A / Spoofing | Cross-origin iframe or non-HTTPS/IDN-homograph site requests fill | `crates/localpass-core/src/origin.rs`, `extension/src/shared/origin.ts`, `extension/src/background-core.ts` (`sender` origin/top-level check, `idnWarning`) | `LocalPassOriginReplay.tla` (`OriginPolicyEnforcedBeforePending`, `PunycodeAlwaysFlagged`); `LP-SPEC-001` | `extension/tests/pentest-dom-extension.test.ts` | `Enforced & Tested` |
| **TM-B1-02** | A / Tampering | Page JS spoofs `origin` in `LOCALPASS_REQUEST_FILL` or triggers popup-only commands | `extension/src/background.ts`, `extension/src/background-core.ts` (sender auth & tab URL derivation) | `LP-SEC-003` | `extension/tests/pentest-dom-extension.test.ts` | `Enforced & Tested` |
| **TM-B1-03** | A / Info Disclosure | Hidden input (`display:none`, `opacity:0`, `<20x10`) or search-bar lure captures credentials | `extension/src/content/dom-safe.ts` (`isTrulyVisible`), `extension/src/content-core.ts` (`isUsernameCandidate`) | `LP-SEC-001` | `extension/tests/pentest-dom-extension.test.ts` | `Enforced & Tested` |
| **TM-B1-04** | A / Info Disclosure | Subtle invisibility (`opacity: 0.01`, `clip-path`, zero-sized overflow parent), DOM Clobbering, or `.focus()` TOTP hijack | `extension/src/content/dom-safe.ts`, `extension/src/content-core.ts`, `extension/src/content-save.ts` | `LocalPassAutofill.tla` | `extension/tests/pentest-dom-extension.test.ts`, `extension/tests/dom-safe.test.ts` | `Enforced & Tested` |
| **TM-B1-05** | A / EoP | Mid-approval tab navigation/close or expired TTL delivers secret to wrong page | `extension/src/background-core.ts`, `extension/src/content-core.ts` (tab re-check, `<= 5000 ms` TTL, scrub) | `LocalPassAutofill.tla` (`BoundDeliveryOnly`, `TransientSecretCleared`) | `extension/tests/pentest-dom-extension.test.ts` | `Enforced & Tested` |
| **TM-B1-06** | A / Tampering | Concurrent fill race, target field swap fallback, or `SaveBroker` `save_cancel` disconnect race | `extension/src/background-core.ts`, `extension/src/content-core.ts`, `crates/pc-helper/src/fill.rs` (`#62` single-flight mutex, target/field binding, `received_at_ms` & rollback checks); `extension/src/background-save.ts` (`#63` `save_cancel` ack wait & `chrome.storage.session` receipt) | `LocalPassProtocol.tla` (`DenyConcurrentFill`), `LocalPassAutofill.tla` (`NoLateResultAccepted`, `ActiveRequestBinding`) | `extension/tests/pentest-dom-extension.test.ts`, `extension/tests/background.test.ts`, `extension/tests/content.test.ts`, `extension/tests/background-save.test.ts` (`#62` & `#63` enforced) | `Enforced & Tested` |
| **TM-B2-01** | C / Spoofing | Unauthorized extension ID or spoofed `caller_origin` invokes `localpass-pc-helper` | `crates/pc-helper/src/main.rs`, `scripts/install-native-host.ps1` (`[a-p]{32}`) | `LP-SEC-001` | `crates/pc-helper/tests/pentest_ipc_installer.rs`, `scripts/pentest-installer.test.mjs` | `Enforced & Tested` |
| **TM-B2-02** | C / Tampering | Installer case-insensitive ID check, unvalidated `-BinaryPath`, or shared manifest | `scripts/install-native-host.ps1`, `scripts/uninstall-native-host.ps1` (`-cnotmatch`, local `.exe`/reparse/ADS validation, separate Chrome/Edge manifests, `-LiteralPath`) | `LocalPassPasswordSaveIngress.tla`, `LP-SEC-001` | `scripts/pentest-installer.test.mjs`, `scripts/guardrails.test.mjs` | `Enforced & Tested` |
| **TM-B2-03** | C / DoS & Info Disclosure | Oversized/truncated Native Messaging frames, unknown save fields, or PC disk persistence of secrets | `crates/pc-helper/src/native_messaging.rs` (`MAX_NATIVE_MSG_BYTES`, `deny_unknown_fields` on save) | `LocalPassProtocol.tla` (`ZeroPcDiskPersistence`); `LP-ARCH-001` | `crates/pc-helper/tests/pentest_ipc_installer.rs` | `Enforced & Tested` |
| **TM-B2-04** | C / Info Disclosure | Unencrypted or file-permission-only PC keystore on Unix/macOS (`LPKS1` migration) | `crates/pc-helper/src/keystore.rs` (Windows DPAPI enforced; non-Windows key file) | `LP-SLOP-001` | Open issue `#69` | `Tracked Open Gap (#69)` |
| **TM-B3-01** | B / Spoofing & Tampering | Noise pattern/prologue/demux confusion (`0x01`/`0x02`/`0x03`), unknown static key, or pairing MITM | `crates/localpass-core/src/noise.rs`, `crates/localpass-core/src/framing.rs`, `crates/localpass-transport/src/session.rs` | `LocalPassPairing.tla` (`NoTrustWithoutDualSas`); `LP-SPEC-001` | `crates/e2e-tests/tests/pentest_protocol_crypto.rs` | `Enforced & Tested` |
| **TM-B3-02** | B / Repudiation & DoS | Replay attack, clock skew manipulation, or replay-cache memory exhaustion | `crates/localpass-core/src/replay.rs` (`ReplayGuard`, `ScopedReplayGuard` fail-closed caps) | `LocalPassOriginReplay.tla` (`ReplayGuardRecordedForPending`) | `crates/e2e-tests/tests/pentest_protocol_crypto.rs` | `Enforced & Tested` |
| **TM-B3-03** | B / DoS & Tampering | Malformed CBOR (duplicate keys, deep nesting, `u64::MAX` prealloc, tags, trailing bytes) or oversized frames | `crates/localpass-core/src/cbor.rs` (`validate_cbor`, `CborLimits`), `crates/localpass-core/src/ble.rs` | `LocalPassTransport.tla` | `crates/e2e-tests/tests/pentest_protocol_crypto.rs` | `Enforced & Tested` |
| **TM-B3-04** | B / Spoofing & EoP | Routable endpoint selection, Android `LanTcpServer` responder non-local peer acceptance, `phone-sim` implicit save / `exp` overflow, or incomplete PC BLE client | `crates/localpass-core/src/framing.rs`, `crates/localpass-transport/src/session.rs`, `android/app/src/main/java/com/localpass/app/transport/LanTcpServer.kt`, `crates/phone-sim/src/state.rs`, `crates/phone-sim/src/pair.rs`, `crates/pc-helper/src/pairing.rs` | `LocalPassTransport.tla` (`NeverSelectRoutableEndpoint`), `LocalPassPasswordSaveAdmission.tla` (`PhoneMustOptInByPeer`) | `crates/e2e-tests/tests/pentest_protocol_crypto.rs` (core + Android), `crates/phone-sim/tests/integration_tests.rs`; open issue `#74` | `Tracked Open Gap (#74)` |
| **TM-B4-01** | D / Info Disclosure | Cloud/D2D backup extraction or plaintext vault/AAD-swap tampering | `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/res/xml/data_extraction_rules.xml`, `android/app/src/main/res/xml/backup_rules.xml`, `crates/vault/src/crypto.rs`, `crates/vault/src/vault.rs` | `LocalPassVault.tla` (`LockedMeansZeroizedDek`); `LP-SEC-002` | `android/app/src/test/java/com/localpass/app/security/AndroidSecurityPentestTest.kt`, `crates/e2e-tests/tests/pentest_protocol_crypto.rs` | `Enforced & Tested` |
| **TM-B4-02** | D / EoP & Tampering | Exported component hijacking, overlay tapjacking on sensitive windows, or ambiguous/unfocused native Autofill | `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/java/com/localpass/app/security/SensitiveWindow.kt`, `android/app/src/main/java/com/localpass/app/autofill/NativeFormParser.kt` | `LocalPassAndroidAutofill.tla` (`StrongBiometricAndCryptoObjectRequired`, `AppIdentityAndFieldBindingPreserved`); `LP-SEC-002` | `android/app/src/test/java/com/localpass/app/security/AndroidSecurityPentestTest.kt` | `Enforced & Tested` |
| **TM-B4-03** | D / Info Disclosure & EoP | Full-vault decrypt on edit, Compose dialog tapjacking, WebView/invisible-field autofill, BLE session flood, and pending-fill queue flush; unpair revocation and `onStop()` DEK zeroization | `android/app/src/main/java/com/localpass/app/LocalPassRuntime.kt`, `android/app/src/main/java/com/localpass/app/ui/SecureAlertDialog.kt`, `android/app/src/main/java/com/localpass/app/transport/BleGattTransport.kt`, `android/app/src/main/java/com/localpass/app/autofill/NativeFormParser.kt`, `android/app/src/main/java/com/localpass/app/autofill/LocalPassAutofillService.kt`, `android/app/src/main/java/com/localpass/app/FillApprovalLifecycle.kt` | `LocalPassProtocol.tla` (`NoUnpairedPendingRequest`) | `FillApprovalLifecycleTest.kt`, `AndroidSecurityPentestTest.kt`, `BleSessionRegistryTest.kt`, `NativeFormParserTest.kt`, `PendingNativeFillStoreTest.kt`, `LP-SEC-002` | `Enforced & Tested` |
| **TM-B4-04** | D / Tampering | Malicious or corrupted `.lpbk` backup (KDF downgrade, header overflow, AAD tamper, checksum typo) | `crates/vault/src/backup.rs` (`OfflineBackup`, `RecoveryKey`) | `LocalPassBackup.tla` (`RestoreRequiresCurrentSessionAndAuth`) | `crates/e2e-tests/tests/pentest_protocol_crypto.rs`, `android/app/src/test/java/com/localpass/app/security/AndroidSecurityPentestTest.kt` | `Enforced & Tested` |
| **TM-SC-01** | B,C,D / Tampering | Supply-chain drift, missing formal-conformance release gate, Gradle dependency spoofing, or guardrail regex bypasses | `.github/workflows/ci.yml`, `.github/workflows/distribution.yml`, `.github/workflows/security-pentest.yml`, `.github/dependabot.yml`, `scripts/guardrails.mjs` | `LP-CI-001`, `LP-DOC-001` | `scripts/guardrails.test.mjs`; open issues `#65`, `#78`, `#116` | `Tracked Open Gap (#65, #78, #116)` |
| **TM-SC-02** | B,C,D / Tampering & Repudiation | Silent weakening of TLA+ specs/configs, golden conformance oracle drift, TCB script edits in impl PRs, or unapproved test-skip bypasses | `formal/SPEC_MANIFEST.json`, `scripts/update-spec-manifest.mjs`, `scripts/guardrails/formal.mjs`, `scripts/check-spec-change-gate.mjs`, `.github/workflows/ci.yml` (`allow-spec-change` two-surface PR gate) | `LP-FORMAL-001` | `scripts/guardrails/formal.test.mjs`, `scripts/guardrails.test.mjs` | `Enforced & Tested` |

---

## 3. Rust FFI & WASM Boundary Security Contracts

### 3.1 Zeroization & Memory Custody Semantics
- **Rust Core (`localpass-core`, `localpass-vault`, `localpass-pc-helper`)**: Sensitive key material (`StaticKeypair`, `RecoveryKey`, `PasswordHistory`, `SaveSessionRequest`, DEK buffers) uses `zeroize::Zeroize`, `ZeroizeOnDrop`, or `Zeroizing<T>` so buffers are cleared on drop.
- **Android UniFFI Boundary (`crates/mobile-ffi/src/lib.rs`)**:
  - Fixed-size stack keys (`Zeroizing<[u8; 32]>`) and `FfiNoiseTransport` state are zeroized inside Rust, and `FfiSaveCommand::Password` exposes `password_bytes: Vec<u8>` (`ByteArray`) so Kotlin callers can zeroize the buffer explicitly.
  - **ABI Copy Limit**: UniFFI passes `Vec<u8>` and `String` across the FFI boundary by value via JNA `RustBuffer` allocations, which are freed without explicit zeroing, and secrets returned in `FfiCredentialPayload`, `FfiDecodedEntrySecret`, and `FfiBackupVaultEntry` become immutable, GC-managed JVM `String` objects. Minimizing DEK/secret lifetime in Kotlin (`finally { dek.zeroize() }`) reduces exposure window, not immutable JVM string residency.
- **Extension WASM Boundary (`crates/extension-wasm/src/lib.rs`)**:
  - `generate_password_wasm` moves out of `Zeroizing<String>` via `std::mem::take(&mut *s)` into `wasm-bindgen` return glue. `wasm-bindgen` copies UTF-8 bytes out of WASM linear memory into an immutable V8 JS string and frees the WASM linear-memory allocation via `__wbindgen_free` without zeroing (the same applies to incoming `&str` arguments).

### 3.2 Panic Safety & Narrow `unsafe` Inventory
- **WASM Panic Safety**: On `wasm32-unknown-unknown`, Rust panics compile to `unreachable` traps that permanently poison the WASM instance and skip `Drop` / `Zeroize` destructors. `crates/extension-wasm` uses `OsRng.try_fill_bytes` and returns structured JSON or `Result<_, JsValue>` errors on all malformed inputs without panicking (`LP-SEC-005`).
- **UniFFI Panic Safety**: `crates/mobile-ffi` validates array lengths, timestamps (`i64` bounds), CBOR limits, and handle states up front and returns typed `MobileFfiError` variants rather than panicking across FFI.
- **Workspace `unsafe_code = "deny"`**: Exactly four justified `#[allow(unsafe_code)]` sites exist in the workspace, all protected from hand-written `unsafe` expansion by `LP-SLOP-001` (`scripts/guardrails.mjs`):
  1. `crates/pc-helper/src/keystore.rs:431` (`protect_local` Win32 DPAPI FFI, copies output and calls `LocalFree`)
  2. `crates/pc-helper/src/keystore.rs:486` (`unprotect_local` Win32 DPAPI FFI, zeroizes `slice` before `LocalFree`)
  3. `crates/mobile-ffi/src/lib.rs` & `crates/mobile-ffi/src/error.rs` (UniFFI proc-macro scaffolding)
  4. `crates/extension-wasm/src/lib.rs` (`#[wasm_bindgen]` bridge)

### 3.3 Input, Memory, and Rate-Limit Bounds Inventory

| Component | Parameter / Bound | Enforced Limit | Source |
| :--- | :--- | :--- | :--- |
| Wire Framing | `MAX_FRAME_BYTES` | `65536` bytes (`1..=65536`) | `crates/localpass-core/src/framing.rs` |
| Noise Transport | Max plaintext per frame | `65520` bytes (`65536 - 16` AEAD tag) | `crates/localpass-core/src/noise.rs` |
| Native Messaging | `MAX_NATIVE_MSG_BYTES` | `1048576` bytes (1 MiB) | `crates/pc-helper/src/native_messaging.rs` |
| CBOR Wire | `WIRE_CBOR_LIMITS` | `65536` bytes, depth `16`, no tags/dups/trailing | `crates/localpass-core/src/cbor.rs` |
| CBOR Backup Header | `BACKUP_HEADER_CBOR_LIMITS` | `4096` bytes, depth `8` | `crates/localpass-core/src/cbor.rs` |
| CBOR Password History | `PASSWORD_HISTORY_CBOR_LIMITS` | `4096` bytes, depth `8`, `MAX_RECENT_HISTORY = 2` | `crates/vault/src/password_history.rs` |
| CBOR Vault / Snapshot | `VAULT_CBOR_LIMITS` | `16 MiB`, depth `32` | `crates/localpass-core/src/cbor.rs` |
| UniFFI Randomness | `MAX_RANDOM_BYTES` | `65536` bytes per call | `crates/mobile-ffi/src/lib.rs` |
| Replay Guard | `ReplayGuard` | `±30_000 ms` skew, `>= 60_000 ms` TTL, `4096` cap | `crates/localpass-core/src/replay.rs` |
| Scoped Replay Guard | `ScopedReplayGuard` | `32` per owner, `256` total (fail-closed) | `crates/localpass-core/src/replay.rs` |
| LAN TCP Server | Connection permits | `12` total permits, `4` save permits | `crates/phone-sim/src/server.rs` |
| Save Coordinator | Quotes, slots, rate limits | `4` quotes, `4` active slots, `3` quote / `20` control per 60s across `64` owners | `android/app/src/main/java/com/localpass/app/save/RemoteSaveCoordinator.kt` |
| Browser Save Sessions | Volatile framework bindings | `16` sessions, `60_000 ms` TTL | `android/app/src/main/java/com/localpass/app/autofill/BrowserSaveSessions.kt` |
| BLE GATT Server | Concurrent device sessions | `4` (`MAX_CONCURRENT_SESSIONS`), instance-exact removal, closed after `stop()` | `android/app/src/main/java/com/localpass/app/transport/BleGattTransport.kt` |
| Native Autofill Queue | Pending fill tokens | `128` entries (oldest evicted first), `60_000 ms` TTL, single use | `android/app/src/main/java/com/localpass/app/autofill/LocalPassAutofillService.kt` |
| Native Form Parser | Assist structure traversal | `2000` nodes, depth `100`, alpha `>= 0.05`, field size `>= 8` px | `android/app/src/main/java/com/localpass/app/autofill/NativeFormParser.kt` |
| Save Fields & TTLs | Username / Password / TTLs | Username `1..=512` B (no C0/C1/Bidi), Password `1..=1024` B, Fill TTL `1..=5000 ms`, Quote TTL `1..=120_000 ms`, Save handoff `<= now + 5000 ms` | `crates/localpass-core/src/save.rs`, `spec/protocol.md` |
| Password Generator | Length, entropy, CSPRNG draws | `16..=128` chars, `>= 128` bits, `128` byte draws / `128` word attempts | `crates/localpass-core/src/password_gen.rs` |

---

## 4. Continuous Penetration Test Suite

All four adversarial verification suites run continuously via [security-pentest.yml](../../.github/workflows/security-pentest.yml) (on pull requests, daily schedule at `04:00 UTC`, release tags `v*`, and manual dispatch):

1. **Protocol, Crypto & Vault (`pentest-protocol-crypto`)**: [pentest_protocol_crypto.rs](../../crates/e2e-tests/tests/pentest_protocol_crypto.rs)
2. **Browser Extension & DOM (`pentest-extension-dom`)**: [pentest-dom-extension.test.ts](../../extension/tests/pentest-dom-extension.test.ts)
3. **Android Security Surface (`pentest-android-surface`)**: [AndroidSecurityPentestTest.kt](../../android/app/src/test/java/com/localpass/app/security/AndroidSecurityPentestTest.kt)
4. **PC Local IPC & Installer (`pentest-pc-ipc-installer`)**: [pentest_ipc_installer.rs](../../crates/pc-helper/tests/pentest_ipc_installer.rs) and [pentest-installer.test.mjs](../../scripts/pentest-installer.test.mjs)

The DOM visibility check conservatively intersects the viewport and applicable clipping boxes, and rejects unsafe opacity, clipping, and composed-tree conditions. It does not prove that another element cannot overlay a field or cover every CSS painting effect.
