# LocalPass

![LocalPass typography banner](docs/design/localpass-readme-banner.png)

English | [日本語](README.ja.md) | [Project website](https://heishi1humanity.github.io/local-pass/)

LocalPass is a **zero-cloud, phone-backed credential vault and browser autofill system**. All long-term secrets remain encrypted inside your phone's hardware-backed vault (`Android Keystore` StrongBox/TEE on Android, or `localpass-phone-sim` on desktop for local testing). Your PC never persists passwords or vault keys: it holds only an ephemeral-session X25519 identity protected by Windows DPAPI and requests a single credential over an authenticated Noise channel only after explicit per-request approval.

---

TCP with mDNS is the supported PC-to-phone transport. BLE GATT is experimental, disabled by default, and currently implements the Android peripheral. Enable it from the Vault settings on Android.

## Distribution and installation

See the [distribution guide](docs/DISTRIBUTION.md) for preview artifacts from [GitHub Actions](https://github.com/heishi1HUMANITY/local-pass/actions) and the [Releases](https://github.com/heishi1HUMANITY/local-pass/releases) process. The Android preview APK is a debug build for testing, not a production password vault.

Password save and update are supported with phone-side settings, per-PC authorization, and review; remote saves use LAN TCP. See the [feature map](docs/FEATURE_MAP.md) and [protocol specification](spec/protocol.md) for details.

## Architecture

```mermaid
flowchart LR
    Page["Web Page / Login Form"] <-->|DOM value + input/change events| Content["MV3 Content Script"]
    Content <-->|chrome.runtime| Background["Extension Service Worker"]
    Popup["Extension Popup (QR / SAS / Status)"] <-->|chrome.runtime| Background
    Background <-->|"Native Messaging (4B LE JSON stdio)"| PcHelper["localpass-pc-helper (Windows DPAPI Keystore)"]
    PcHelper <-->|"Noise_IK (0x01) / Noise_KK (0x02) over TCP or BLE"| Phone["Android App or localpass-phone-sim"]
    Phone <-->|mDNS _localpass._tcp.local.| PcHelper
    Phone <-->|"StrongBox / TEE BiometricPrompt CryptoObject"| Vault["Zero-Knowledge Encrypted Vault (HKDF + AES-256-GCM)"]
    Phone -->|Offline Export / Restore| Backup["LPBK Encrypted Backup + 256-bit Recovery Key"]
```

### Pairing & Autofill Flow

```mermaid
sequenceDiagram
    participant Ext as "Browser Extension (MV3)"
    participant PC as "localpass-pc-helper"
    participant Phone as "Android / phone-sim"

    Ext->>PC: Native Messaging {cmd: "start_pair"}
    PC-->>Ext: QR JSON + SVG QR (120s token, pc_pub, endpoints)
    Phone->>PC: TCP demux 0x01 + Noise_IK_25519_ChaChaPoly_BLAKE2s
    Note over PC,Phone: Both derive identical 6-digit SAS from handshake hash
    Phone->>PC: CBOR pair_req (token, phone_id, phone_name)
    PC-->>Phone: CBOR pair_res (accepted = true)

    Ext->>PC: Native Messaging {cmd: "fill", origin, top_level_origin, action}
    PC->>Phone: TCP demux 0x02 + Noise_KK (mutual static key auth)
    PC->>Phone: CBOR fill_req (16B request_id, timestamp_ms, origin, top_level_origin)
    Phone->>Phone: Replay & skew check (+-30s), HTTPS/iframe/Punycode check
    Note over Phone: BiometricPrompt CryptoObject / Approval Gate UI
    Phone-->>PC: CBOR fill_res (APPROVED, single credential, max_use_ttl_ms <= 5000)
    PC-->>Ext: Native Messaging JSON credential (buffer zeroized)
    Ext->>Ext: Re-verify active tab URL & inject directly into DOM inputs
```

---

## Security Guarantees & Threat Model

### Core Guarantees

- **Zero-Cloud & Zero-PC Secret Persistence**: Passwords and TOTP seeds never touch cloud servers and are never written to disk by `localpass-pc-helper` or the browser extension. The PC stores only its static X25519 identity and paired phone public metadata wrapped with Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`).
- **Mutual Cryptographic Authentication**:
  - **Pairing (`0x01`)**: `Noise_IK_25519_ChaChaPoly_BLAKE2s` (prologue `localpass-v1-pair`) authenticated out-of-band by QR `pc_pub`, 128-bit pairing token, and 6-digit BLAKE2s Short Authentication String (`SAS`).
  - **Autofill (`0x02`)**: `Noise_KK_25519_ChaChaPoly_BLAKE2s` (prologue `localpass-v1-sess`); unpaired peers fail handshake authentication immediately.
- **Zero-Knowledge Locked Vault**: On disk, the entire serialized vault index (`origin`, `username`, metadata) is encrypted under `HKDF-SHA256(DEK, "localpass-vault-v1", "__index__")` with `AES-256-GCM` (`AAD = "localpass-vault-index-v1"`), and each secret payload is encrypted under `HKDF-SHA256(DEK, "localpass-vault-v1", entry_id)` with `AAD = "{entry_id}|{canonical_origin}|v1"`. While locked, zero plaintext origins, domains, usernames, or passwords appear on disk.
- **Hardware-Backed Biometric Approval (Android)**: The 256-bit DEK is wrapped by an Android Keystore AES-256-GCM Device KEK (StrongBox preferred, TEE fallback) configured with `setUserAuthenticationRequired(true)` and `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`, requiring `BiometricPrompt.CryptoObject` authentication for every credential release.
- **Single-Credential Ephemeral Release**: Each approved `FillResponse` releases at most one credential with `max_use_ttl_ms <= 5000`. The extension enforces `max_use_ttl_ms <= 5000`, re-checks the active tab URL before injection, uses the native `HTMLInputElement.prototype.value` setter, and never touches `navigator.clipboard` or persistent storage (`manifest.json` requests only `nativeMessaging`, `activeTab`, `tabs`, `storage`, with `chrome.storage.session` strictly scoped to non-secret save receipt metadata in `extension/src/background-save.ts`).
- **Anti-Phishing & Replay Protection**:
  - Canonical origin parsing requires `https://` (unless explicit dev-localhost mode permits `http://localhost` / `http://127.0.0.1` only).
  - Cross-origin iframes (`origin != top_level_origin`) are rejected with `ORIGIN_MISMATCH`.
  - Punycode/IDN hosts (`xn--`) trigger an explicit `idn_warning` banner displaying the raw ASCII Punycode host in the approval UI.
  - Subdomain matching (`allow_subdomains`) refuses bare public suffixes (e.g., `co.uk`).
  - `ReplayGuard` enforces `±30,000 ms` clock skew and deduplicates 16-byte `request_id` values for `>= 60,000 ms`.
- **Tamper-Evident Offline Backups (`LPBK`)**: Encrypted with `AES-256-GCM` using `HKDF-SHA256(recovery_key || argon2id(passphrase), salt, "localpass-backup-v1")` and authenticated `AAD = magic || header_len || header_cbor`. Recovery Keys are 256-bit secrets formatted as 56 Base32 characters (`XXXX-XXXX-...`) including a 20-bit BLAKE2s typo-detection checksum.

### Threat Model Boundaries

- **Protected against**: Passive/active LAN sniffing or MITM (`Noise_KK` + SAS), offline extraction of a locked phone vault or backup file, rogue cross-origin iframes, lookalike HTTP or typo-domain phishing, replay attacks, and PC-disk forensic recovery of user passwords.
- **Out of scope / residual risk**: A compromised host OS kernel or malicious browser extension running in the same user session as the active browser tab can inspect DOM inputs at the instant credentials are injected.

---

## Directory Layout

| Path | Purpose |
| :--- | :--- |
| [spec/protocol.md](spec/protocol.md) | Canonical wire protocol, Noise parameters, CBOR keys, origin rules, vault crypto, and `LPBK` spec |
| [spec/test-vectors.json](spec/test-vectors.json) | Deterministic cross-language test vectors shared by Rust and Android |
| [crates/localpass-core/](crates/localpass-core) | `localpass-core`: pure sync Noise IK/KK, SAS, hardened CBOR, BLE chunking, `OriginValidator`, monotonic `ReplayGuard`, FEAT-09 password generation |
| [crates/localpass-transport/](crates/localpass-transport) | `localpass-transport`: async TCP framing and mDNS local-network discovery |
| [crates/vault/](crates/vault) | `localpass-vault`: zero-knowledge vault storage, HKDF/AES-GCM, `DeviceKeyWrapper`, `LPBK` offline backup & Recovery Key |
| [crates/pc-helper/](crates/pc-helper) | `localpass-pc-helper`: Chrome/Edge Native Messaging host, Windows DPAPI keystore, pairing server, `Noise_KK` fill client |
| [crates/phone-sim/](crates/phone-sim) | `localpass-phone-sim`: CLI & local Approval Gate HTTP UI mirroring Android vault, pairing, fill, and backup workflows |
| [crates/e2e-tests/](crates/e2e-tests) | `localpass-e2e-tests`: workspace E2E, negative security, `LPBK` tamper, and Native Messaging binary tests |
| [extension/](extension) | Manifest V3 TypeScript browser extension (`esbuild` bundle into `extension/dist/`) + unit tests |
| [demo/login-test.html](demo/login-test.html) | Local HTML harness for standard forms, React-style controlled inputs, and sandboxed cross-origin iframes |
| [scripts/](scripts) | Windows PowerShell scripts for Native Messaging registration and E2E verification |
| [android/](android) | Kotlin + Jetpack Compose Android app (`minSdk = 29`, `targetSdk = 35`) + JUnit test suite |

---

## Quickstart (Windows)

### Prerequisites

- **Rust toolchain** (`cargo` in `%USERPROFILE%\.cargo\bin`)
- **Node.js 22** (`npm.cmd`)
- **Google Chrome or Microsoft Edge** (for the MV3 extension)
- **Python 3** (optional, to serve `demo/` over `http://localhost:8080`)

In Windows PowerShell, ensure Cargo is on `PATH` and use `npm.cmd` (avoiding `npm.ps1` execution policy blocks):

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
```

### 1. Build the Rust Binaries

```powershell
cargo build --workspace
```

This builds `target\debug\localpass-pc-helper.exe` and `target\debug\localpass-phone-sim.exe`.

### 2. Build & Load the Browser Extension

```powershell
Set-Location extension
npm.cmd ci
npm.cmd run build
```

1. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select `extension\dist\`.
3. Copy the 32-character **Extension ID** shown on the card.

### 3. Install the Native Messaging Host

Register `com.localpass.helper` in `HKCU` for Chrome and Edge:

```powershell
.\scripts\install-native-host.ps1 -ExtensionId "<YOUR_32_CHAR_EXTENSION_ID>"
```

To remove the host registration later:

```powershell
.\scripts\uninstall-native-host.ps1
```

### 4. Run Phone Simulator + Extension Demo (`demo/login-test.html`)

**Terminal 1 — Initialize `phone-sim`, add a demo credential, and pair:**

```powershell
# Initialize phone-sim identity and zero-knowledge vault
cargo run -p localpass-phone-sim -- init --name "Dev-Phone-Sim"

# Add a credential for the local demo page (reads password from stdin/prompt)
"DemoPass!2026" | cargo run -p localpass-phone-sim -- vault add `
  --origin "http://localhost:8080" `
  --username "alice@example.com"
```

**Browser — Start pairing from the extension popup:**

1. Click the **LocalPass** extension icon in the toolbar and click **Pair New Phone**.
2. Save the QR JSON to a file or pipe via stdin (`-`) — or use `localpass-pc-helper.exe --pair-test` for CLI testing — then pair `phone-sim`:

```powershell
cargo run -p localpass-phone-sim -- pair -
```

Verify the 6-digit SAS printed by `phone-sim` matches the SAS displayed in the extension popup.

**Terminal 1 — Start the `phone-sim` server with the Approval Gate UI:**

```powershell
cargo run -p localpass-phone-sim -- serve `
  --bind 127.0.0.1:54321 `
  --ui-bind 127.0.0.1:8765 `
  --allow-dev-localhost
```

**Terminal 2 — Serve `demo/login-test.html`:**

```powershell
Set-Location demo
python -m http.server 8080
```

**Test Autofill in Browser:**

1. Open `http://localhost:8080/login-test.html`.
2. Open the LocalPass popup, enable **Dev Localhost Mode** (in-memory only), and click **Fill Active Tab** (or click the inline LocalPass button inside a password field).
3. Open `http://127.0.0.1:8765/` to inspect the **Approval Gate UI** (showing PC name, target origin, and any Punycode `xn--` warning) and click **Approve**.
4. Confirm the standard and JS-controlled forms fill and dispatch `input`/`change` events, while the sandboxed cross-origin `<iframe>` is rejected.

### 5. Offline Backup & Restore (`LPBK`)

```powershell
# Export encrypted LPBK backup (prints 56-char Recovery Key with BLAKE2s checksum; use --with-passphrase to prompt/read passphrase on stdin)
cargo run -p localpass-phone-sim -- backup export --out .\vault-backup.lpbk --with-passphrase

# Restore into a fresh phone-sim data directory (reads Recovery Key, and passphrase when --with-passphrase is set, from stdin)
cargo run -p localpass-phone-sim -- --data-dir .\restored-phone backup restore `
  --in .\vault-backup.lpbk `
  --with-passphrase
```

---

## Android Studio Build & Test Guide

The Android companion app lives in [android/](android) (`minSdk = 29`, `targetSdk = 35`, JDK 17, Gradle 8.9, Android SDK 35, Jetpack Compose).

1. Open the `android/` directory in **Android Studio** (or configure the Android SDK 35 + JDK 17 + Gradle 8.9 on a build host).
2. Sync Gradle (`settings.gradle.kts` / `app/build.gradle.kts`).
3. Run the JVM unit test suite (including `TestVectorsTest`, which validates `spec/test-vectors.json` compatibility for Noise SAS, HKDF, AES-GCM, CBOR, `LPBK`, Recovery Key checksum, and `OriginMatcher`):

```bash
gradle -p android testDebugUnitTest
```

4. Build and install on a physical Android 10+ (API 29+) device with enrolled Strong Biometrics (recommended for StrongBox/TEE `BiometricPrompt.CryptoObject` verification):

```bash
gradle -p android assembleDebug
```

---

## Development Flow & Quality Assurance

LocalPass uses an **Inverted Pyramid** quality architecture prioritizing deterministic constraints, automated guardrails, property-based testing, and formal state-machine verification:

- **Agent & Developer Contract**: [AGENTS.md](AGENTS.md) and [docs/DEVELOPMENT_FLOW.md](docs/DEVELOPMENT_FLOW.md)
- **Feature Map**: [docs/FEATURE_MAP.md](docs/FEATURE_MAP.md) (`FEAT-01` .. `FEAT-09`)
- **Custom Guardrails**: [scripts/guardrails.mjs](scripts/guardrails.mjs) (`LP-ARCH-001/002`, `LP-SEC-001..005`, `LP-SLOP-001`, `LP-SPEC-001`, `LP-DOC-001/002`, `LP-CI-001`)
- **Formal & Model Verification**: [formal/README.md](formal/README.md) (14 TLC v1.7.4 specs & `Fault` mutations via [formal/models.manifest.json](formal/models.manifest.json)), [docs/verification/tla-coverage-report.md](docs/verification/tla-coverage-report.md), [crates/e2e-tests/tests/state_machine_model.rs](crates/e2e-tests/tests/state_machine_model.rs), and [docs/verification/state-chart.md](docs/verification/state-chart.md)
- **Latest Verification Report**: [docs/verification/latest-report.md](docs/verification/latest-report.md)

---

## Verification & Test Commands

Run the full Inverted-Pyramid quality gate (guardrails + `cargo fmt` + `cargo clippy -D warnings` + all Rust unit/property/state-machine/E2E tests + extension typecheck/build/tests + QA report generation):

```powershell
.\scripts\verify-all.ps1
```

Or run the E2E test suite alone (`.\scripts\verify-e2e.ps1`) or each suite individually:

```powershell
# All Rust unit, integration, test-vector, and E2E security tests
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo test --workspace

# Browser extension typecheck, build, and unit tests
Set-Location extension
npm.cmd run typecheck
npm.cmd run build
npm.cmd test
```

### Android app autofill

On Android 10 or newer, unlock the vault, choose **Choose Android app** on a saved login, and select an installed launcher app by name and package. In connection settings, use **Set up Android autofill** to select LocalPass as the system autofill service. Selecting the LocalPass suggestion requires a fresh strong biometric check, followed by a choice of login. The association is local to this device and is excluded from backups; changes to an app's signing certificate require rebinding.

Only unambiguous native sign-in forms are supported. Web pages, WebViews, registration, password changes, one-time codes, saving credentials, and passkeys are not supported. Android 10 and 11 may reuse a credential already delivered within the same system autofill session; each new release from the vault requires biometric authentication.

## License

LocalPass is licensed under the [MIT License](LICENSE). Third-party components retain their own licenses. In particular, the [Public Suffix List](spec/public_suffix_list.dat) is licensed under the Mozilla Public License 2.0, as stated in that file.

