import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "../..");

export function writeFixtureFile(root, relPath, content) {
  const fullPath = path.join(root, ...relPath.split("/"));
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, content, "utf8");
}

export function withTempFixture(setupFn, testFn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "localpass-guardrails-"));
  try {
    setupFn(tmpDir);
    return testFn(tmpDir);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function createValidAndroidFixture(root) {
  writeFixtureFile(root, "android/app/src/main/java/com/localpass/app/vault/VaultRepository.kt", `
fun updateEntryMetadataAndSecret() { decryptStoredSecret(); encryptEntry() }
`);
  writeFixtureFile(root, "android/app/src/main/java/com/localpass/app/ui/BackupRestoreScreen.kt", `
fun BackupRestoreScreen() {
  LaunchedEffect(vault, draft) { effectiveClipboardController.clearNow() }
  DisposableEffect(draft) { onDispose { effectiveClipboardController.clearNow() } }
  val exportLauncher = launcher() { withContext(io) {} }
  val importLauncher = launcher() { withContext(io) {} }
}
`);

  writeFixtureFile(root, "android/app/src/main/java/com/localpass/app/LocalPassRuntime.kt", "fun removePairedPc() { cancelMatchingPeer() }");
  writeFixtureFile(root, "android/app/src/main/java/com/localpass/app/FillApprovalLifecycle.kt", `
class FillApprovalRegistry {
    fun cancelMatchingPeer() { cancel() }
    fun cancel() { FillStatus.DENIED }
}
class FillApprovalAttemptController {
    fun cancelActiveAttempt() {
        oldPrompt?.cancelAuthentication()
        lease?.close()
        dek?.zeroize()
        job?.cancel()
        clearSelection()
    }
}
class NativeFillTeardown {
    fun teardown() {
        tornDown = true
        activePrompt?.cancelAuthentication()
        activeBiometricLease?.close()
        dek?.zeroize()
        activeSurfaceLease?.close()
    }
}
`);

  writeFixtureFile(
    root,
    "android/app/src/main/AndroidManifest.xml",
    `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application
      android:allowBackup="false"
      android:dataExtractionRules="@xml/data_extraction_rules"
      android:fullBackupContent="@xml/backup_rules">
    <service android:name=".autofill.LocalPassAutofillService" android:exported="true" />
    <activity
        android:name=".MainActivity"
        android:exported="true"
        android:launchMode="singleTop" />
    <activity
        android:name=".autofill.NativeFillActivity"
        android:exported="false"
        android:excludeFromRecents="true" />
    <activity
        android:name=".autofill.BrowserSaveReviewActivity"
        android:exported="false"
        android:excludeFromRecents="true" />
  </application>
</manifest>
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/crypto/KeystoreManager.kt",
    `package com.localpass.app.crypto
class KeystoreManager {
    fun build() {
        builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    }
    fun isStrongBoxBacked(): Boolean = if (Build.VERSION.SDK_INT >= 31) keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX else false
    fun requireHardwareBacked() { check(keyInfo.isInsideSecureHardware) }
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/security/SensitiveWindow.kt",
    `package com.localpass.app.security
object SensitiveWindow {
    fun protect(window: Window) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
    }
    fun reject(flags: Int): Boolean =
        flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/MainActivity.kt",
    `package com.localpass.app
import com.localpass.app.security.SensitiveWindow
class MainActivity {
    override fun onStop() { cancelActiveFillApproval() }
    private fun cancelActiveFillApproval() = fillApprovalViewModel.cancelActiveFillApproval()
    private val authenticator = object : BiometricAuthenticator {
        override suspend fun authenticateSuspend(surfaceLease: SensitiveSurfaceCoordinator.SurfaceLease) = coordinator.authenticateSuspend(BiometricPrompt.CryptoObject(cipher))
    }
    fun onCreate() {
        SensitiveWindow.protect(window)
        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.MANUAL_VAULT)
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        val intent = android.content.Intent(android.content.Intent.ACTION_MAIN)
        packageManager.queryIntentActivities(intent, 0)
    }
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/ui/viewmodel/VaultViewModel.kt",
    `package com.localpass.app.ui.viewmodel
class VaultViewModel {
    private fun editVaultEntry() { updateEntryMetadataAndSecret() }
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/ui/viewmodel/FillApprovalViewModel.kt",
    `package com.localpass.app.ui.viewmodel
class FillApprovalViewModel {
    fun cancelActiveFillApproval() = fillApprovalController.cancelActiveAttempt()
    private suspend fun selectAndRelease(session: Session): Response {
        releaseIfStillPaired(session)
        ioDek.zeroize()
    }
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/FillSessionCoordinator.kt",
    `package com.localpass.app
class FillSessionCoordinator {
    fun cancelMatchingPeer(pcId: String): Boolean = approvalRegistry.cancelMatchingPeer(pcId)
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/security/BiometricAuthCoordinator.kt",
    `package com.localpass.app.security
class BiometricAuthCoordinator {
    fun start(cryptoObject: BiometricPrompt.CryptoObject) {
        builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    }
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/ui/SecureAlertDialog.kt",
    `package com.localpass.app.ui
fun SecureAlertDialog() {
    SensitiveWindow.protect(window)
    SensitiveWindow.guardedCallback(callback) { remask() }
    DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/autofill/NativeFillActivity.kt",
    `package com.localpass.app.autofill
import com.localpass.app.security.SensitiveWindow
class NativeFillActivity {
    override fun finish() { teardown.teardown() }
    override fun onStop() { teardown.teardown() }
    fun onCreate() {
        SensitiveWindow.protect(window)
        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.NATIVE_FILL)
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/autofill/BrowserSaveReviewActivity.kt",
    `package com.localpass.app.autofill
import com.localpass.app.security.SensitiveWindow
class BrowserSaveReviewActivity {
    fun onCreate() {
        SensitiveWindow.protect(window)
        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.SAVE_REVIEW)
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/vault/PairingStore.kt",
    `package com.localpass.app.vault
class PairingStore {
    private val storeFile = File(storeDir, "pairing_store.enc")
    fun persist(plaintext: ByteArray) {
        val protectedBytes = wrapper.protect(plaintext)
        storeFile.writeBytes(protectedBytes)
    }
}
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/save/RemoteSaveCoordinator.kt",
    `package com.localpass.app.save
class RemoteSaveCoordinator {
    fun state(): String = "in-memory-only"
}
`
  );
}

export function createValidSpecFixture(root) {
  writeFixtureFile(
    root,
    "spec/protocol.md",
    `# Spec
localpass-v1-pair localpass-v1-sess localpass-sas-v1 localpass-vault-v1 localpass-backup-v1
65536 5000
demux 0x03 localpass-v1-save
bounds 1-512 1-1024 1..120000
"save_quote_req" "save_quote_res" "save_req" "save_res"
"save_status_req" "save_status_res" "save_cancel_req" "save_cancel_res"
`
  );

  writeFixtureFile(
    root,
    "crates/localpass-core/src/save.rs",
    `pub const PAIRING: &str = "localpass-v1-pair";
pub const SESS: &str = "localpass-v1-sess";
pub const SAS: &str = "localpass-sas-v1";
pub const MAX_FRAME: usize = 65536;
pub const TIMEOUT_MS: u64 = 5000;
pub const DEMUX_SAVE: u8 = 0x03;
pub const SAVE_PROLOGUE: &[u8] = b"localpass-v1-save";
pub const MAX_SAVE_USERNAME_BYTES: usize = 512;
pub const MAX_SAVE_PASSWORD_BYTES: usize = 1024;
pub const MAX_SAVE_QUOTE_TTL_MS: u32 = 120_000;
pub const TYPES: &[&str] = &[
    "save_quote_req", "save_quote_res", "save_req", "save_res",
    "save_status_req", "save_status_res", "save_cancel_req", "save_cancel_res",
];
`
  );

  writeFixtureFile(
    root,
    "crates/vault/src/vault.rs",
    `pub const VAULT: &str = "localpass-vault-v1";
pub const BACKUP: &str = "localpass-backup-v1";
`
  );

  writeFixtureFile(
    root,
    "crates/mobile-ffi/Cargo.toml",
    `[package]
name = "localpass-core-ffi"
[dependencies]
localpass-core = { path = "../localpass-core" }
localpass-vault = { path = "../vault" }
`
  );

  writeFixtureFile(
    root,
    "android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt",
    `package com.localpass.app.protocol
import uniffi.localpass_core_ffi.decodeSaveCommand
object SaveWire {
    fun decode(bytes: ByteArray) = decodeSaveCommand(bytes)
}
`
  );

  writeFixtureFile(
    root,
    "crates/extension-wasm/Cargo.toml",
    `[package]
name = "localpass-wasm"
[dependencies]
localpass-core = { path = "../localpass-core" }
`
  );

  writeFixtureFile(
    root,
    "extension/src/shared/origin.ts",
    `import { getWasmBindings } from "./wasm-runtime.js";
export function extractCanonicalOrigin(raw: string) { return getWasmBindings().extract_canonical_origin_json(raw, false); }
`
  );

  writeFixtureFile(
    root,
    "extension/src/shared/password-generator.ts",
    `import { getWasmBindings } from "./wasm-runtime.js";
export function defaultPolicy() { return getWasmBindings().default_password_policy_json(); }
`
  );

  writeFixtureFile(
    root,
    "extension/src/shared/generated/native-protocol.ts",
    `// @generated by localpass-pc-helper --bin export-ts-types. DO NOT EDIT.
export type FillData = { status: string, username?: string, secret?: string, max_use_ttl_ms?: number, received_at_ms?: number, origin: string };
export type NativeCommand =
  | { "cmd": "status" }
  | { "cmd": "set_preferences", allow_dev_localhost: boolean }
  | { "cmd": "start_pair", pc_name?: string, bind_addr?: string }
  | { "cmd": "wait_pair", timeout_ms?: number }
  | { "cmd": "get_pair_status" }
  | { "cmd": "confirm_pair", session_id: string, confirmed: boolean }
  | { "cmd": "list_devices" }
  | { "cmd": "remove_device", phone_id: string }
  | { "cmd": "fill", origin: string, top_level_origin: string, action: "login" | "totp", phone_id?: string, endpoint?: string, timeout_ms?: number };
export type SaveNativeCommand =
  | { "cmd": "save_quote", phone_id: string }
  | { "cmd": "save_status", phone_id: string, operation_id: string }
  | { "cmd": "save_cancel", phone_id: string, operation_id: string }
  | { "cmd": "save_password", origin: string, top_level_origin: string, mode: "create" | "replace", username: string, new_password: string, deadline_ms: number };
`
  );

  writeFixtureFile(
    root,
    "extension/src/shared/protocol.ts",
    `export { type NativeCommand, type NativeResponse } from "./generated/native-protocol.js";\n`
  );

  writeFixtureFile(
    root,
    "extension/src/shared/save-protocol.ts",
    `export { type SaveMode, type SaveStatus } from "./generated/native-protocol.js";\n`
  );
}

export function createValidDocModelFixture(root) {
  writeFixtureFile(
    root,
    "formal/AlphaModel.tla",
    `---- MODULE AlphaModel ----
(* CommentedOp == TRUE *)
\\* AlsoCommented == TRUE
Start == TRUE
Approve(x) == x = x
TypeOK == TRUE
SafeRelease == TRUE
Terminates == TRUE
====
`
  );
  writeFixtureFile(
    root,
    "formal/AlphaModel.cfg",
    `SPECIFICATION Spec
\\* INVARIANT CommentedInv
INVARIANTS
    TypeOK
    SafeRelease
PROPERTY Terminates
`
  );
  writeFixtureFile(
    root,
    "formal/BetaModel.tla",
    `---- MODULE BetaModel ----
CONSTANT Fault
Init == TRUE
Commit == Fault = "leak" \\/ TRUE
TypeOK == TRUE
NoLeak == TRUE
====
`
  );
  writeFixtureFile(
    root,
    "formal/BetaModel.cfg",
    `SPECIFICATION Spec
CONSTANT Fault = "none"
INVARIANTS
    TypeOK
    NoLeak
`
  );
  writeFixtureFile(
    root,
    "formal/models.manifest.json",
    JSON.stringify(
      {
        schemaVersion: "1.0.0",
        tlcVersion: "1.7.4",
        tlcSha256: "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88",
        models: [
          {
            name: "AlphaModel",
            deadlock: false,
            faults: [],
          },
          {
            name: "BetaModel",
            deadlock: true,
            faults: [{ fault: "leak", expect: "NoLeak" }],
          },
        ],
      },
      null,
      2
    )
  );

  writeFixtureFile(root, "crates/localpass-core/src/alpha.rs", "pub fn alpha() {}\n");
  writeFixtureFile(root, "crates/vault/src/beta.rs", "pub fn beta() {}\n");
  writeFixtureFile(root, "extension/tests/alpha.test.ts", "// test\n");
  writeFixtureFile(root, "android/app/src/main/java/com/localpass/app/autofill/Filler.kt", "class Filler\n");

  writeFixtureFile(
    root,
    "scripts/verify-all.ps1",
    `$models = @(
    @{ name = "AlphaModel"; deadlock = $false },
    @{ name = "BetaModel"; deadlock = $true }
)
node formal/conformance/runners/android/validate-android-traces.mjs --expected-git-rev $gitRev --expected-build-id $buildId
`
  );

  writeFixtureFile(
    root,
    "formal/conformance/runners/android/expected-traces.json",
    JSON.stringify(
      {
        schemaVersion: "1.0.0",
        runner: "android",
        traces: [
          {
            traceId: "android-alpha-01",
            model: "AlphaModel",
            feature: "FEAT-01",
          },
        ],
      },
      null,
      2
    )
  );

  writeFixtureFile(
    root,
    "android/app/src/test/java/com/localpass/app/conformance/AlphaConformanceTest.kt",
    `package com.localpass.app.conformance
class AlphaConformanceTest {
    fun run() {
        ConformanceTraceBuilder(
            traceId = "android-alpha-01",
            model = "AlphaModel",
            feature = "FEAT-01"
        ).writeToDisk()
    }
}
`
  );

  writeFixtureFile(
    root,
    ".github/workflows/ci.yml",
    `jobs:
  guardrails:
    runs-on: ubuntu-latest
    steps:
      - run: node scripts/guardrails.mjs

  formal-tla:
    runs-on: ubuntu-latest
    steps:
      - name: Run TLC
        run: |
          for model in AlphaModel; do
            java -cp ../tla2tools.jar tlc2.TLC -config "$model.cfg" "$model.tla"
          done
          for model in BetaModel; do
            java -cp ../tla2tools.jar tlc2.TLC -deadlock -config "$model.cfg" "$model.tla"
          done

  formal-conformance:
    runs-on: ubuntu-latest
    steps:
      - run: node formal/conformance/self-test.mjs
      - run: |
          node formal/conformance/runners/android/validate-android-traces.mjs \\
            --expected-git-rev "\${GIT_REV}" \\
            --expected-build-id "\${BUILD_ID}"
`
  );

  writeFixtureFile(
    root,
    "docs/FEATURE_MAP.md",
    `# Feature Map

Specs live in \`formal/*.tla\` and \`formal/*.cfg\`.

| Feature ID | Feature | Primary Code Paths | TLA+ Module & Actions | Checked Safety / Liveness Properties | Implementation & Conformance Tests | Guardrail Rules |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **FEAT-01** | Alpha | [alpha.rs](../crates/localpass-core/src/alpha.rs), \`android/app/src/main/java/com/localpass/app/autofill/\` | [AlphaModel.tla](../formal/AlphaModel.tla) (\`Start\`, \`Approve\`) | \`AlphaModel.cfg\`: \`TypeOK\`, \`SafeRelease\`, \`Terminates\` | \`alpha.test.ts\` | \`LP-SPEC-001\`, \`LP-DOC-001\` |
| **FEAT-02** | Beta | \`crates/vault/src/beta.rs\` | [BetaModel.tla](../formal/BetaModel.tla) (\`Commit\`) | \`BetaModel.cfg\`: \`TypeOK\`, \`NoLeak\` | \`crates/vault/src/beta.rs\` | \`LP-ARCH-001\`, \`LP-DOC-002\` |
`
  );

  writeFixtureFile(
    root,
    "docs/verification/tla-coverage-report.md",
    `# TLA+ Coverage Report

| # | Model | Result |
| :--- | :--- | :--- |
| 1 | [AlphaModel.tla](../../formal/AlphaModel.tla) | PASS |
| 2 | [BetaModel.tla](../../formal/BetaModel.tla) | PASS |

| Feature ID | Security Requirement | TLA+ Model(s) |
| :--- | :--- | :--- |
| **FEAT-01** | Security Requirement | \`AlphaModel\` |
| **FEAT-02** | Beta | \`BetaModel\` |
`
  );

  writeFixtureFile(root, ".github/workflows/security-pentest.yml", "name: Security Pentest\n");
  writeFixtureFile(root, "crates/e2e-tests/tests/pentest_protocol_crypto.rs", "// pentest\n");
  writeFixtureFile(root, "extension/tests/pentest-dom-extension.test.ts", "// pentest\n");
  writeFixtureFile(root, "android/app/src/test/java/com/localpass/app/security/AndroidSecurityPentestTest.kt", "// pentest\n");
  writeFixtureFile(root, "crates/pc-helper/tests/pentest_ipc_installer.rs", "// pentest\n");
  writeFixtureFile(root, "scripts/pentest-installer.test.mjs", "// pentest\n");

  writeFixtureFile(
    root,
    "docs/security/THREAT_MODEL.md",
    `# Threat Model

See [alpha.rs](../../crates/localpass-core/src/alpha.rs) and \`crates/vault/src/beta.rs:1-2\`.
Tokens like \`0x01/0x02/0x03\` and \`StrongBox/TEE\` are allowed.
Model: \`AlphaModel.tla\`, \`BetaModel.cfg\`, rule \`LP-DOC-001\`.

\`\`\`mermaid
flowchart LR
  A["Not/A/Repo/Path"] --> B["\`crates/does/not/exist.rs\`"]
\`\`\`

Pentest:
- \`.github/workflows/security-pentest.yml\`
- \`crates/e2e-tests/tests/pentest_protocol_crypto.rs\`
- \`extension/tests/pentest-dom-extension.test.ts\`
- \`android/app/src/test/java/com/localpass/app/security/AndroidSecurityPentestTest.kt\`
- \`crates/pc-helper/tests/pentest_ipc_installer.rs\`
- \`scripts/pentest-installer.test.mjs\`
`
  );

  writeFixtureFile(
    root,
    "formal/conformance/adapters/index.mjs",
    `const ADAPTERS = new Map([
  ["AlphaModel", { model: "AlphaModel" }],
  ["BetaModel", { model: "BetaModel" }],
]);
export function listSupportedModels() { return Array.from(ADAPTERS.keys()); }
`
  );
}

export function writeValidDependabot(root) {
  writeFixtureFile(
    root,
    ".github/dependabot.yml",
    `version: 2
updates:
  - package-ecosystem: "cargo"
    directory: "/"
    schedule:
      interval: "weekly"
  - package-ecosystem: "npm"
    directory: "/extension"
    schedule:
      interval: "weekly"
  - package-ecosystem: "gradle"
    directory: "/android"
    schedule:
      interval: "weekly"
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
`
  );
}
