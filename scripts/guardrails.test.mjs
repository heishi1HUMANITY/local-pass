import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  checkAndroidInvariants,
  checkAntiSlopRules,
  checkConformanceHygiene,
  checkCsprngAndTestRngGuardrails,
  checkExtensionGuardrails,
  checkExtensionSenderAuth,
  checkRustCrateBoundaries,
  checkSupplyChainGuardrails,
  checkDocAndModelIntegrity,
  checkEnglishOnlyDocs,
  checkInstallerGuardrails,
  checkSpecSync,
  parseManifestActivities,
  stripRustComments,
} from "./guardrails.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function writeFixtureFile(root, relPath, content) {
  const fullPath = path.join(root, ...relPath.split("/"));
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, content, "utf8");
}

function withTempFixture(setupFn, testFn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "localpass-guardrails-"));
  try {
    setupFn(tmpDir);
    return testFn(tmpDir);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function createValidAndroidFixture(root) {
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

function createValidSpecFixture(root) {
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

test("LP-SEC-002 passes on a valid complete Android fixture", () => {
  withTempFixture(createValidAndroidFixture, (root) => {
    const violations = checkAndroidInvariants(root);
    assert.deepEqual(violations, []);
  });
});

test("LP-SEC-002 manifest parser ignores XML comments and checks exported + excludeFromRecents", () => {
  const xml = `
    <manifest>
      <application>
        <!-- <activity android:name=".CommentedOut" android:exported="true" /> -->
        <activity
            android:name=".MainActivity"
            android:exported="true" />
        <activity
            android:name=".autofill.BrowserSaveReviewActivity"
            android:exported="false"
            android:excludeFromRecents="true" />
      </application>
    </manifest>
  `;
  const activities = parseManifestActivities(xml);
  assert.equal(activities.length, 2);
  assert.equal(activities[0].name, ".MainActivity");
  assert.equal(activities[1].name, ".autofill.BrowserSaveReviewActivity");
  assert.equal(activities[1].exported, "false");
  assert.equal(activities[1].excludeFromRecents, "true");
});

test("LP-SEC-002 rejects exported non-main activity in AndroidManifest.xml", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      const manifestPath = path.join(root, "android/app/src/main/AndroidManifest.xml");
      const xml = fs.readFileSync(manifestPath, "utf8").replace(
        'android:name=".autofill.BrowserSaveReviewActivity"\n        android:exported="false"',
        'android:name=".autofill.BrowserSaveReviewActivity"\n        android:exported="true"'
      );
      fs.writeFileSync(manifestPath, xml, "utf8");
    },
    (root) => {
      const violations = checkAndroidInvariants(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-SEC-002" && /BrowserSaveReviewActivity.*exported="false"/.test(v.message)),
        `Expected exported=false violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-SEC-002 rejects non-main activity missing excludeFromRecents=true", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      const manifestPath = path.join(root, "android/app/src/main/AndroidManifest.xml");
      const xml = fs.readFileSync(manifestPath, "utf8").replace(
        'android:name=".autofill.NativeFillActivity"\n        android:exported="false"\n        android:excludeFromRecents="true"',
        'android:name=".autofill.NativeFillActivity"\n        android:exported="false"'
      );
      fs.writeFileSync(manifestPath, xml, "utf8");
    },
    (root) => {
      const violations = checkAndroidInvariants(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-SEC-002" && /NativeFillActivity.*excludeFromRecents="true"/.test(v.message)),
        `Expected excludeFromRecents violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-SEC-002 rejects exported activity-alias in AndroidManifest.xml", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      const manifestPath = path.join(root, "android/app/src/main/AndroidManifest.xml");
      const xml = fs.readFileSync(manifestPath, "utf8").replace(
        "</application>",
        '<activity-alias android:name=".SneakyAlias" android:exported="true" /></application>'
      );
      fs.writeFileSync(manifestPath, xml, "utf8");
    },
    (root) => {
      const violations = checkAndroidInvariants(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-SEC-002" && /SneakyAlias.*exported="false"/.test(v.message)),
        `Expected activity-alias violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-SEC-002 rejects missing sensitive activity from inventory (BrowserSaveReviewActivity.kt)", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      fs.unlinkSync(
        path.join(root, "android/app/src/main/java/com/localpass/app/autofill/BrowserSaveReviewActivity.kt")
      );
    },
    (root) => {
      const violations = checkAndroidInvariants(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-SEC-002" && /BrowserSaveReviewActivity\.kt.*missing/.test(v.message)),
        `Expected missing BrowserSaveReviewActivity violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-SEC-002 rejects sensitive activity missing SensitiveWindow, surfaceCoordinator, or CryptoObject", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/autofill/BrowserSaveReviewActivity.kt",
        `package com.localpass.app.autofill
import com.localpass.app.security.SensitiveWindow
import com.localpass.app.security.SensitiveSurfaceCoordinator
class BrowserSaveReviewActivity {
    fun onCreate() {
        prompt.authenticate(info)
    }
}
`
      );
    },
    (root) => {
      const violations = checkAndroidInvariants(root);
      assert.ok(violations.some((v) => /BrowserSaveReviewActivity\.kt.*SensitiveWindow/.test(v.message)));
      assert.ok(violations.some((v) => /BrowserSaveReviewActivity\.kt.*SensitiveSurfaceCoordinator/.test(v.message)));
      assert.ok(violations.some((v) => /BrowserSaveReviewActivity\.kt.*BiometricPrompt\.CryptoObject/.test(v.message)));
    }
  );
});

test("LP-SEC-002 accepts inline window protection and respects authenticates=false for CryptoObject", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/autofill/DisplayOnlyActivity.kt",
        `package com.localpass.app.autofill
class DisplayOnlyActivity {
    fun onCreate() {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        val mask = MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        runtime.surfaceCoordinator.tryAcquire(Kind.SAVE_REVIEW)
    }
}
`
      );
    },
    (root) => {
      const violations = checkAndroidInvariants(root, [], {
        sensitiveActivities: [
          { relPath: "autofill/DisplayOnlyActivity.kt", authenticates: false },
        ],
      });
      assert.deepEqual(violations, []);
    }
  );
});

test("LP-SEC-002 rejects SensitiveWindow.kt missing any required overlay/touch flag", () => {
  for (const [removed, pattern] of [
    ["FLAG_SECURE", /FLAG_SECURE/],
    ["setHideOverlayWindows(true)", /setHideOverlayWindows\(true\)/],
    ["FLAG_WINDOW_IS_OBSCURED", /FLAG_WINDOW_IS_OBSCURED/],
    ["FLAG_WINDOW_IS_PARTIALLY_OBSCURED", /FLAG_WINDOW_IS_PARTIALLY_OBSCURED/],
  ]) {
    withTempFixture(
      (root) => {
        createValidAndroidFixture(root);
        const swPath = path.join(root, "android/app/src/main/java/com/localpass/app/security/SensitiveWindow.kt");
        const content = fs.readFileSync(swPath, "utf8").replace(removed, "REMOVED_TOKEN");
        fs.writeFileSync(swPath, content, "utf8");
      },
      (root) => {
        const violations = checkAndroidInvariants(root);
        assert.ok(
          violations.some((v) => v.ruleId === "LP-SEC-002" && /SensitiveWindow\.kt/.test(v.message) && pattern.test(v.message)),
          `Expected SensitiveWindow violation for missing ${removed}, got: ${JSON.stringify(violations)}`
        );
      }
    );
  }
});

test("LP-SEC-002 rejects MainActivity.kt reading external intent data or extras", () => {
  const badSnippets = [
    "val uri = intent.data",
    "val uri = intent?.dataString",
    "val extras = intent?.extras",
    'val token = intent.getStringExtra("token")',
    "val raw = getIntent()",
    "override fun onNewIntent(incoming: Intent) { val u = incoming.data }",
  ];
  for (const snippet of badSnippets) {
    withTempFixture(
      (root) => {
        createValidAndroidFixture(root);
        const mainPath = path.join(root, "android/app/src/main/java/com/localpass/app/MainActivity.kt");
        const content = fs.readFileSync(mainPath, "utf8").replace("    }\n}", `        ${snippet}\n    }\n}`);
        fs.writeFileSync(mainPath, content, "utf8");
      },
      (root) => {
        const violations = checkAndroidInvariants(root);
        assert.ok(
          violations.some((v) => v.ruleId === "LP-SEC-002" && /MainActivity\.kt.*intent/i.test(v.message)),
          `Expected MainActivity external intent violation for '${snippet}', got: ${JSON.stringify(violations)}`
        );
      }
    );
  }
});

test("LP-SEC-002 rejects SharedPreferences in PairingStore.kt and save/ directory", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      const pairingPath = path.join(root, "android/app/src/main/java/com/localpass/app/vault/PairingStore.kt");
      fs.appendFileSync(pairingPath, '\nval prefs = context.getSharedPreferences("save", 0)\n', "utf8");
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/save/BrowserSaveCoordinator.kt",
        `package com.localpass.app.save
import android.content.SharedPreferences
class BrowserSaveCoordinator(private val prefs: SharedPreferences)
`
      );
    },
    (root) => {
      const violations = checkAndroidInvariants(root);
      assert.ok(violations.some((v) => v.rel.endsWith("PairingStore.kt") && /SharedPreferences/.test(v.message)));
      assert.ok(violations.some((v) => v.rel.endsWith("BrowserSaveCoordinator.kt") && /SharedPreferences/.test(v.message)));
    }
  );
});

test("LP-SEC-002 ignores comments mentioning SharedPreferences in PairingStore.kt and save/", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      const savePath = path.join(root, "android/app/src/main/java/com/localpass/app/save/RemoteSaveCoordinator.kt");
      fs.appendFileSync(savePath, "\n// Never stores policy in SharedPreferences.\n", "utf8");
    },
    (root) => {
      const violations = checkAndroidInvariants(root);
      assert.deepEqual(violations, []);
    }
  );
});

test("LP-SPEC-001 passes on valid fixture (accepting 120_000 and 120000 in code)", () => {
  withTempFixture(createValidSpecFixture, (root) => {
    assert.deepEqual(checkSpecSync(root), []);
    const saveRs = path.join(root, "crates/localpass-core/src/save.rs");
    fs.writeFileSync(saveRs, fs.readFileSync(saveRs, "utf8").replace("120_000", "120000"), "utf8");
    assert.deepEqual(checkSpecSync(root), []);
  });
});

test("LP-SPEC-001 rejects missing save constants across spec and Rust, and missing UniFFI binding on Android", () => {
  const cases = [
    { file: "spec/protocol.md", token: "0x03", expected: "0x03" },
    { file: "crates/localpass-core/src/save.rs", token: "localpass-v1-save", expected: "localpass-v1-save" },
    { file: "crates/localpass-core/src/save.rs", token: "512", expected: "512" },
    { file: "crates/localpass-core/src/save.rs", token: "1024", expected: "1024" },
    { file: "crates/localpass-core/src/save.rs", token: "120_000", expected: "120000" },
    { file: "spec/protocol.md", token: "save_quote_req", expected: "save_quote_req" },
    { file: "crates/localpass-core/src/save.rs", token: "save_quote_res", expected: "save_quote_res" },
    { file: "crates/localpass-core/src/save.rs", token: "save_req", expected: "save_req" },
    { file: "crates/localpass-core/src/save.rs", token: "save_res", expected: "save_res" },
    { file: "spec/protocol.md", token: "save_status_req", expected: "save_status_req" },
    { file: "crates/localpass-core/src/save.rs", token: "save_status_res", expected: "save_status_res" },
    { file: "crates/localpass-core/src/save.rs", token: "save_cancel_req", expected: "save_cancel_req" },
    { file: "crates/localpass-core/src/save.rs", token: "save_cancel_res", expected: "save_cancel_res" },
    { file: "extension/src/shared/generated/native-protocol.ts", token: "received_at_ms", expected: "received_at_ms" },
  ];

  for (const { file, token, expected } of cases) {
    withTempFixture(
      (root) => {
        createValidSpecFixture(root);
        const full = path.join(root, ...file.split("/"));
        fs.writeFileSync(full, fs.readFileSync(full, "utf8").replace(token, "REMOVED"), "utf8");
      },
      (root) => {
        const violations = checkSpecSync(root);
        assert.ok(
          violations.some((v) => v.ruleId === "LP-SPEC-001" && v.message.includes(`'${expected}'`)),
          `Expected LP-SPEC-001 violation for missing '${expected}' in ${file}, got: ${JSON.stringify(violations)}`
        );
      }
    );
  }
});

test("LP-SPEC-001 does not let substring identifiers or #[cfg(test)] satisfy save constants", () => {
  withTempFixture(
    (root) => {
      createValidSpecFixture(root);
      const saveRs = path.join(root, "crates/localpass-core/src/save.rs");
      const updated = fs
        .readFileSync(saveRs, "utf8")
        .replace('"save_res"', '"new_save_responder"')
        .replace("pub const MAX_SAVE_USERNAME_BYTES: usize = 512;", "")
        + "\n#[cfg(test)]\nmod tests {\n    const X: usize = 512;\n}\n";
      fs.writeFileSync(saveRs, updated, "utf8");
    },
    (root) => {
      const violations = checkSpecSync(root);
      assert.ok(violations.some((v) => v.message.includes("'save_res'")));
      assert.ok(violations.some((v) => v.message.includes("'512'")));
    }
  );
});

test("LP-SPEC-001 passes on the real repository", () => {
  const violations = checkSpecSync(REPO_ROOT);
  assert.deepEqual(violations, []);
});

test("LP-SEC-004 accepts valid synthetic conformance fixture, scenario, and runner", () => {
  withTempFixture(
    (root) => {
      const validTrace = {
        schemaVersion: "1.0.0",
        traceId: "valid-001",
        model: "LocalPassProtocol",
        feature: "core-protocol",
        events: [
          {
            step: 0,
            action: "SendFillRequest",
            decision: "allow",
            logicalTime: 1,
            ids: { peerId: "pc1", reqId: "1", originId: "origin-bank", targetId: "origin-bank" },
          },
        ],
      };
      writeFixtureFile(root, "formal/conformance/fixtures/valid-001.json", JSON.stringify(validTrace));
      writeFixtureFile(
        root,
        "formal/conformance/fixtures/neg-hygiene-leak.json",
        JSON.stringify({
          ...validTrace,
          traceId: "neg-hygiene-leak",
          metadata: { expectedPhase: "hygiene" },
          events: [{ ...validTrace.events[0], params: { password: "LPBK-AAAA-BBBB-CCCC-DDDD" } }],
        })
      );
      writeFixtureFile(
        root,
        "formal/conformance/scenarios/LocalPassProtocol.scenarios.json",
        JSON.stringify({ model: "LocalPassProtocol", scenarios: [{ scenarioId: "s1", trace: validTrace }] })
      );
      writeFixtureFile(
        root,
        "formal/conformance/runners/rust/run-scenarios.mjs",
        'const origin = "https://bank.example/login";\n'
      );
    },
    (root) => {
      assert.deepEqual(checkConformanceHygiene(root), []);
    }
  );
});

test("LP-SEC-004 rejects forbidden secret keys, non-synthetic URLs, and secrets in runners", () => {
  withTempFixture(
    (root) => {
      const badTrace = {
        schemaVersion: "1.0.0",
        traceId: "bad-001",
        model: "LocalPassProtocol",
        feature: "core-protocol",
        events: [
          {
            step: 0,
            action: "SendFillRequest",
            decision: "allow",
            logicalTime: 1,
            ids: { peerId: "pc1", reqId: "1" },
            params: { password: "x" },
          },
        ],
      };
      writeFixtureFile(root, "formal/conformance/fixtures/valid-bad.json", JSON.stringify(badTrace));
      writeFixtureFile(
        root,
        "formal/conformance/scenarios/LocalPassProtocol.scenarios.json",
        JSON.stringify({
          model: "LocalPassProtocol",
          scenarios: [
            {
              scenarioId: "s1",
              trace: {
                ...badTrace,
                events: [{ ...badTrace.events[0], params: { note: "https://accounts.google.com/login" } }],
              },
            },
          ],
        })
      );
      writeFixtureFile(
        root,
        "formal/conformance/runners/rust/run-scenarios.mjs",
        'const k = "LPBK-ABCD-EFGH-IJKL-MNOP";\nconst u = "https://real-bank.com";\n'
      );
    },
    (root) => {
      const violations = checkConformanceHygiene(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-004" && v.rel.endsWith("valid-bad.json")));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-004" && v.rel.endsWith("LocalPassProtocol.scenarios.json")));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-004" && v.rel.endsWith("run-scenarios.mjs") && /LPBK/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-004" && v.rel.endsWith("run-scenarios.mjs") && /real-bank\.com/.test(v.message)));
    }
  );
});

test("LP-SEC-004 passes on the real repository", () => {
  const violations = checkConformanceHygiene(REPO_ROOT);
  assert.deepEqual(violations, []);
});

function createValidDocModelFixture(root) {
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
Init == TRUE
Commit == TRUE
TypeOK == TRUE
NoLeak == TRUE
====
`
  );
  writeFixtureFile(
    root,
    "formal/BetaModel.cfg",
    `SPECIFICATION Spec
INVARIANTS
    TypeOK
    NoLeak
`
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
}

test("LP-DOC-001 passes on a valid synchronized doc/model fixture", () => {
  withTempFixture(createValidDocModelFixture, (root) => {
    assert.deepEqual(checkDocAndModelIntegrity(root), []);
  });
});

test("LP-DOC-001 rejects missing .cfg for a .tla model and orphan .cfg without .tla", () => {
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      fs.unlinkSync(path.join(root, "formal", "BetaModel.cfg"));
      writeFixtureFile(root, "formal/OrphanModel.cfg", "SPECIFICATION Spec\n");
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /BetaModel\.tla.*missing its matching config/.test(v.message)),
        `Expected missing .cfg violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /Orphan TLC config 'formal\/OrphanModel\.cfg'/.test(v.message)),
        `Expected orphan .cfg violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-DOC-001 detects missing and stale models across verify-all.ps1, ci.yml, FEATURE_MAP.md, and tla-coverage-report.md", () => {
  const cases = [
    {
      name: "verify-all.ps1 missing BetaModel and stale GhostModel",
      mutate: (root) => {
        const p = path.join(root, "scripts/verify-all.ps1");
        fs.writeFileSync(p, fs.readFileSync(p, "utf8").replace("BetaModel", "GhostModel"), "utf8");
      },
      file: "scripts/verify-all.ps1",
    },
    {
      name: "ci.yml missing BetaModel and stale GhostModel",
      mutate: (root) => {
        const p = path.join(root, ".github/workflows/ci.yml");
        fs.writeFileSync(p, fs.readFileSync(p, "utf8").replace("BetaModel", "GhostModel"), "utf8");
      },
      file: ".github/workflows/ci.yml",
    },
    {
      name: "FEATURE_MAP.md missing BetaModel and stale GhostModel",
      mutate: (root) => {
        const p = path.join(root, "docs/FEATURE_MAP.md");
        fs.writeFileSync(p, fs.readFileSync(p, "utf8").replaceAll("BetaModel", "GhostModel"), "utf8");
      },
      file: "docs/FEATURE_MAP.md",
    },
    {
      name: "tla-coverage-report.md missing BetaModel and stale GhostModel",
      mutate: (root) => {
        const p = path.join(root, "docs/verification/tla-coverage-report.md");
        fs.writeFileSync(p, fs.readFileSync(p, "utf8").replaceAll("BetaModel", "GhostModel"), "utf8");
      },
      file: "docs/verification/tla-coverage-report.md",
    },
  ];

  for (const tc of cases) {
    withTempFixture(
      (root) => {
        createValidDocModelFixture(root);
        tc.mutate(root);
      },
      (root) => {
        const violations = checkDocAndModelIntegrity(root);
        assert.ok(
          violations.some((v) => v.ruleId === "LP-DOC-001" && v.rel === tc.file && /'BetaModel'.*missing/.test(v.message)),
          `[${tc.name}] expected missing BetaModel violation, got: ${JSON.stringify(violations)}`
        );
        assert.ok(
          violations.some((v) => v.ruleId === "LP-DOC-001" && v.rel === tc.file && /Stale.*'GhostModel'/.test(v.message)),
          `[${tc.name}] expected stale GhostModel violation, got: ${JSON.stringify(violations)}`
        );
      }
    );
  }
});

test("LP-DOC-001 detects broken markdown links, broken backticked paths, and unknown LP-* rule IDs in FEATURE_MAP.md", () => {
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      const fmPath = path.join(root, "docs/FEATURE_MAP.md");
      const broken = fs
        .readFileSync(fmPath, "utf8")
        .replace("[alpha.rs](../crates/localpass-core/src/alpha.rs)", "[missing.rs](../crates/localpass-core/src/missing.rs)")
        .replace("`crates/vault/src/beta.rs`", "`crates/vault/src/gone.rs`")
        .replace("`alpha.test.ts`", "`missing.test.ts`")
        .replace("`LP-SPEC-001`", "`LP-FAKE-999`");
      fs.writeFileSync(fmPath, broken, "utf8");
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /Broken relative markdown link.*missing\.rs/.test(v.message)),
        `Expected broken markdown link violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /crates\/vault\/src\/gone\.rs/.test(v.message)),
        `Expected broken backticked repo path violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /missing\.test\.ts/.test(v.message)),
        `Expected broken backticked file violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /Unknown guardrail rule ID 'LP-FAKE-999'/.test(v.message)),
        `Expected unknown rule ID violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-DOC-001 detects missing or commented-out TLA+ actions and .cfg properties in FEATURE_MAP.md", () => {
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      const fmPath = path.join(root, "docs/FEATURE_MAP.md");
      const broken = fs
        .readFileSync(fmPath, "utf8")
        .replace("(`Start`, `Approve`)", "(`Start`, `CommentedOp`, `NonExistentAction`)")
        .replace("`TypeOK`, `SafeRelease`, `Terminates`", "`TypeOK`, `CommentedInv`, `MissingProp`");
      fs.writeFileSync(fmPath, broken, "utf8");
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /'CommentedOp'.*AlphaModel\.tla/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /'NonExistentAction'.*AlphaModel\.tla/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /'CommentedInv'.*AlphaModel\.cfg/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /'MissingProp'.*AlphaModel\.cfg/.test(v.message)));
    }
  );
});

test("LP-DOC-001 passes on the real repository", () => {
  const violations = checkDocAndModelIntegrity(REPO_ROOT);
  assert.deepEqual(violations, []);
});

test("LP-DOC-001 validates docs/security/THREAT_MODEL.md links, repo paths, rule IDs, TLA+ models/operators, and pentest references", () => {
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      const tmPath = path.join(root, "docs/security/THREAT_MODEL.md");
      fs.writeFileSync(
        tmPath,
        `${fs.readFileSync(tmPath, "utf8")}\n[missing](../../crates/gone.rs)\n\`crates/missing.rs:10\`\n\`LP-FAKE-999\`\n\`GhostModel.tla\`\n\`AlphaModel.tla\` (\`NonExistentOp\`)\n`
      );
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /Broken relative markdown link.*gone\.rs/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /crates\/missing\.rs:10.*does not exist/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /Unknown guardrail rule ID 'LP-FAKE-999'/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /GhostModel\.tla.*does not exist/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /'NonExistentOp'.*AlphaModel\.tla/.test(v.message)));
    }
  );
});

test("LP-DOC-001 detects missing THREAT_MODEL.md, missing pentest artifacts, and unreferenced pentest artifacts", () => {
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      fs.unlinkSync(path.join(root, "docs/security/THREAT_MODEL.md"));
      fs.unlinkSync(path.join(root, "scripts/pentest-installer.test.mjs"));
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /Missing docs\/security\/THREAT_MODEL\.md/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-DOC-001" && /Missing continuous pentest artifact 'scripts\/pentest-installer\.test\.mjs'/.test(v.message)));
    }
  );

  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      const tmPath = path.join(root, "docs/security/THREAT_MODEL.md");
      const updated = fs.readFileSync(tmPath, "utf8").replace(/^.*pentest-installer\.test\.mjs.*\r?\n?/gm, "");
      fs.writeFileSync(tmPath, updated, "utf8");
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /does not reference continuous pentest artifact 'scripts\/pentest-installer\.test\.mjs'/.test(v.message))
      );
    }
  );
});

test("LP-DOC-002 allows English docs, root README.ja.md, and README.md language switcher link", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "README.md",
        "# LocalPass\n\nEnglish | [日本語](README.ja.md)\n\nZero-cloud credential vault.\n"
      );
      writeFixtureFile(
        root,
        "README.ja.md",
        "# LocalPass\n\nローカル環境で動作するパスワード管理システムです。ｶﾀｶﾅも許可されます。\n"
      );
      writeFixtureFile(root, "docs/GUIDE.md", "# Guide\n\nStrictly English — with standard typography ±30s.\n");
      writeFixtureFile(root, ".github/PULL_REQUEST_TEMPLATE.md", "## Checklist\n- [ ] Guardrails passed\n");
      writeFixtureFile(root, "spec/protocol.md", "# Protocol\n\nWire constants and framing.\n");
      // Ignored build/dependency directories should not be scanned.
      writeFixtureFile(root, "node_modules/pkg/README.md", "# 日本語のドキュメント\n");
      writeFixtureFile(root, "target/doc/notes.md", "# ビルド生成物\n");
    },
    (root) => {
      assert.deepEqual(checkEnglishOnlyDocs(root), []);
    }
  );
});

test("LP-DOC-002 rejects Japanese text across README.md, docs/, .github/, spec/, and nested README.ja.md", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "README.md",
        "# LocalPass\n\nEnglish | [日本語](README.ja.md)\n\nローカル説明文は禁止です。\n"
      );
      writeFixtureFile(root, "docs/DEVELOPMENT_FLOW.md", "# Flow\n\nカタカナのメモ\n");
      writeFixtureFile(root, ".github/PULL_REQUEST_TEMPLATE.md", "## 確認項目\n");
      writeFixtureFile(root, "spec/protocol.md", "# Protocol\n\nHalfwidth ｶﾀｶﾅ and punctuation。\n");
      writeFixtureFile(root, "docs/README.ja.md", "# ローカルパス\n");
    },
    (root) => {
      const violations = checkEnglishOnlyDocs(root);
      for (const expectedRel of [
        "README.md",
        "docs/DEVELOPMENT_FLOW.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        "spec/protocol.md",
        "docs/README.ja.md",
      ]) {
        assert.ok(
          violations.some(
            (v) => v.ruleId === "LP-DOC-002" && v.rel === expectedRel && v.remediation.includes("README.ja.md")
          ),
          `Expected LP-DOC-002 violation for ${expectedRel}, got: ${JSON.stringify(violations)}`
        );
      }
    }
  );
});

test("LP-DOC-002 passes on the real repository", () => {
  const violations = checkEnglishOnlyDocs(REPO_ROOT);
  assert.deepEqual(violations, []);
});

test("LP-SEC-005 rejects Math.random, aliased Math.random, and production test-RNG imports in extension/src", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "extension/src/bad-direct.ts",
        `export function bad() { return Math.random(); }\n`
      );
      writeFixtureFile(
        root,
        "extension/src/bad-bracket.ts",
        `export function bad1() { return Math["random"](); }\nexport function bad2() { return Math['random'](); }\n`
      );
      writeFixtureFile(
        root,
        "extension/src/bad-alias.ts",
        `const { random: rand } = Math;\nexport const x = rand();\n`
      );
      writeFixtureFile(
        root,
        "extension/src/bad-reexport.ts",
        `export { DeterministicRng, withTestRng } from "../tests/test-rng.js";\nimport { setTestRng } from "../src/test/rng.js";\n`
      );
    },
    (root) => {
      const violations = checkCsprngAndTestRngGuardrails(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-005" && v.rel === "extension/src/bad-direct.ts"));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-005" && v.rel === "extension/src/bad-bracket.ts" && v.line === 1));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-005" && v.rel === "extension/src/bad-bracket.ts" && v.line === 2));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-005" && v.rel === "extension/src/bad-alias.ts"));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-005" && v.rel === "extension/src/bad-reexport.ts" && /DeterministicRng|withTestRng|test-rng/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-005" && v.rel === "extension/src/bad-reexport.ts" && /src\/test/.test(v.message)));
    }
  );
});

test("LP-SEC-005 rejects java.util.Random, kotlin.random.Random, aliased/wildcard variants, and test-RNG hooks in android/app/src/main", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadJavaDirect.kt",
        `package com.localpass.app\nimport java.util.Random\nclass BadJavaDirect { val r = Random() }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadJavaAlias.kt",
        `package com.localpass.app\nimport java.util.Random as JRandom\nclass BadJavaAlias { val r = JRandom() }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadJavaWildcard.kt",
        `package com.localpass.app\nimport java.util.*\nclass BadJavaWildcard { val r = Random() }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadJavaQualified.kt",
        `package com.localpass.app\nclass BadJavaQualified { val r = java.util.Random() }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadKotlinDirect.kt",
        `package com.localpass.app\nimport kotlin.random.Random as KRandom\nclass BadKotlinDirect { val r = KRandom(1) }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadKotlinWildcard.kt",
        `package com.localpass.app\nimport kotlin.random.*\nclass BadKotlinWildcard { val x = Random.Default.nextInt() }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadTestHook.kt",
        `package com.localpass.app\nimport com.localpass.app.test.TestRng\nclass BadTestHook { val r = DeterministicRng() }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadSecureRandomSubclass.kt",
        `package com.localpass.app\nimport java.security.SecureRandom\nclass BadSecureRandomSubclass : SecureRandom() {}\nobject AnonRng : SecureRandom()\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadSecureRandomSeed.kt",
        `package com.localpass.app\nimport java.security.SecureRandom\nclass BadSecureRandomSeed {\n  val a = SecureRandom(byteArrayOf(1, 2, 3))\n  fun f() { SecureRandom().setSeed(42L) }\n}\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/BadForTestCall.kt",
        `package com.localpass.app\nclass BadForTestCall {\n  fun a() = PasswordGenerator.generateForTest()\n  fun b() = PasswordGenerator.generateWithByteSourceForTest()\n  fun c() = PasswordGenerator.generateWithRandom()\n}\n`
      );
    },
    (root) => {
      const violations = checkCsprngAndTestRngGuardrails(root);
      for (const file of [
        "BadJavaDirect.kt",
        "BadJavaAlias.kt",
        "BadJavaWildcard.kt",
        "BadJavaQualified.kt",
        "BadKotlinDirect.kt",
        "BadKotlinWildcard.kt",
        "BadTestHook.kt",
        "BadSecureRandomSubclass.kt",
        "BadSecureRandomSeed.kt",
        "BadForTestCall.kt",
      ]) {
        assert.ok(
          violations.some((v) => v.ruleId === "LP-SEC-005" && v.rel.endsWith(file)),
          `Expected LP-SEC-005 violation for ${file}, got: ${JSON.stringify(violations)}`
        );
      }
      assert.equal(
        violations.filter((v) => v.rel.endsWith("BadSecureRandomSubclass.kt")).length,
        2
      );
      assert.equal(
        violations.filter((v) => v.rel.endsWith("BadSecureRandomSeed.kt")).length,
        2
      );
      assert.equal(
        violations.filter((v) => v.rel.endsWith("BadForTestCall.kt")).length,
        3
      );
    }
  );
});

test("LP-SEC-005 allows CSPRNG in production, comments, and test-only RNG fixtures in extension/tests and android/app/src/test", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "extension/src/good-csprng.ts",
        `// Never use Math.random or test-rng here.\n/* Also avoid DeterministicRng */\nexport function good(): Uint8Array { return crypto.getRandomValues(new Uint8Array(16)); }\n`
      );
      writeFixtureFile(
        root,
        "extension/tests/test-rng.ts",
        `export class DeterministicRng {}\nexport function withTestRng() { return Math.random(); }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/GoodSecureRandom.kt",
        `package com.localpass.app\nimport java.security.SecureRandom\nimport java.util.*\n// Never use java.util.Random or kotlin.random.Random or TestRng\nclass GoodSecureRandom { private val rng = SecureRandom() }\n`
      );
      writeFixtureFile(
        root,
        "android/app/src/test/java/com/localpass/app/TestRng.kt",
        `package com.localpass.app\nimport java.util.Random\nimport kotlin.random.Random as KRandom\nclass TestRng { val a = Random(1); val b = KRandom(2) }\n`
      );
    },
    (root) => {
      const violations = checkCsprngAndTestRngGuardrails(root);
      assert.deepEqual(violations, []);
    }
  );
});

test("LP-SEC-005 passes on the real repository", () => {
  const violations = checkCsprngAndTestRngGuardrails(REPO_ROOT);
  assert.deepEqual(violations, []);
});

function writeValidDependabot(root) {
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

test("LP-CI-001 flags unpinned GitHub Actions, unlocked cargo commands, and npm install in verify scripts", () => {
  withTempFixture(
    (root) => {
      writeValidDependabot(root);
      writeFixtureFile(
        root,
        ".github/workflows/bad.yml",
        `jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test --workspace
`
      );
      writeFixtureFile(
        root,
        "scripts/verify-all.ps1",
        `& cargo clippy --workspace --all-targets -- -D warnings
& npm.cmd install
`
      );
    },
    (root) => {
      const violations = checkSupplyChainGuardrails(root);
      assert.equal(violations.length, 5);
      assert.ok(violations.every((v) => v.ruleId === "LP-CI-001"));
    }
  );
});

test("LP-CI-001 allows 40-hex SHA pinned actions, --locked cargo commands, cargo fmt, and npm ci", () => {
  withTempFixture(
    (root) => {
      writeValidDependabot(root);
      writeFixtureFile(
        root,
        ".github/workflows/good.yml",
        `jobs:
  build:
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - uses: ./local-action
      - run: cargo fmt --all -- --check
      - run: cargo test --locked --workspace
`
      );
      writeFixtureFile(
        root,
        "scripts/verify-all.ps1",
        `& cargo fmt --all -- --check
& cargo clippy --locked --workspace --all-targets -- -D warnings
& npm.cmd ci
`
      );
    },
    (root) => {
      const violations = checkSupplyChainGuardrails(root);
      assert.deepEqual(violations, []);
    }
  );
});

test("LP-CI-001 passes on the real repository", () => {
  const violations = checkSupplyChainGuardrails(REPO_ROOT);
  assert.deepEqual(violations, []);
});

test("LP-CI-001 catches workflow npm install, raw gradle, cargo +toolchain, .gitignore Cargo.lock, and runner/installer --locked omissions", () => {
  withTempFixture(
    (root) => {
      writeValidDependabot(root);
      writeFixtureFile(root, ".gitignore", "target/\nCargo.lock\n");
      writeFixtureFile(
        root,
        ".github/workflows/bad2.yml",
        `jobs:
  build:
    steps:
      - run: cargo +stable -q test --workspace
      - run: npm i
      - run: gradle -p android testDebugUnitTest --no-daemon
`
      );
      writeFixtureFile(
        root,
        "scripts/install-native-host.ps1",
        `$CargoArgs = @("build", "-p", "localpass-pc-helper")\n`
      );
      writeFixtureFile(
        root,
        "formal/conformance/runners/rust/run-scenarios.mjs",
        `spawnSync(cargoBin, ["build", "-q", "-p", "localpass-e2e-tests"]);\n`
      );
    },
    (root) => {
      const violations = checkSupplyChainGuardrails(root);
      assert.equal(violations.length, 6);
      assert.ok(violations.every((v) => v.ruleId === "LP-CI-001"));
    }
  );
});

test("LP-ARCH-001 enforces pure-sync localpass-core, mobile-ffi, pc-helper, and vault boundaries", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "crates/localpass-core/Cargo.toml",
        `[package]\nname = "localpass-core"\n[dependencies]\ntokio = "1"\nmdns-sd = "0.11"\n`
      );
      writeFixtureFile(
        root,
        "crates/vault/Cargo.toml",
        `[package]\nname = "localpass-vault"\n[dependencies]\nlocalpass-transport = { path = "../localpass-transport" }\n`
      );
      writeFixtureFile(
        root,
        "crates/localpass-transport/Cargo.toml",
        `[package]\nname = "localpass-transport"\n[dependencies]\nlocalpass-vault = { path = "../vault" }\n`
      );
      writeFixtureFile(
        root,
        "crates/pc-helper/Cargo.toml",
        `[package]\nname = "localpass-pc-helper"\n[dependencies]\nlocalpass-vault = { path = "../vault" }\n`
      );
      writeFixtureFile(
        root,
        "crates/mobile-ffi/Cargo.toml",
        `[package]\nname = "localpass-core-ffi"\n[dependencies]\ntokio = "1"\nlocalpass-transport = { path = "../localpass-transport" }\n`
      );
    },
    (root) => {
      const violations = checkRustCrateBoundaries(root);
      assert.equal(violations.length, 7);
      assert.ok(violations.every((v) => v.ruleId === "LP-ARCH-001"));
    }
  );
});

test("LP-SEC-002 rejects isStrongBoxBacked fallback and BouncyCastle/cbor:0.9 on Android", () => {
  withTempFixture(
    (root) => {
      createValidAndroidFixture(root);
      const kmPath = path.join(root, "android/app/src/main/java/com/localpass/app/crypto/KeystoreManager.kt");
      fs.writeFileSync(
        kmPath,
        fs.readFileSync(kmPath, "utf8").replace(
          "fun isStrongBoxBacked(): Boolean = if (Build.VERSION.SDK_INT >= 31) keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX else false",
          "fun isStrongBoxBacked(): Boolean { return keyInfo.isInsideSecureHardware }"
        ),
        "utf8"
      );
      writeFixtureFile(
        root,
        "android/app/build.gradle.kts",
        `dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.78")
    implementation("co.nstant.in:cbor:0.9")
}
`
      );
      writeFixtureFile(
        root,
        "android/app/src/main/java/com/localpass/app/protocol/LegacyCbor.kt",
        `package com.localpass.app.protocol
import co.nstant.in.cbor.CborDecoder
import org.bouncycastle.jce.provider.BouncyCastleProvider
class LegacyCbor
`
      );
    },
    (root) => {
      const violations = checkAndroidInvariants(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-002" && /isStrongBoxBacked/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-002" && /BouncyCastle/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-SEC-002" && /cbor/.test(v.message)));
    }
  );
});

test("LP-SLOP-001 rejects hand-written unsafe in crates/mobile-ffi/src", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "crates/mobile-ffi/src/lib.rs",
        `pub fn demo() {
    unsafe { core::ptr::null::<u8>().read(); }
}
`
      );
    },
    (root) => {
      const violations = checkAntiSlopRules(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-SLOP-001" && /unsafe/.test(v.message)));
    }
  );
});

test("LP-SPEC-001 rejects missing mobile-ffi crate or missing uniffi.localpass_core_ffi import on Android", () => {
  withTempFixture(
    (root) => {
      createValidSpecFixture(root);
      fs.rmSync(path.join(root, "crates/mobile-ffi/Cargo.toml"));
      const saveWire = path.join(root, "android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt");
      fs.writeFileSync(
        saveWire,
        fs.readFileSync(saveWire, "utf8").replace("uniffi.localpass_core_ffi.decodeSaveCommand", "local.decodeSaveCommand"),
        "utf8"
      );
    },
    (root) => {
      const violations = checkSpecSync(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-SPEC-001" && /crates\/mobile-ffi\/Cargo\.toml/.test(v.message)));
      assert.ok(violations.some((v) => v.ruleId === "LP-SPEC-001" && /uniffi\.localpass_core_ffi/.test(v.message)));
    }
  );
});

test("LP-ARCH-001, LP-ARCH-002, LP-SEC-001, LP-SEC-005, LP-SLOP-001, LP-SPEC-001, and LP-CI-001 enforce Extension WASM and generated-type boundaries", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "crates/extension-wasm/Cargo.toml",
        `[package]\nname = "localpass-wasm"\n[dependencies]\nlocalpass-core = { path = "../localpass-core" }\ntokio = "1"\n`
      );
      writeFixtureFile(
        root,
        "crates/pc-helper/Cargo.toml",
        `[package]\nname = "localpass-pc-helper"\n[dependencies]\nlocalpass-wasm = { path = "../extension-wasm" }\n`
      );
      writeFixtureFile(
        root,
        "crates/extension-wasm/src/lib.rs",
        `use rand::rngs::StdRng;\npub fn bad() { unsafe { core::ptr::null::<u8>().read(); } println!("leak"); }\n`
      );
      writeFixtureFile(
        root,
        "extension/manifest.json",
        JSON.stringify({
          manifest_version: 3,
          permissions: ["nativeMessaging", "activeTab", "tabs"],
          content_security_policy: { extension_pages: "script-src 'self' 'unsafe-eval'" },
          web_accessible_resources: [{ resources: ["wasm/localpass_wasm_bg.wasm"], matches: ["<all_urls>"] }],
        })
      );
      writeFixtureFile(
        root,
        "extension/src/content-bad.ts",
        `import { extractCanonicalOrigin } from "./shared/origin.js";\nconsole.log(extractCanonicalOrigin);\n`
      );
      writeFixtureFile(
        root,
        "scripts/build-extension-wasm.mjs",
        `runCargo(["build", "--release", "-p", "localpass-wasm"]);\n`
      );
    },
    (root) => {
      const arch = checkRustCrateBoundaries(root);
      assert.ok(arch.some((v) => v.ruleId === "LP-ARCH-001" && /localpass-wasm.*tokio/.test(v.message)));
      assert.ok(arch.some((v) => v.ruleId === "LP-ARCH-001" && /localpass-pc-helper.*localpass-wasm/.test(v.message)));

      const ext = checkExtensionGuardrails(root);
      assert.ok(ext.some((v) => v.ruleId === "LP-SEC-001" && /content_security_policy\.extension_pages/.test(v.message)));
      assert.ok(ext.some((v) => v.ruleId === "LP-SEC-001" && /Unsafe directive/.test(v.message)));
      assert.ok(ext.some((v) => v.ruleId === "LP-SEC-001" && /web_accessible_resources/.test(v.message)));
      assert.ok(ext.some((v) => v.ruleId === "LP-ARCH-002" && /WASM or core origin\/password-generator/.test(v.message)));

      const rng = checkCsprngAndTestRngGuardrails(root);
      assert.ok(rng.some((v) => v.ruleId === "LP-SEC-005" && /Non-CSPRNG/.test(v.message)));

      const slop = checkAntiSlopRules(root);
      assert.ok(slop.some((v) => v.ruleId === "LP-SLOP-001" && /unsafe/.test(v.message)));
      assert.ok(slop.some((v) => v.ruleId === "LP-SLOP-001" && /println!/.test(v.message)));

      const ci = checkSupplyChainGuardrails(root);
      assert.ok(ci.some((v) => v.ruleId === "LP-CI-001" && /build-extension-wasm\.mjs/.test(v.message)));
    }
  );
});

test("LP-ARCH-001 enforces transport NoiseSession, typed library errors, and no CLI secret argv flags", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "crates/pc-helper/src/fill.rs",
        `use anyhow::Result;\npub fn connect() { let _ = NoiseHandshake::new_session_initiator; }\n`
      );
      writeFixtureFile(
        root,
        "crates/localpass-transport/src/session.rs",
        `use anyhow::Result;\npub fn open() -> Result<()> { Ok(()) }\n`
      );
      writeFixtureFile(
        root,
        "crates/phone-sim/src/main.rs",
        `enum VaultCommands { Add { secret: String, with_totp: bool } }\n`
      );
    },
    (root) => {
      const arch = checkRustCrateBoundaries(root);
      assert.ok(arch.some((v) => v.ruleId === "LP-ARCH-001" && /NoiseSession\/EndpointResolver/.test(v.message)));
      assert.ok(arch.some((v) => v.ruleId === "LP-ARCH-001" && /pc-helper library modules/.test(v.message)));
      assert.ok(arch.some((v) => v.ruleId === "LP-ARCH-001" && /localpass-transport library modules/.test(v.message)));
      assert.ok(arch.some((v) => v.ruleId === "LP-ARCH-001" && /string-valued secret/.test(v.message)));
    }
  );

  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "crates/phone-sim/src/main.rs",
        `enum VaultCommands { Add { with_totp: bool } }\nenum BackupCommands { Export { with_passphrase: bool } }\n`
      );
    },
    (root) => {
      const arch = checkRustCrateBoundaries(root);
      assert.equal(arch.length, 0);
    }
  );

  // Compound, wrapped, multiline, and pc-helper CLI secret argv bypasses + aliased/multiline NoiseHandshake.
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "crates/phone-sim/src/pair.rs",
        `use localpass_core::NoiseHandshake as Hs;\npub fn x() { let _ = localpass_core::NoiseHandshake\n::new_session_initiator; }\n`
      );
      writeFixtureFile(
        root,
        "crates/phone-sim/src/main.rs",
        `enum VaultCommands {
          Add {
            totp_secret: Option<String>,
            new_password: String,
            backup_passphrase: Option<String>,
            password: Zeroizing<String>,
            recoveryKey: ::std::string::String,
            secret_os: Option<OsString>,
            multiline_totp:
              Option<
                zeroize::Zeroizing<String>
              >,
            dek: Box<str>,
          }
        }
        /*
        #[cfg(test)]
        mod fake {
        */
        struct Extra { qr_json: String }
        fn dummy() {}\n`
      );
      writeFixtureFile(
        root,
        "crates/pc-helper/src/main.rs",
        `struct Cli { secret_token: String }\n`
      );
    },
    (root) => {
      const arch = checkRustCrateBoundaries(root);
      const noiseHits = arch.filter((v) => v.ruleId === "LP-ARCH-001" && /NoiseSession\/EndpointResolver/.test(v.message));
      assert.equal(noiseHits.length, 2, `Expected 2 NoiseHandshake hits, got: ${JSON.stringify(arch)}`);
      const cliHits = arch.filter((v) => v.ruleId === "LP-ARCH-001" && /string-valued secret/.test(v.message));
      assert.equal(cliHits.length, 10, `Expected 10 CLI secret hits (9 phone-sim + 1 pc-helper), got: ${JSON.stringify(cliHits)}`);
    }
  );

  // Positive fixtures: boolean flags, typed local let bindings, struct-literal expressions, comments, and #[cfg(test)].
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "crates/phone-sim/src/approval_ui.rs",
        `pub fn escape(s: &str) -> String {
          // NoiseHandshake in line comment
          /* /* nested NoiseHandshake comment */ */
          let _r = r#"/* not a comment */"#; // NoiseHandshake in trailing comment
          let _id = r#type_helper(s);
          s.replace('"', "&quot;").replace('\\'', "&#x27;")
        }
        fn life<'a, 'b>(_x: &'a str, _y: &'b str) {}
        fn r#type_helper(_s: &str) {}
        #[cfg(test)]
        mod tests {
          use localpass_core::NoiseHandshake;
        }\n`
      );
      writeFixtureFile(
        root,
        "crates/phone-sim/src/main.rs",
        `enum VaultCommands { Add { with_totp: bool } }
        enum BackupCommands { Export { with_passphrase: bool } }
        fn main() {
          let secret: Zeroizing<String> = Zeroizing::new(String::new());
          let _e1 = NewVaultEntry { secret: String::from("x") };
          let _e2 = NewVaultEntry { secret: string };
        }\n`
      );
    },
    (root) => {
      const arch = checkRustCrateBoundaries(root);
      assert.deepEqual(arch, []);
    }
  );

  // stripRustComments preserves line count and handles char literals + lifetimes + raw identifiers.
  const stripped = stripRustComments(`fn f<'a, 'b>() { let c = '"'; let r#type = 1; /* NoiseHandshake\n*/ // NoiseHandshake\n}`);
  assert.equal(stripped.split("\n").length, 3);
  assert.ok(!stripped.includes("NoiseHandshake"));
  assert.ok(stripped.includes(`'"'`));
  assert.ok(stripped.includes("r#type"));

  // Real repository must pass LP-ARCH-001 with zero violations.
  assert.deepEqual(checkRustCrateBoundaries(REPO_ROOT), []);
});

test("LP-SEC-001 allows chrome.storage.session only in background-save.ts and blocks all storage bypasses & unsafe installer patterns", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "extension/manifest.json",
        JSON.stringify({
          manifest_version: 3,
          permissions: ["nativeMessaging", "activeTab", "tabs", "storage"],
          host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
          content_scripts: [{ matches: ["https://*/*"], js: ["content.js"] }],
          content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
        })
      );
      writeFixtureFile(
        root,
        "extension/src/background-save.ts",
        `// chrome.storage.local in comment is ignored\nconst s = chrome.storage?.session;\nexport { s };\n`
      );
      writeFixtureFile(
        root,
        "extension/src/background-core.ts",
        `const a = chrome.storage.session;\nconst b = chrome\n  .storage.local;\nconst c = chrome["storage"];\nconst { storage } = chrome;\nconst d = Reflect.get(chrome, "storage");\nconst e = navigator.storage;\nconst g = browser.storage;\nconst h = api.storage.local;\nexport { a, b, c, storage, d, e, g, h };\n`
      );
      writeFixtureFile(
        root,
        "extension/src/content.ts",
        `const f = chrome.storage.session;\nexport { f };\n`
      );
      writeFixtureFile(
        root,
        "extension/src/background-save-bad.ts",
        `export {};\n`
      );
    },
    (root) => {
      const ext = checkExtensionGuardrails(root);
      assert.equal(ext.some((v) => v.rel === "extension/manifest.json"), false);
      assert.equal(ext.some((v) => v.rel === "extension/src/background-save.ts"), false);
      assert.ok(ext.some((v) => v.rel === "extension/src/background-core.ts" && /outside extension\/src\/background-save\.ts/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-core.ts" && /local\/sync\/managed/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-core.ts" && /browser\.storage/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-core.ts" && /Bracket access/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-core.ts" && /Destructuring/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-core.ts" && /Reflect\.get/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-core.ts" && /navigator\.storage/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/content.ts" && /outside extension\/src\/background-save\.ts/.test(v.message)));
    }
  );

  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "extension/manifest.json",
        JSON.stringify({
          manifest_version: 3,
          permissions: ["nativeMessaging", "activeTab", "tabs", "unlimitedStorage"],
          content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
        })
      );
      writeFixtureFile(
        root,
        "extension/src/background-save.ts",
        `const x = chrome.storage;\nconst y = chrome.storage.local;\nconst z = chrome.storage.session.setAccessLevel;\nconst w = chrome.storage.session["setAccessLevel"];\nexport { x, y, z, w };\n`
      );
      writeFixtureFile(
        root,
        "scripts/install-native-host.ps1",
        `<#\ncom.localpass.helper.chrome.json com.localpass.helper.edge.json\n#>\nif ($ExtensionId -inotmatch '^[a-p]{32}$') { throw "bad" }\nif (Test-Path $x) {}\n$p = "HKLM:\\Software\\Test"\n`
      );
      writeFixtureFile(
        root,
        "scripts/uninstall-native-host.ps1",
        `if (Test-Path $RegKey) { Remove-Item -Path $RegKey -Force }\n`
      );
    },
    (root) => {
      const ext = checkExtensionGuardrails(root);
      assert.ok(ext.some((v) => v.rel === "extension/manifest.json" && /unlimitedStorage/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-save.ts" && /only access chrome\.storage\.session/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-save.ts" && /local\/sync\/managed/.test(v.message)));
      assert.ok(ext.some((v) => v.rel === "extension/src/background-save.ts" && /setAccessLevel/.test(v.message)));

      const inst = checkInstallerGuardrails(root);
      assert.ok(inst.some((v) => v.rel === "scripts/install-native-host.ps1" && /HKLM:/.test(v.message)));
      assert.ok(inst.some((v) => v.rel === "scripts/install-native-host.ps1" && /-cnotmatch/.test(v.message)));
      assert.ok(inst.some((v) => v.rel === "scripts/install-native-host.ps1" && /separate Chrome and Edge/.test(v.message)));
      assert.ok(inst.some((v) => v.rel === "scripts/install-native-host.ps1" && /-LiteralPath/.test(v.message)));
      assert.ok(inst.some((v) => v.rel === "scripts/uninstall-native-host.ps1" && /-LiteralPath/.test(v.message)));
    }
  );

  assert.deepEqual(checkExtensionGuardrails(REPO_ROOT), []);
  assert.deepEqual(checkInstallerGuardrails(REPO_ROOT), []);
});


test("LP-SEC-002 requires fill cleanup in each lifecycle method", () => {
  const cases = [
    ["MainActivity.kt", "override fun onStop() { cancelActiveFillApproval() }", "override fun onStop() { other() }", "onStop"],
    ["autofill/NativeFillActivity.kt", "override fun finish() { teardown.teardown() }", "override fun finish() { other() }", "finish"],
    ["autofill/NativeFillActivity.kt", "override fun onStop() { teardown.teardown() }", "override fun onStop() { other() }", "onStop"],
    ["FillApprovalLifecycle.kt", "activePrompt?.cancelAuthentication()", "other()", "NativeFillTeardown"],
    ["FillApprovalLifecycle.kt", "activeBiometricLease?.close()", "other()", "NativeFillTeardown"],
    ["FillApprovalLifecycle.kt", "        dek?.zeroize()\n        activeSurfaceLease", "        other()\n        activeSurfaceLease", "NativeFillTeardown"],
    ["FillApprovalLifecycle.kt", "activeSurfaceLease?.close()", "other()", "NativeFillTeardown"],
    ["FillApprovalLifecycle.kt", "tornDown = true", "tornDown = false", "NativeFillTeardown"],
    ["LocalPassRuntime.kt", "cancelMatchingPeer()", "other()", "removePairedPc"],
  ];
  for (const [file, before, after, message] of cases) {
    withTempFixture(createValidAndroidFixture, (root) => {
      const target = path.join(root, "android/app/src/main/java/com/localpass/app", file);
      const code = fs.readFileSync(target, "utf8");
      assert.ok(code.includes(before));
      fs.writeFileSync(target, code.replace(before, after) + "\nfun onDestroy() { cancelActiveFillApproval(); activePrompt?.cancelAuthentication(); biometricLease?.close(); cancelMatchingPeer(); }\n");
      assert.ok(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002" && v.message.includes(message)), `${file}: ${before}`);
    });
  }
});

test("LP-SEC-002 isolates controller actions and function bodies", () => {
  const cases = [
    ["FillApprovalLifecycle.kt", "oldPrompt?.cancelAuthentication()", "other()", "cancelActiveAttempt"],
    ["FillApprovalLifecycle.kt", "lease?.close()", "other()", "cancelActiveAttempt"],
    ["FillApprovalLifecycle.kt", "        dek?.zeroize()\n        job?.cancel()", "        other()\n        job?.cancel()", "cancelActiveAttempt"],
    ["FillApprovalLifecycle.kt", "job?.cancel()", "other()", "cancelActiveAttempt"],
    ["FillApprovalLifecycle.kt", "clearSelection()", "other()", "cancelActiveAttempt"],
    ["autofill/NativeFillActivity.kt", "override fun finish() { teardown.teardown() }", "override fun finish() = super.finish()", "finish"],
    ["MainActivity.kt", "private fun cancelActiveFillApproval() = fillApprovalViewModel.cancelActiveFillApproval()", "private fun cancelActiveFillApproval() {}", "cancelActiveFillApproval"],
    ["MainActivity.kt", "private fun cancelActiveFillApproval() = fillApprovalViewModel.cancelActiveFillApproval()", "private fun cancelActiveFillApproval() = Unit", "cancelActiveFillApproval"],
    ["ui/viewmodel/FillApprovalViewModel.kt", "fun cancelActiveFillApproval() = fillApprovalController.cancelActiveAttempt()", "fun cancelActiveFillApproval() {}", "cancelActiveFillApproval"],
    ["ui/viewmodel/FillApprovalViewModel.kt", "releaseIfStillPaired(session)", "other(session)", "recheck pairing"],
    ["ui/viewmodel/FillApprovalViewModel.kt", "ioDek.zeroize()", "other()", "zeroize"],
    ["FillSessionCoordinator.kt", "approvalRegistry.cancelMatchingPeer(pcId)", "other(pcId)", "FillSessionCoordinator.cancelMatchingPeer"],
    ["autofill/NativeFillActivity.kt", "override fun finish() { teardown.teardown() }", "override fun finish() { teardown.teardown(); setResult(Activity.RESULT_CANCELED) }", "preserve the result"],
    ["autofill/NativeFillActivity.kt", "override fun onStop() { teardown.teardown() }", "override fun onStop() { teardown.teardown(); setResult(Activity.RESULT_CANCELED) }", "preserve the result"],
    ["FillApprovalLifecycle.kt", "FillStatus.DENIED", "FillStatus.APPROVED", "deny cancelled"],
  ];
  for (const [file, before, after, message] of cases) {
    withTempFixture(createValidAndroidFixture, (root) => {
      const target = path.join(root, "android/app/src/main/java/com/localpass/app", file);
      const code = fs.readFileSync(target, "utf8");
      assert.ok(code.includes(before));
      fs.writeFileSync(target, code.replace(before, after));
      assert.ok(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002" && v.message.includes(message)), `${file}: ${before}`);
    });
  }
});

test("LP-SEC-002 ignores braces in Kotlin literals without consuming neighboring functions", () => {
  const cases = [
    ['override fun onStop() { cancelActiveFillApproval() }', `override fun onStop() { val a = "}"; val b = '{'; cancelActiveFillApproval() }`, false],
    ['override fun onStop() { cancelActiveFillApproval() }', 'override fun onStop() { val a = "{"; other() }', true],
    ['override fun onStop() { cancelActiveFillApproval() }', 'override fun onStop() { val a = """} {"""; cancelActiveFillApproval() }', false],
    ['override fun onStop() { cancelActiveFillApproval() }', 'override fun onStop() { val a = "\\\"}"; cancelActiveFillApproval() }', false],
  ];
  for (const [before, after, shouldReject] of cases) {
    withTempFixture(createValidAndroidFixture, (root) => {
      const target = path.join(root, "android/app/src/main/java/com/localpass/app/MainActivity.kt");
      fs.writeFileSync(target, fs.readFileSync(target, "utf8").replace(before, after));
      const rejected = checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002" && v.message.includes("MainActivity.onStop"));
      assert.equal(rejected, shouldReject, after);
    });
  }
  withTempFixture(createValidAndroidFixture, (root) => {
    const target = path.join(root, "android/app/src/main/java/com/localpass/app/autofill/NativeFillActivity.kt");
    const before = "override fun finish() { teardown.teardown() }";
    const after = 'override fun finish() { val text = "}"; teardown.teardown() }';
    fs.writeFileSync(target, fs.readFileSync(target, "utf8").replace(before, after));
    assert.equal(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002"), false);
  });
});


test("LP-SEC-002 rejects unsafe entry editing and backup handling", () => {
  const base = "android/app/src/main/java/com/localpass/app/";
  const cases = [
    ["ui/viewmodel/VaultViewModel.kt", "private fun editVaultEntry() { updateEntryMetadataAndSecret() }", "private fun editVaultEntry() {}"],
    ["ui/viewmodel/VaultViewModel.kt", "updateEntryMetadataAndSecret()", "other()"],
    ["ui/viewmodel/VaultViewModel.kt", "updateEntryMetadataAndSecret()", "updateEntryMetadataAndSecret(); exportSnapshot()"],
    ["ui/viewmodel/VaultViewModel.kt", "updateEntryMetadataAndSecret()", "updateEntryMetadataAndSecret(); addOrUpdateEntry()"],
    ["vault/VaultRepository.kt", "fun updateEntryMetadataAndSecret() { decryptStoredSecret(); encryptEntry() }", "fun updateEntryMetadataAndSecret() {}"],
    ["vault/VaultRepository.kt", "decryptStoredSecret()", "other()"],
    ["vault/VaultRepository.kt", "encryptEntry()", "other()"],
    ["vault/VaultRepository.kt", "encryptEntry()", "encryptEntry(); exportSnapshot()"],
    ["ui/BackupRestoreScreen.kt", "LaunchedEffect(vault, draft)", "Handler(); LaunchedEffect(vault, draft)"],
    ["ui/BackupRestoreScreen.kt", "LaunchedEffect(vault, draft)", "x.postDelayed(); LaunchedEffect(vault, draft)"],
    ["ui/BackupRestoreScreen.kt", "val exportLauncher = launcher() { withContext(io) {} }", "val exportLauncher = launcher() {}"],
    ["ui/BackupRestoreScreen.kt", "val importLauncher = launcher() { withContext(io) {} }", "val importLauncher = launcher() {}"],
    ["ui/BackupRestoreScreen.kt", "LaunchedEffect(vault, draft) { effectiveClipboardController.clearNow() }", "LaunchedEffect(vault, draft) {}"],
    ["ui/BackupRestoreScreen.kt", "onDispose { effectiveClipboardController.clearNow() }", "onDispose {}"],
  ];
  withTempFixture(createValidAndroidFixture, root => {
    fs.unlinkSync(path.join(root, base + "ui/BackupRestoreScreen.kt"));
    assert.ok(checkAndroidInvariants(root).some(v => v.ruleId === "LP-SEC-002"));
  });
  for (const [file, before, after] of cases) withTempFixture(createValidAndroidFixture, root => {
    const target = path.join(root, base + file);
    const original = fs.readFileSync(target, "utf8");
    assert.ok(original.includes(before));
    fs.writeFileSync(target, original.replace(before, after));
    assert.ok(checkAndroidInvariants(root).some(v => v.ruleId === "LP-SEC-002"), `${file}: ${before}`);
  });
});


test("LP-SEC-002 scopes clipboard cleanup to balanced effect blocks", () => {
  const file = "android/app/src/main/java/com/localpass/app/ui/BackupRestoreScreen.kt";
  const cases = [
    {
      before: "onDispose { effectiveClipboardController.clearNow() }",
      after: "onDispose { if (condition) { nested() }; effectiveClipboardController.clearNow() } }\n  DisposableEffect(Unit) { onDispose { if (pending) { pending = null } }",
      message: null,
    },
    {
      before: "LaunchedEffect(vault, draft) { effectiveClipboardController.clearNow() }",
      after: "LaunchedEffect(vault, draft) {}; effectiveClipboardController.clearNow()",
      message: "session lock must clear clipboard",
    },
    {
      before: "onDispose { effectiveClipboardController.clearNow() }",
      after: "onDispose {}; effectiveClipboardController.clearNow()",
      message: "onDispose must clear clipboard",
    },
  ];
  for (const { before, after, message } of cases) withTempFixture(createValidAndroidFixture, root => {
    const target = path.join(root, file);
    const original = fs.readFileSync(target, "utf8");
    assert.ok(original.includes(before));
    fs.writeFileSync(target, original.replace(before, after));
    const violations = checkAndroidInvariants(root).filter(v => v.ruleId === "LP-SEC-002");
    if (message === null) assert.deepEqual(violations, []);
    else assert.ok(violations.some(v => v.message.includes(message)), message);
  });
});

test("LP-SEC-001 enforces localhost manifest and dynamic registration boundaries", () => {
  const valid = {
    manifest_version: 3,
    permissions: ["nativeMessaging", "scripting"],
    host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
    content_scripts: [{ matches: ["https://*/*"], js: ["content.js"] }],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
  };
  const checks = [
    ["allowed subset", valid, false],
    ["alarms", { ...valid, permissions: [...valid.permissions, "alarms"] }, true],
    ["foreign host", { ...valid, host_permissions: ["http://localhost/*", "http://example.com/*"] }, true],
    ["optional hosts", { ...valid, optional_host_permissions: ["https://example.com/*"] }, true],
    ["HTTP static", { ...valid, content_scripts: [{ matches: ["http://localhost/*"] }] }, true],
    ["main world", { ...valid, content_scripts: [{ matches: ["https://*/*"], world: "MAIN" }] }, true],
    ["no scripts", { ...valid, content_scripts: [] }, true],
  ];
  for (const [label, manifest, rejected] of checks) {
    withTempFixture((root) => writeFixtureFile(root, "extension/manifest.json", JSON.stringify(manifest)), (root) => {
      const violations = checkExtensionGuardrails(root).filter((v) => v.ruleId === "LP-SEC-001");
      assert.equal(violations.length > 0, rejected, String(label));
    });
  }
  for (const [label, value, rejected] of [["explicit false", "persistAcrossSessions: false,", false], ["missing", "", true], ["true", "persistAcrossSessions: true,", true]]) {
    withTempFixture((root) => {
      writeFixtureFile(root, "extension/manifest.json", JSON.stringify(valid));
      writeFixtureFile(root, "extension/src/background-localhost.ts", `export const LOCALHOST_REGISTRATION: chrome.scripting.RegisteredContentScript = { id: "local", matches: ["http://localhost/*", "http://127.0.0.1/*"], ${value} };`);
      writeFixtureFile(root, "extension/src/background.ts", "chrome.scripting.registerContentScripts([LOCALHOST_REGISTRATION]);");
    }, (root) => {
      const violations = checkExtensionGuardrails(root).filter((v) => v.ruleId === "LP-SEC-001");
      assert.equal(violations.length > 0, rejected, String(label));
    });
  }
  for (const source of ["password.form.elements;", "function isInputVisible() {}", "function isElementVisible() {}", "function shown() {} "]) {
    withTempFixture((root) => {
      writeFixtureFile(root, "extension/manifest.json", JSON.stringify(valid));
      writeFixtureFile(root, "extension/src/content-bad.ts", source);
    }, (root) => assert.ok(checkExtensionGuardrails(root).some((v) => v.ruleId === "LP-SEC-001" && /duplicate visibility|Unsafe form/.test(v.message)), source));
  }
});

test("LP-SEC-001 permits DOM helpers in the designated safety module", () => {
  withTempFixture((root) => {
    writeFixtureFile(root, "extension/manifest.json", JSON.stringify({
      permissions: ["scripting"], host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
      content_scripts: [{ matches: ["https://*/*"] }],
      content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
    }));
    writeFixtureFile(root, "extension/src/content/dom-safe.ts", "function shown() {}\nfunction isInputVisible() {}\nfunction isElementVisible() {}\n");
  }, (root) => assert.equal(checkExtensionGuardrails(root).some((v) => v.ruleId === "LP-SEC-001"), false));
});

test("LP-SEC-001 rejects scripting bypasses and unsafe localhost declarations", () => {
  const valid = { permissions: ["scripting"], host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
    content_scripts: [{ matches: ["https://*/*"] }],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" } };
  for (const source of ["chrome.scripting.executeScript({});", "chrome.scripting.updateContentScripts([]);",
    "chrome.scripting.insertCSS({});", "chrome.scripting.removeCSS({});", 'chrome.scripting["registerContentScripts"]([]);',
    "form.elements;", "input.form?.elements;"]) {
    withTempFixture((root) => {
      writeFixtureFile(root, "extension/manifest.json", JSON.stringify(valid));
      writeFixtureFile(root, "extension/src/content-bad.ts", source);
    }, (root) => assert.ok(checkExtensionGuardrails(root).some((v) => v.ruleId === "LP-SEC-001"), source));
  }
  for (const declaration of [
    'matches: ["http://localhost/*", "http://example.com/*"], persistAcrossSessions: false',
    'matches: ["http://localhost/*", "http://127.0.0.1/*"], world: "MAIN", persistAcrossSessions: false',
    'matches: ["http://localhost/*", "http://127.0.0.1/*"], persistAcrossSessions: true',
  ]) {
    withTempFixture((root) => {
      writeFixtureFile(root, "extension/manifest.json", JSON.stringify(valid));
      writeFixtureFile(root, "extension/src/background-localhost.ts", `const LOCALHOST_REGISTRATION: chrome.scripting.RegisteredContentScript = { ${declaration} };`);
    }, (root) => assert.ok(checkExtensionGuardrails(root).some((v) => v.ruleId === "LP-SEC-001" && /registration declaration/.test(v.message)), declaration));
  }
});

test("LP-SEC-002 funnels every dialog through SecureAlertDialog and protects platform dialogs", () => {
  const base = "android/app/src/main/java/com/localpass/app/";
  const rejected = [
    ["ui/RawDialog.kt", "import androidx.compose.material3.AlertDialog\nfun x() { AlertDialog(onDismissRequest = {}) }\n"],
    ["ui/RawBasic.kt", "fun x() { BasicAlertDialog(onDismissRequest = {}) {} }\n"],
    ["ui/RawSheet.kt", "fun x() { ModalBottomSheet(onDismissRequest = {}) {} }\n"],
    ["ui/RawWindow.kt", "import androidx.compose.ui.window.Dialog\nfun x() { Dialog(onDismissRequest = {}) {} }\n"],
    ["autofill/PlatformDialog.kt", "import android.app.AlertDialog\nfun x() { AlertDialog.Builder(ctx).create().show() }\n"],
  ];
  for (const [file, source] of rejected) withTempFixture(createValidAndroidFixture, (root) => {
    writeFixtureFile(root, base + file, source);
    assert.ok(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002" && v.rel.endsWith(file)), file);
  });
  withTempFixture(createValidAndroidFixture, (root) => {
    writeFixtureFile(root, base + "ui/Wrapped.kt", "fun x() { SecureAlertDialog(onDismissRequest = {}) }\n");
    writeFixtureFile(root, base + "autofill/ProtectedDialog.kt",
      "import android.app.AlertDialog\nfun x() { val d = AlertDialog.Builder(ctx).create(); SensitiveWindow.protectDialog(d, remask); d.show() }\n");
    writeFixtureFile(root, base + "ui/Commented.kt", "// AlertDialog( is banned here\nfun x() {}\n");
    assert.deepEqual(checkAndroidInvariants(root).filter((v) => v.ruleId === "LP-SEC-002"), []);
  });
});

test("LP-SEC-002 requires SecureAlertDialog and BiometricAuthCoordinator protections", () => {
  const base = "android/app/src/main/java/com/localpass/app/";
  const cases = [
    ["ui/SecureAlertDialog.kt", "SensitiveWindow.protect(window)", "other(window)", "SensitiveWindow.protect"],
    ["ui/SecureAlertDialog.kt", "SensitiveWindow.guardedCallback(callback)", "other(callback)", "SensitiveWindow.guardedCallback"],
    ["ui/SecureAlertDialog.kt", "SecureFlagPolicy.SecureOn", "SecureFlagPolicy.Inherit", "SecureFlagPolicy.SecureOn"],
    ["security/BiometricAuthCoordinator.kt", "BiometricPrompt.CryptoObject", "Object", "BiometricPrompt.CryptoObject"],
    ["security/BiometricAuthCoordinator.kt", "BIOMETRIC_STRONG", "BIOMETRIC_WEAK", "BIOMETRIC_STRONG"],
  ];
  for (const [file, before, after, message] of cases) withTempFixture(createValidAndroidFixture, (root) => {
    const target = path.join(root, base + file);
    const original = fs.readFileSync(target, "utf8");
    assert.ok(original.includes(before), `${file}: ${before}`);
    fs.writeFileSync(target, original.replace(before, after));
    assert.ok(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002" && v.message.includes(message)), `${file}: ${before}`);
  });
});

test("LP-SEC-002 keeps feature ViewModels free of platform types", () => {
  const base = "android/app/src/main/java/com/localpass/app/ui/viewmodel/";
  for (const source of [
    "import android.content.Context\nclass A(ctx: Context)\n",
    "class A : AndroidViewModel(app)\n",
    "import androidx.fragment.app.FragmentActivity\nclass A(a: FragmentActivity)\n",
    "import android.app.Activity\nclass A(a: Activity)\n",
    "import androidx.biometric.BiometricPrompt\nclass A(p: BiometricPrompt)\n",
  ]) withTempFixture(createValidAndroidFixture, (root) => {
    writeFixtureFile(root, base + "SaveViewModel.kt", source);
    assert.ok(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002" && v.rel.endsWith("SaveViewModel.kt")), source);
  });
  withTempFixture(createValidAndroidFixture, (root) => {
    writeFixtureFile(root, base + "SaveViewModel.kt", "class A { suspend fun x() = currentCoroutineContext() }\n");
    assert.equal(checkAndroidInvariants(root).some((v) => v.rel.endsWith("SaveViewModel.kt")), false);
  });
});


test("LP-ARCH-001 catches TOML ordering, target, features, resolved path, comment-spoof, and pc-helper/vault bypasses", () => {
  const cases = [
    ["[dev-dependencies]\ntempfile = \"1\"\n[dependencies]\nlocalpass-vault = { path = \"../vault\" }\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["[dev-dependencies]\ntempfile = \"1\"\n[target.'cfg(unix)'.dependencies]\nlocalpass-vault = { path = \"../vault\" }\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["[target.'cfg(unix)']\ndependencies = { localpass-vault = { path = \"../vault\" } }\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["[build-dependencies]\nlocalpass-vault = { path = \"../vault\" }\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["[dependencies.localpass-vault]\npath = \"../vault\"\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["dependencies = { localpass-vault = { path = \"../vault\" } }\n[package]\nname = \"localpass-pc-helper\"\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["[features]\nleak = [\"dep:localpass-vault\"]\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["# [dev-dependencies]\n[dependencies]\nfoo = \"\\\"#[dev-dependencies]\"\nlocalpass-vault = { path = \"../vault\" }\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["[dependencies]\nv = { path = \"../../crates/vault\" }\n", "crates/pc-helper/Cargo.toml", "localpass-vault"],
    ["[dependencies]\nlocalpass-phone-sim = { path = \"../phone-sim\" }\n", "crates/pc-helper/Cargo.toml", "localpass-phone-sim"],
    ["[dependencies]\nlocalpass-pc-helper = { path = \"../pc-helper\" }\n", "crates/vault/Cargo.toml", "localpass-pc-helper"],
  ];
  for (const [toml, relPath, expected] of cases) {
    withTempFixture(
      (root) => writeFixtureFile(root, relPath, toml),
      (root) => {
        const violations = checkRustCrateBoundaries(root);
        assert.ok(violations.some((v) => v.ruleId === "LP-ARCH-001" && v.message.includes(expected)), `${relPath}: ${toml}`);
      }
    );
  }
  assert.deepEqual(checkRustCrateBoundaries(REPO_ROOT), []);
});

test("LP-SEC-001 and LP-ARCH-002 reject template-literal, multi-line, bracket, Reflect, manifest, and cross-context bypasses", () => {
  const validManifest = {
    manifest_version: 3,
    permissions: ["nativeMessaging", "activeTab", "tabs", "storage", "scripting"],
    host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
    content_scripts: [{ matches: ["https://*/*"], js: ["content.js"] }],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
  };
  for (const [label, manifest] of [
    ["externally_connectable", { ...validManifest, externally_connectable: { matches: ["https://example.com/*"] } }],
    ["sandbox", { ...validManifest, sandbox: { pages: ["sandbox.html"] } }],
    ["content_scripts world main", { ...validManifest, content_scripts: [{ matches: ["https://*/*"], world: "main" }] }],
    ["match_about_blank", { ...validManifest, content_scripts: [{ matches: ["https://*/*"], match_about_blank: true }] }],
    ["match_origin_as_fallback", { ...validManifest, content_scripts: [{ matches: ["https://*/*"], match_origin_as_fallback: true }] }],
    ["include_globs", { ...validManifest, content_scripts: [{ matches: ["https://*/*"], include_globs: ["*"] }] }],
  ]) {
    withTempFixture(
      (root) => writeFixtureFile(root, "extension/manifest.json", JSON.stringify(manifest)),
      (root) => assert.ok(checkExtensionGuardrails(root).some((v) => v.ruleId === "LP-SEC-001"), label)
    );
  }

  for (const code of [
    "const s = `${navigator./**/clipboard.writeText('x')}`;",
    "const s = `${chrome./**/storage.local}`;",
    "const x = navigator\n  .clipboard;",
    "const x = navigator\n  ['clipboard'];",
    "const {\n  clipboard\n} = navigator;",
    "const x = Reflect.get(\n  navigator,\n  'clipboard'\n);",
    "el['innerHTML'] = '<img src=x>';",
    "el.insertAdjacentHTML('beforeend', '<p>x</p>');",
    "Reflect.set(el, 'innerHTML', '<p>x</p>');",
    "const f = Function('return 1');",
    "globalThis['eval']('1');",
  ]) {
    withTempFixture(
      (root) => {
        writeFixtureFile(root, "extension/manifest.json", JSON.stringify(validManifest));
        writeFixtureFile(root, "extension/src/content-bad.ts", code);
      },
      (root) => assert.ok(checkExtensionGuardrails(root).some((v) => v.ruleId === "LP-SEC-001"), code)
    );
  }

  for (const [relPath, code] of [
    ["extension/src/content-bad.ts", "const m = import(\n  '../popup/popup.js'\n);"],
    ["extension/src/content-bad.ts", "import '../background.js';"],
    ["extension/src/content-bad.ts", "const t = chrome['tabs'];"],
    ["extension/src/popup/popup.ts", "import { x } from '../background.js';"],
    ["extension/src/popup/popup.ts", "import '../background-core.js';"],
  ]) {
    withTempFixture(
      (root) => {
        writeFixtureFile(root, "extension/manifest.json", JSON.stringify(validManifest));
        writeFixtureFile(root, relPath, code);
      },
      (root) => assert.ok(checkExtensionGuardrails(root).some((v) => v.ruleId === "LP-ARCH-002"), `${relPath}: ${code}`)
    );
  }
});

test("LP-SEC-003 strips comments and enforces sender auth in background.ts, background-core.ts, and background-save.ts", () => {
  const validBg = `
const verifiedPopup = sender.id === chrome.runtime.id && sender.tab === undefined &&
  sender.url === chrome.runtime.getURL("popup.html");
if (req.type === "LOCALPASS_SET_PREFERENCES" && verifiedPopup) {}
controller.handleMessage(req, { isPopupContext: verifiedPopup });
`;
  const validCore = `
if (sender.isPopupContext !== true || sender.tab?.id == null) {
  return { ok: false, errorCode: "FORBIDDEN_SENDER" };
}
`;
  const validSave = `
const popup = sender.id === chrome.runtime.id && !sender.tab && sender.url === chrome.runtime.getURL("popup.html");
if (!popup) return { ok: false };
`;

  withTempFixture((root) => {
    writeFixtureFile(root, "extension/src/background.ts", validBg);
    writeFixtureFile(root, "extension/src/background-core.ts", validCore);
    writeFixtureFile(root, "extension/src/background-save.ts", validSave);
  }, (root) => assert.deepEqual(checkExtensionSenderAuth(root), []));

  for (const [rel, content] of [
    ["extension/src/background.ts", `/* ${validBg} */\n`],
    ["extension/src/background.ts", validBg.replace("&& sender.tab === undefined", "|| sender.tab === undefined")],
    ["extension/src/background.ts", validBg.replace("&& verifiedPopup)", ")")],
    ["extension/src/background-core.ts", `/* ${validCore} */\n`],
    ["extension/src/background-save.ts", `/* ${validSave} */\n`],
    ["extension/src/background-save.ts", validSave.replace("if (!popup) return", "if (false && !popup) return")],
  ]) {
    withTempFixture((root) => {
      writeFixtureFile(root, "extension/src/background.ts", validBg);
      writeFixtureFile(root, "extension/src/background-core.ts", validCore);
      writeFixtureFile(root, "extension/src/background-save.ts", validSave);
      writeFixtureFile(root, rel, content);
    }, (root) => assert.ok(checkExtensionSenderAuth(root).some((v) => v.ruleId === "LP-SEC-003"), `${rel}: ${content}`));
  }
  assert.deepEqual(checkExtensionSenderAuth(REPO_ROOT), []);
});

test("LP-SEC-002 catches comment-hidden manifest/Keystore/PairingStore bypasses and template literal code", () => {
  withTempFixture(createValidAndroidFixture, (root) => {
    const manifestPath = path.join(root, "android/app/src/main/AndroidManifest.xml");
    const xml = fs.readFileSync(manifestPath, "utf8").replace('android:allowBackup="false"', '<!-- android:allowBackup="false" -->');
    fs.writeFileSync(manifestPath, xml);
    assert.ok(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002" && v.message.includes("allowBackup")));
  });

  for (const kt of [
    `class KeystoreManager {
      // setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
      fun isStrongBoxBacked(): Boolean = false
      fun check() { keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX; keyInfo.isInsideSecureHardware }
    }`,
    `class KeystoreManager {
      fun build() { builder.setUserAuthenticationParameters(30, KeyProperties.AUTH_BIOMETRIC_STRONG) }
      fun isStrongBoxBacked(): Boolean = false
      fun check() { keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX; keyInfo.isInsideSecureHardware }
    }`,
    `class KeystoreManager {
      fun build() { builder.setUserAuthenticationParameters(0, 3) }
      fun isStrongBoxBacked(): Boolean = false
      fun check() { keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX; keyInfo.isInsideSecureHardware }
    }`,
    `class KeystoreManager {
      fun build() {
        builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        builder.setUserAuthenticationValidityDurationSeconds(30)
      }
      fun isStrongBoxBacked(): Boolean = false
      fun check() { keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX; keyInfo.isInsideSecureHardware }
    }`,
    `class KeystoreManager {
      fun build() { builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG) }
      fun check() { keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX; keyInfo.isInsideSecureHardware }
    }`,
  ]) {
    withTempFixture(createValidAndroidFixture, (root) => {
      writeFixtureFile(root, "android/app/src/main/java/com/localpass/app/crypto/KeystoreManager.kt", kt);
      assert.ok(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002"), kt);
    });
  }

  for (const pairingKt of [
    `class PairingStore { fun x() { val name = "\${Build.MANUFACTURER ?: "Android"}"; val f = "pairing_store.enc"; wrapper.protect(plaintext); "\${legacyFile.writeBytes(plaintext)}" } }`,
    `class PairingStore { fun x() { val f = "pairing_store.enc"; wrapper.protect(plaintext); legacyFile.outputStream().write(plaintext) } }`,
    `class PairingStore { fun x() { val f = "pairing_store.enc"; wrapper.protect(plaintext); tmp.writeBytes(plaintext) } }`,
  ]) {
    withTempFixture(createValidAndroidFixture, (root) => {
      writeFixtureFile(root, "android/app/src/main/java/com/localpass/app/vault/PairingStore.kt", pairingKt);
      assert.ok(checkAndroidInvariants(root).some((v) => v.ruleId === "LP-SEC-002" && v.rel.endsWith("PairingStore.kt")), pairingKt);
    });
  }
});

test("LP-SLOP-001 and LP-SEC-005 enforce Rust-wide CSPRNG, pc-helper/src/main.rs stdout ban, raw-string test immunity, and workspace unsafe", () => {
  for (const rs of [
    `const _S: &str = r#"\n#[cfg(test)]\nmod fake {\n"#;\npub fn prod() { todo!(); }\nconst _E: &str = r#"\n}\n"#;\n`,
    `#[cfg(test)]\nmod tests;\npub fn prod() { todo!(); }\n`,
    `pub fn prod() { unsafe { } }\n`,
    `#[allow(unsafe_code)]\npub fn prod() {}\n`,
  ]) {
    withTempFixture(
      (root) => writeFixtureFile(root, "crates/localpass-core/src/lib.rs", rs),
      (root) => assert.ok(checkAntiSlopRules(root).some((v) => v.ruleId === "LP-SLOP-001"), rs)
    );
  }

  for (const rs of [
    `fn main() { println!("leak"); }\n`,
    `fn main() { println /*c*/ !("leak"); }\n`,
    `fn main() { print!["leak"]; }\n`,
  ]) {
    withTempFixture(
      (root) => writeFixtureFile(root, "crates/pc-helper/src/main.rs", rs),
      (root) => assert.ok(checkAntiSlopRules(root).some((v) => v.ruleId === "LP-SLOP-001" && v.rel === "crates/pc-helper/src/main.rs"), rs)
    );
  }

  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/src/content.ts", "const a = `${globalThis./**/setTimeout(fn, 1)}`;\nconst b = `${Math./**/random()}`;\nconst c = Math\n  .random();\n");
    },
    (root) => {
      assert.ok(checkAntiSlopRules(root).some((v) => v.ruleId === "LP-SLOP-001"));
      assert.ok(checkCsprngAndTestRngGuardrails(root).some((v) => v.ruleId === "LP-SEC-005"));
    }
  );

  withTempFixture(
    (root) => {
      writeFixtureFile(root, "crates/pc-helper/src/keystore.rs", "#[cfg(test)]\nmod tests {\n  fn t() { let _ = rand::thread_rng(); }\n}\n");
    },
    (root) => assert.deepEqual(checkCsprngAndTestRngGuardrails(root), [])
  );
  for (const badRng of [
    "pub fn bad() { let _ = rand::thread_rng(); }\n",
    "pub fn bad() { let _ = ThreadRng::default(); }\n",
    "pub fn bad() { let _ = StdRng::seed_from_u64(1); }\n",
    "pub fn bad() -> u32 { rand::random() }\n",
  ]) {
    withTempFixture(
      (root) => writeFixtureFile(root, "crates/pc-helper/src/fill.rs", badRng),
      (root) => assert.ok(checkCsprngAndTestRngGuardrails(root).some((v) => v.ruleId === "LP-SEC-005"), badRng)
    );
  }

  for (const badKt of [
    "import java.util.concurrent.ThreadLocalRandom\nfun x() = ThreadLocalRandom.current().nextInt()\n",
    "import java.util.SplittableRandom\nfun x() = SplittableRandom().nextInt()\n",
    "fun x() = Math::random\n",
  ]) {
    withTempFixture(
      (root) => writeFixtureFile(root, "android/app/src/main/java/com/localpass/app/Rng.kt", badKt),
      (root) => assert.ok(checkCsprngAndTestRngGuardrails(root).some((v) => v.ruleId === "LP-SEC-005"), badKt)
    );
  }

  assert.deepEqual(checkAntiSlopRules(REPO_ROOT), []);
  assert.deepEqual(checkCsprngAndTestRngGuardrails(REPO_ROOT), []);
});

test("LP-CI-001 validates .github/dependabot.yml ecosystems, directories, and schedules", () => {
  withTempFixture(
    (root) => {},
    (root) => assert.ok(checkSupplyChainGuardrails(root).some((v) => v.ruleId === "LP-CI-001" && v.message.includes("dependabot.yml")))
  );
  withTempFixture(
    (root) => {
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
    directory: "/"
    schedule:
      interval: "weekly"
  - package-ecosystem: "gradle"
    directory: "/android"
    schedule:
      interval: "weekly"
  # - package-ecosystem: "github-actions"
  #   directory: "/"
`
      );
    },
    (root) => {
      const violations = checkSupplyChainGuardrails(root);
      assert.ok(violations.some((v) => v.message.includes("'npm'") && v.message.includes("'/extension'")));
      assert.ok(violations.some((v) => v.message.includes("'github-actions'")));
    }
  );
});

test("Regression tests for Stage 5 carbon-impl findings (MAJOR-1..4, MINOR-5..7)", () => {
  const validManifest = {
    manifest_version: 3,
    permissions: ["nativeMessaging", "activeTab", "tabs", "storage", "scripting"],
    host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
    content_scripts: [{ matches: ["https://*/*"], js: ["content.js"] }],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
  };

  // MAJOR-1: TS RegExp literal /[/*]/ and /\/*/ must not mask subsequent code as a /* comment.
  for (const rxCode of [
    "const slashOrStar = /[/*]/;\nnavigator.clipboard.writeText('x');\n/* end */",
    "const esc = /\\/*/;\nchrome.storage.local.set({ a: 1 });\n/* end */",
    "const rx = /[/*]/;\nsetTimeout(fn, 10);\n/* end */",
  ]) {
    withTempFixture(
      (root) => {
        writeFixtureFile(root, "extension/manifest.json", JSON.stringify(validManifest));
        writeFixtureFile(root, "extension/src/content-rx.ts", rxCode);
      },
      (root) => {
        const v = [...checkExtensionGuardrails(root), ...checkAntiSlopRules(root)];
        assert.ok(v.length > 0, rxCode);
      }
    );
  }

  // MAJOR-2: Rust lifetime 'r"..." / 'r#"..."# must not desynchronize raw-string lexing.
  for (const rsCode of [
    `const _: &str = stringify!('r"\\"/*");\nprintln!("leak");\nunsafe { }\nlet _ = rand::thread_rng();\nconst _: &str = stringify!("*/");\n`,
    `const _: &str = stringify!('r#"x");\nconst _s: &str = "#;\n#[cfg(test)]\nmod fake {\n";\npub fn prod() { todo!(); }\nconst _e: &str = "}";\n`,
  ]) {
    withTempFixture(
      (root) => writeFixtureFile(root, "crates/localpass-core/src/lib.rs", rsCode),
      (root) => {
        const v = [...checkAntiSlopRules(root), ...checkCsprngAndTestRngGuardrails(root)];
        assert.ok(v.length > 0, rsCode);
      }
    );
  }

  // MAJOR-3: shared/ helper cross-imports, sendNativeMessage, .js sources, } import, import((...)).
  for (const [rel, code] of [
    ["extension/src/shared/helper.ts", "chrome.runtime.sendNativeMessage('com.localpass.helper', {});"],
    ["extension/src/shared/helper.ts", "import { x } from '../background-core.js';"],
    ["extension/src/content-bad.ts", "function f() {} import '../background.js';"],
    ["extension/src/content-bad.ts", "const m = import(('../popup/popup.js'));"],
    ["extension/src/content-bad.js", "navigator.clipboard.writeText('x');"],
  ]) {
    withTempFixture(
      (root) => {
        writeFixtureFile(root, "extension/manifest.json", JSON.stringify(validManifest));
        writeFixtureFile(root, rel, code);
      },
      (root) => assert.ok(checkExtensionGuardrails(root).some((v) => v.ruleId === "LP-ARCH-002" || v.ruleId === "LP-SEC-001"), `${rel}: ${code}`)
    );
  }

  // MAJOR-4: TOML quoted .dev-dependencies., pre-header target/features, triple-quoted/escaped path, workspace alias.
  for (const [wsToml, helperToml, expected] of [
    [null, `[target.'cfg(not(x = ".dev-dependencies."))'.dependencies]\nlocalpass-vault = { path = "../vault" }\n`, "localpass-vault"],
    [null, `target.'cfg(unix)'.dependencies = { localpass-vault = { path = "../vault" } }\n[package]\nname = "localpass-pc-helper"\n`, "localpass-vault"],
    [null, `features = { leak = ["dep:localpass-vault"] }\n[package]\nname = "localpass-pc-helper"\n`, "localpass-vault"],
    [null, `[dependencies]\nv = { path = '''../vault''' }\n`, "localpass-vault"],
    [null, `[dependencies]\nv = { path = "../\\u0076ault" }\n`, "localpass-vault"],
    [`[workspace.dependencies]\nv = { path = "crates/vault" }\n`, `[dependencies]\nv.workspace = true\n`, "localpass-vault"],
  ]) {
    withTempFixture(
      (root) => {
        if (wsToml) writeFixtureFile(root, "Cargo.toml", wsToml);
        writeFixtureFile(root, "crates/pc-helper/Cargo.toml", helperToml);
      },
      (root) => assert.ok(checkRustCrateBoundaries(root).some((v) => v.ruleId === "LP-ARCH-001" && v.message.includes(expected)), helperToml)
    );
  }

  // MINOR-5: LP-SEC-003 rejects trailing || true and dead string-literal spoofing.
  const validBg = `
const verifiedPopup = sender.id === chrome.runtime.id && sender.tab === undefined &&
  sender.url === chrome.runtime.getURL("popup.html");
if (req.type === "LOCALPASS_SET_PREFERENCES" && verifiedPopup) {}
controller.handleMessage(req, { isPopupContext: verifiedPopup });
`;
  const validCore = `if (sender.isPopupContext !== true || sender.tab?.id == null) { return { ok: false, errorCode: "FORBIDDEN_SENDER" }; }`;
  const validSave = `const popup = sender.id === chrome.runtime.id && !sender.tab && sender.url === chrome.runtime.getURL("popup.html");\nif (!popup) return { ok: false };`;
  for (const badBg of [
    validBg.replace('getURL("popup.html");', 'getURL("popup.html") || true;'),
    validBg.replace("&& verifiedPopup)", "&& verifiedPopup || true)"),
  ]) {
    withTempFixture((root) => {
      writeFixtureFile(root, "extension/src/background.ts", badBg);
      writeFixtureFile(root, "extension/src/background-core.ts", validCore);
      writeFixtureFile(root, "extension/src/background-save.ts", validSave);
    }, (root) => assert.ok(checkExtensionSenderAuth(root).some((v) => v.ruleId === "LP-SEC-003"), badBg));
  }
  withTempFixture((root) => {
    writeFixtureFile(root, "extension/src/background.ts", validBg);
    writeFixtureFile(root, "extension/src/background-core.ts", 'const s = "sender.isPopupContext !== true sender.tab?.id == null FORBIDDEN_SENDER";');
    writeFixtureFile(root, "extension/src/background-save.ts", validSave);
  }, (root) => assert.ok(checkExtensionSenderAuth(root).some((v) => v.ruleId === "LP-SEC-003")));

  // MINOR-6: #[expect(unsafe_code)], #[unsafe(...)], and > 4 unsafe blocks in keystore.rs.
  for (const [rel, rs] of [
    ["crates/localpass-core/src/lib.rs", "#[expect(unsafe_code)]\npub fn bad() {}\n"],
    ["crates/localpass-core/src/lib.rs", "#[unsafe(no_mangle)]\npub extern \"C\" fn bad() {}\n"],
    ["crates/pc-helper/src/keystore.rs", "#[allow(unsafe_code)]\nfn k() { unsafe {} unsafe {} unsafe {} unsafe {} unsafe {} }\n"],
  ]) {
    withTempFixture(
      (root) => writeFixtureFile(root, rel, rs),
      (root) => assert.ok(checkAntiSlopRules(root).some((v) => v.ruleId === "LP-SLOP-001"), `${rel}: ${rs}`)
    );
  }

  // MINOR-7: Dependabot key order (directory before package-ecosystem), invalid interval, and limit 0.
  withTempFixture((root) => {
    writeFixtureFile(root, ".github/dependabot.yml", `version: 2
updates:
  - directory: "/"
    package-ecosystem: "cargo"
    schedule:
      interval: "weekly"
  - directory: "/extension"
    package-ecosystem: "npm"
    schedule:
      interval: "weekly"
  - directory: "/android"
    package-ecosystem: "gradle"
    schedule:
      interval: "weekly"
  - directory: "/"
    package-ecosystem: "github-actions"
    schedule:
      interval: "weekly"
`);
  }, (root) => assert.deepEqual(checkSupplyChainGuardrails(root), []));

  for (const badDep of [
    `version: 2\nupdates:\n  - package-ecosystem: "cargo"\n    directory: "/"\n    schedule:\n      interval: "never"\n`,
    `version: 2\nupdates:\n  - package-ecosystem: "cargo"\n    directory: "/"\n    open-pull-requests-limit: 0\n    schedule:\n      interval: "weekly"\n`,
  ]) {
    withTempFixture(
      (root) => writeFixtureFile(root, ".github/dependabot.yml", badDep),
      (root) => assert.ok(checkSupplyChainGuardrails(root).some((v) => v.ruleId === "LP-CI-001"), badDep)
    );
  }
});

test("LP-DOC-001 enforces Android expected-traces.json parity and validator wiring", () => {
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      fs.rmSync(path.join(root, "formal/conformance/runners/android/expected-traces.json"));
    },
    (root) => assert.ok(checkDocAndModelIntegrity(root).some((v) => v.ruleId === "LP-DOC-001" && v.message.includes("expected-traces.json")))
  );

  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      writeFixtureFile(
        root,
        "android/app/src/test/java/com/localpass/app/conformance/ExtraConformanceTest.kt",
        `package com.localpass.app.conformance
class ExtraConformanceTest {
    fun run() {
        ConformanceTraceBuilder("android-extra-99", "AlphaModel", "FEAT-01").writeToDisk()
    }
}
`
      );
    },
    (root) => assert.ok(checkDocAndModelIntegrity(root).some((v) => v.ruleId === "LP-DOC-001" && v.message.includes("android-extra-99")))
  );

  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      writeFixtureFile(
        root,
        "scripts/verify-all.ps1",
        `$models = @(
    @{ name = "AlphaModel"; deadlock = $false },
    @{ name = "BetaModel"; deadlock = $true }
)
`
      );
    },
    (root) => assert.ok(checkDocAndModelIntegrity(root).some((v) => v.ruleId === "LP-DOC-001" && v.message.includes("validate-android-traces.mjs")))
  );
});

test("LP-CI-001 enforces --expected-git-rev and --expected-build-id on validate-android-traces.mjs", () => {
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "scripts/verify-all.ps1",
        `node formal/conformance/runners/android/validate-android-traces.mjs --json\n`
      );
    },
    (root) => assert.ok(checkSupplyChainGuardrails(root).some((v) => v.ruleId === "LP-CI-001"))
  );

  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "scripts/verify-all.ps1",
        `node formal/conformance/runners/android/validate-android-traces.mjs \`
  --expected-git-rev $gitRev \`
  --expected-build-id $buildId
`
      );
    },
    (root) => assert.ok(!checkSupplyChainGuardrails(root).some((v) => v.rel === "scripts/verify-all.ps1"))
  );

  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        ".github/workflows/ci.yml",
        `jobs:
  formal-conformance:
    runs-on: ubuntu-latest
    steps:
      - run: node formal/conformance/runners/android/validate-android-traces.mjs
`
      );
    },
    (root) => assert.ok(checkSupplyChainGuardrails(root).some((v) => v.ruleId === "LP-CI-001" && v.rel === ".github/workflows/ci.yml"))
  );
});
