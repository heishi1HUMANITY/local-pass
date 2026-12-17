import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  checkAndroidInvariants,
  checkAntiSlopRules,
  checkConformanceHygiene,
  checkCsprngAndTestRngGuardrails,
  checkDocAndModelIntegrity,
  checkEnglishOnlyDocs,
  checkExtensionGuardrails,
  checkExtensionSenderAuth,
  checkInstallerGuardrails,
  checkRustCrateBoundaries,
  checkSpecSync,
  checkSupplyChainGuardrails,
  parseManifestActivities,
  stripRustComments,
} from "../guardrails.mjs";
import {
  REPO_ROOT,
  createValidAndroidFixture,
  createValidDocModelFixture,
  createValidSpecFixture,
  withTempFixture,
  writeFixtureFile,
  writeValidDependabot,
} from "./test-helpers.mjs";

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
