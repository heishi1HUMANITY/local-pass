import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  checkAndroidInvariants,
  checkConformanceHygiene,
  checkSpecSync,
  parseManifestActivities,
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
    "android/app/src/main/java/com/localpass/app/autofill/NativeFillActivity.kt",
    `package com.localpass.app.autofill
import com.localpass.app.security.SensitiveWindow
class NativeFillActivity {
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
    "crates/protocol/src/save.rs",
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
    "android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt",
    `package com.localpass.app.protocol
object ProtocolConstants {
    const val PAIR = "localpass-v1-pair"
    const val SESS = "localpass-v1-sess"
    const val SAS = "localpass-sas-v1"
    const val VAULT = "localpass-vault-v1"
    const val BACKUP = "localpass-backup-v1"
    const val MAX_FRAME = 65536
    const val TIMEOUT = 5000
    const val DEMUX_SAVE: Byte = 0x03
    const val SAVE_PROLOGUE = "localpass-v1-save"
    const val MAX_USER = 512
    const val MAX_PASS = 1024
    const val MAX_TTL = 120_000
    val TYPES = setOf(
        "save_quote_req", "save_quote_res", "save_req", "save_res",
        "save_status_req", "save_status_res", "save_cancel_req", "save_cancel_res"
    )
}
`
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
    const saveRs = path.join(root, "crates/protocol/src/save.rs");
    fs.writeFileSync(saveRs, fs.readFileSync(saveRs, "utf8").replace("120_000", "120000"), "utf8");
    assert.deepEqual(checkSpecSync(root), []);
  });
});

test("LP-SPEC-001 rejects missing save constants across spec, Rust, and Android", () => {
  const cases = [
    { file: "spec/protocol.md", token: "0x03", expected: "0x03" },
    { file: "crates/protocol/src/save.rs", token: "localpass-v1-save", expected: "localpass-v1-save" },
    { file: "android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt", token: "512", expected: "512" },
    { file: "crates/protocol/src/save.rs", token: "1024", expected: "1024" },
    { file: "android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt", token: "120_000", expected: "120000" },
    { file: "spec/protocol.md", token: "save_quote_req", expected: "save_quote_req" },
    { file: "crates/protocol/src/save.rs", token: "save_quote_res", expected: "save_quote_res" },
    { file: "android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt", token: "save_req", expected: "save_req" },
    { file: "crates/protocol/src/save.rs", token: "save_res", expected: "save_res" },
    { file: "spec/protocol.md", token: "save_status_req", expected: "save_status_req" },
    { file: "android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt", token: "save_status_res", expected: "save_status_res" },
    { file: "crates/protocol/src/save.rs", token: "save_cancel_req", expected: "save_cancel_req" },
    { file: "android/app/src/main/java/com/localpass/app/protocol/SaveWire.kt", token: "save_cancel_res", expected: "save_cancel_res" },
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
      const saveRs = path.join(root, "crates/protocol/src/save.rs");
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
