import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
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

test("LP-ARCH-001 enforces resolved Cargo dependency graph transitively while ignoring dev-dependencies", () => {
  const writeCrate = (root, relDir, name, deps = "", devDeps = "") => {
    const depSection = deps ? `\n[dependencies]\n${deps}\n` : "";
    const devSection = devDeps ? `\n[dev-dependencies]\n${devDeps}\n` : "";
    writeFixtureFile(
      root,
      `${relDir}/Cargo.toml`,
      `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"${depSection}${devSection}`
    );
    writeFixtureFile(root, `${relDir}/src/lib.rs`, "pub fn marker() {}\n");
  };

  const generateLockfile = (root) => {
    const res = spawnSync("cargo", ["generate-lockfile", "--offline", "--manifest-path", path.join(root, "Cargo.toml")], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(res.status, 0, `cargo generate-lockfile failed: ${res.stderr}`);
  };

  // Negative: transitive pc-helper -> helper-bridge -> localpass-vault AND localpass-core -> core-bridge -> tokio
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "Cargo.toml",
        `[workspace]\nresolver = "2"\nmembers = [\n  "crates/localpass-core",\n  "crates/core-bridge",\n  "crates/fake-tokio",\n  "crates/vault",\n  "crates/helper-bridge",\n  "crates/pc-helper",\n]\n`
      );
      writeCrate(root, "crates/fake-tokio", "tokio");
      writeCrate(root, "crates/core-bridge", "core-bridge", 'tokio = { path = "../fake-tokio" }');
      writeCrate(root, "crates/localpass-core", "localpass-core", 'core-bridge = { path = "../core-bridge" }');
      writeCrate(root, "crates/vault", "localpass-vault", 'localpass-core = { path = "../localpass-core" }');
      writeCrate(root, "crates/helper-bridge", "helper-bridge", 'localpass-vault = { path = "../vault" }');
      writeCrate(root, "crates/pc-helper", "localpass-pc-helper", 'helper-bridge = { path = "../helper-bridge" }');
      generateLockfile(root);
    },
    (root) => {
      const violations = checkRustCrateBoundaries(root);
      assert.ok(
        violations.some(
          (v) =>
            v.ruleId === "LP-ARCH-001" &&
            v.message.includes("localpass-pc-helper -> helper-bridge -> localpass-vault")
        ),
        `Expected transitive pc-helper -> helper-bridge -> localpass-vault violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some(
          (v) =>
            v.ruleId === "LP-ARCH-001" &&
            v.message.includes("localpass-core -> core-bridge -> tokio")
        ),
        `Expected transitive localpass-core -> core-bridge -> tokio violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Positive: clean transitive graph (dev-dependencies on tokio/vault do not false-positive)
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "Cargo.toml",
        `[workspace]\nresolver = "2"\nmembers = [\n  "crates/localpass-core",\n  "crates/fake-tokio",\n  "crates/vault",\n  "crates/helper-util",\n  "crates/pc-helper",\n]\n`
      );
      writeCrate(root, "crates/fake-tokio", "tokio");
      writeCrate(root, "crates/localpass-core", "localpass-core", "", 'tokio = { path = "../fake-tokio" }');
      writeCrate(root, "crates/vault", "localpass-vault", 'localpass-core = { path = "../localpass-core" }');
      writeCrate(root, "crates/helper-util", "helper-util", 'localpass-core = { path = "../localpass-core" }');
      writeCrate(
        root,
        "crates/pc-helper",
        "localpass-pc-helper",
        'helper-util = { path = "../helper-util" }',
        'localpass-vault = { path = "../vault" }'
      );
      generateLockfile(root);
    },
    (root) => {
      assert.deepEqual(checkRustCrateBoundaries(root), []);
    }
  );

  // Negative: cargo metadata --locked fails closed on corrupt/out-of-sync Cargo.lock
  withTempFixture(
    (root) => {
      writeFixtureFile(
        root,
        "Cargo.toml",
        `[workspace]\nresolver = "2"\nmembers = ["crates/localpass-core"]\n`
      );
      writeCrate(root, "crates/localpass-core", "localpass-core");
      writeFixtureFile(root, "Cargo.lock", "not-valid-toml = [[[");
    },
    (root) => {
      const violations = checkRustCrateBoundaries(root);
      assert.ok(
        violations.some(
          (v) => v.ruleId === "LP-ARCH-001" && v.message.includes("cargo metadata --locked")
        ),
        `Expected fail-closed cargo metadata violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  assert.deepEqual(checkRustCrateBoundaries(REPO_ROOT), []);
});

test("LP-ARCH-002 walks resolved TypeScript import graphs including re-exports, mixed-case modules, and tsconfig paths", () => {
  const validManifest = JSON.stringify({
    manifest_version: 3,
    permissions: ["nativeMessaging", "activeTab", "tabs", "storage", "scripting"],
    host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
    content_scripts: [{ matches: ["https://*/*"], js: ["content.js"] }],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
  });
  const baseTsconfig = JSON.stringify({
    compilerOptions: {
      baseUrl: ".",
      paths: {
        "@bg/*": ["src/background-*"],
        "@shared/*": ["src/shared/*"],
      },
    },
  });

  // Positive clean multi-context graph
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(root, "extension/tsconfig.json", baseTsconfig);
      writeFixtureFile(root, "extension/src/shared/types.ts", "export interface Ping { ok: boolean; }\n");
      writeFixtureFile(root, "extension/src/shared/origin.ts", "export const isOrigin = true;\n");
      writeFixtureFile(root, "extension/src/content.ts", 'import type { Ping } from "@shared/types.js";\nexport const p: Ping = { ok: true };\n');
      writeFixtureFile(root, "extension/src/popup/popup.ts", 'import { isOrigin } from "../shared/origin.js";\nexport const x = isOrigin;\n');
      writeFixtureFile(root, "extension/src/background.ts", 'import { isOrigin } from "./shared/origin.js";\nexport const y = isOrigin;\n');
    },
    (root) => {
      assert.deepEqual(checkExtensionGuardrails(root), []);
    }
  );

  // Negative 1: transitive content -> shared/BridgeHelper.ts (mixed-case) -> background-core.ts
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(root, "extension/tsconfig.json", baseTsconfig);
      writeFixtureFile(root, "extension/src/background-core.ts", "export const secret = 1;\n");
      writeFixtureFile(root, "extension/src/shared/BridgeHelper.ts", 'export { secret } from "../background-core.js";\n');
      writeFixtureFile(root, "extension/src/content.ts", 'import { secret } from "./shared/BridgeHelper.js";\nexport const v = secret;\n');
    },
    (root) => {
      const violations = checkExtensionGuardrails(root);
      assert.ok(
        violations.some(
          (v) =>
            v.ruleId === "LP-ARCH-002" &&
            v.message.includes("content module reaches background module") &&
            v.message.toLowerCase().includes("extension/src/content.ts -> extension/src/shared/bridgehelper.ts -> extension/src/background-core.ts")
        ),
        `Expected transitive content->background violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Negative 2: transitive content -> shared/reexport.ts -> shared/origin.ts (WASM/core-only)
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(root, "extension/tsconfig.json", baseTsconfig);
      writeFixtureFile(root, "extension/src/shared/origin.ts", "export const canonical = 1;\n");
      writeFixtureFile(root, "extension/src/shared/reexport.ts", 'export * from "./origin.js";\n');
      writeFixtureFile(root, "extension/src/content.ts", 'import { canonical } from "./shared/reexport.js";\nexport const v = canonical;\n');
    },
    (root) => {
      const violations = checkExtensionGuardrails(root);
      assert.ok(
        violations.some(
          (v) =>
            v.ruleId === "LP-ARCH-002" &&
            v.message.includes("content module reaches WASM/core-only module") &&
            v.message.toLowerCase().includes("extension/src/content.ts -> extension/src/shared/reexport.ts -> extension/src/shared/origin.ts")
        ),
        `Expected transitive content->origin violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Negative 3: transitive content -> shared/native-helper.ts (Native Messaging)
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(root, "extension/tsconfig.json", baseTsconfig);
      writeFixtureFile(root, "extension/src/shared/native-helper.ts", "export const send = () => chrome.runtime.sendNativeMessage('x', {});\n");
      writeFixtureFile(root, "extension/src/content.ts", 'import { send } from "./shared/native-helper.js";\nexport const v = send;\n');
    },
    (root) => {
      const violations = checkExtensionGuardrails(root);
      assert.ok(
        violations.some(
          (v) =>
            v.ruleId === "LP-ARCH-002" &&
            v.message.includes("content module reaches Native Messaging") &&
            v.message.toLowerCase().includes("extension/src/content.ts -> extension/src/shared/native-helper.ts")
        ),
        `Expected transitive content->native violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Negative 4: transitive popup -> shared/bridge.ts -> content-core.ts
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(root, "extension/tsconfig.json", baseTsconfig);
      writeFixtureFile(root, "extension/src/content-core.ts", "export const dom = 1;\n");
      writeFixtureFile(root, "extension/src/shared/bridge.ts", 'export { dom } from "../content-core.js";\n');
      writeFixtureFile(root, "extension/src/popup/popup.ts", 'import { dom } from "../shared/bridge.js";\nexport const v = dom;\n');
    },
    (root) => {
      const violations = checkExtensionGuardrails(root);
      assert.ok(
        violations.some(
          (v) =>
            v.ruleId === "LP-ARCH-002" &&
            v.message.includes("popup module reaches content module") &&
            v.message.toLowerCase().includes("extension/src/popup/popup.ts -> extension/src/shared/bridge.ts -> extension/src/content-core.ts")
        ),
        `Expected transitive popup->content violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Negative 5: tsconfig paths alias from content.ts to background-core.ts
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(root, "extension/tsconfig.json", baseTsconfig);
      writeFixtureFile(root, "extension/src/background-core.ts", "export const secret = 1;\n");
      writeFixtureFile(root, "extension/src/content.ts", 'import { secret } from "@bg/core.js";\nexport const v = secret;\n');
    },
    (root) => {
      const violations = checkExtensionGuardrails(root);
      assert.ok(
        violations.some(
          (v) =>
            v.ruleId === "LP-ARCH-002" &&
            v.message.toLowerCase().includes("extension/src/content.ts -> extension/src/background-core.ts")
        ),
        `Expected tsconfig paths alias violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-SEC-001 enforces single centralized receipt serializer choke point in background-save.ts", () => {
  const validManifest = JSON.stringify({
    manifest_version: 3,
    permissions: ["nativeMessaging", "activeTab", "tabs", "storage", "scripting"],
    host_permissions: ["http://localhost/*", "http://127.0.0.1/*"],
    content_scripts: [{ matches: ["https://*/*"], js: ["content.js"] }],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
  });

  const validSave = `
const map = new Map<number, number>();
map.set(1, 2);
function assertExactReceiptKeySet(obj: unknown): void {}
export function serializePersistedReceipt(r: unknown) {
  assertExactReceiptKeySet(r);
  return r;
}
async function persist(r: unknown) {
  const area = chrome.storage?.session;
  await area?.set({ key: serializePersistedReceipt(r) });
}
`;

  // Positive: single storage .set() call site with serializer & key-set assertion (Map.set ignored)
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(root, "extension/src/background-save.ts", validSave);
    },
    (root) => {
      assert.deepEqual(checkExtensionGuardrails(root), []);
    }
  );

  // Negative 1: two .set() call sites (even via non-`s` receiver alias)
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(
        root,
        "extension/src/background-save.ts",
        `${validSave}\nasync function duplicate(r: unknown) { const store = chrome.storage?.session; await store?.set({ key: r }); }\n`
      );
    },
    (root) => {
      const violations = checkExtensionGuardrails(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-SEC-001" && v.message.includes(".set() call sites")),
        `Expected duplicate session .set() violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Negative 2: exported-but-uncalled serializePersistedReceipt + non-`s` receiver alias
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(
        root,
        "extension/src/background-save.ts",
        `
function assertExactReceiptKeySet(obj: unknown): void {}
export function serializePersistedReceipt(r: unknown) {
  assertExactReceiptKeySet(r);
  return r;
}
async function rawWrite(r: unknown) {
  const area = chrome.storage?.session;
  await area?.set({ key: r });
}
`
      );
    },
    (root) => {
      const violations = checkExtensionGuardrails(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-SEC-001" && v.message.includes("serializePersistedReceipt()")),
        `Expected uncalled serializer violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Negative 3: missing serializePersistedReceipt with getSessionStorage()?.set()
  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/manifest.json", validManifest);
      writeFixtureFile(
        root,
        "extension/src/background-save.ts",
        `async function rawWrite(r: unknown) { await getSessionStorage()?.set({ key: r }); }\n`
      );
    },
    (root) => {
      const violations = checkExtensionGuardrails(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-SEC-001" && v.message.includes("serializePersistedReceipt()")),
        `Expected missing serializer violation for getSessionStorage()?.set(), got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-SEC-003 enforces typed background-sender.ts wrapper and delegation across background modules", () => {
  const validSenderMod = `
export function verifyPopupChromeSender(sender: any) {
  const ok = sender.id === chrome.runtime.id && sender.tab === undefined && sender.url === chrome.runtime.getURL("popup.html");
  return ok ? sender : null;
}
export function verifyTopFrameContentChromeSender(sender: any) { return sender; }
export function dispatchWithVerifiedSender(sender: any) {
  if (sender.isPopupContext !== true) return { ok: false, errorCode: "FORBIDDEN_SENDER" };
  if (sender.tab?.id == null) return { ok: false, errorCode: "FORBIDDEN_SENDER" };
  return { ok: true };
}
`;
  const validBg = `
const verifiedPopup = verifyPopupChromeSender(sender);
if (req.type === "LOCALPASS_SET_PREFERENCES" && verifiedPopup) {}
if (verifyContentChromeSender(sender) === null) {}
controller.handleMessage(req, toMessageSenderInfo(sender));
`;
  const validCore = `
export const BACKGROUND_COMMAND_POLICY = {};
function handle(req: any, sender: any) {
  return dispatchWithVerifiedSender(req, sender, BACKGROUND_COMMAND_POLICY, () => ({ ok: false, errorCode: "FORBIDDEN_SENDER" }));
}
`;
  const validSave = `
export const SAVE_COMMAND_POLICY = {};
function handle(req: any, sender: any) {
  const popup = verifyPopupChromeSender(sender);
  if (!popup) return { ok: false };
  return { ok: true };
}
`;

  withTempFixture(
    (root) => {
      writeFixtureFile(root, "extension/src/background-sender.ts", validSenderMod);
      writeFixtureFile(root, "extension/src/background.ts", validBg);
      writeFixtureFile(root, "extension/src/background-core.ts", validCore);
      writeFixtureFile(root, "extension/src/background-save.ts", validSave);
    },
    (root) => assert.deepEqual(checkExtensionSenderAuth(root), [])
  );

  for (const [label, rel, content] of [
    ["weakened background-sender.ts popup check", "extension/src/background-sender.ts", validSenderMod.replace("&& sender.tab === undefined", "|| sender.tab === undefined")],
    ["missing dispatchWithVerifiedSender export", "extension/src/background-sender.ts", validSenderMod.replace("export function dispatchWithVerifiedSender", "function hiddenDispatch")],
    ["missing verifyPopupChromeSender in background.ts", "extension/src/background.ts", validBg.replace("verifyPopupChromeSender(sender)", "true")],
    ["missing verifyContentChromeSender in background.ts", "extension/src/background.ts", validBg.replace("verifyContentChromeSender(sender)", "true")],
    ["missing toMessageSenderInfo in background.ts", "extension/src/background.ts", validBg.replace("toMessageSenderInfo(sender)", "{ isPopupContext: true }")],
    ["missing dispatchWithVerifiedSender in background-core.ts", "extension/src/background-core.ts", "export const BACKGROUND_COMMAND_POLICY = {};\nconst x = 'FORBIDDEN_SENDER';\n"],
    ["missing SAVE_COMMAND_POLICY in background-save.ts", "extension/src/background-save.ts", validSave.replace("SAVE_COMMAND_POLICY", "OTHER")],
    ["missing popup return guard in background-save.ts", "extension/src/background-save.ts", validSave.replace("if (!popup) return", "if (false && !popup) return")],
  ]) {
    withTempFixture(
      (root) => {
        writeFixtureFile(root, "extension/src/background-sender.ts", validSenderMod);
        writeFixtureFile(root, "extension/src/background.ts", validBg);
        writeFixtureFile(root, "extension/src/background-core.ts", validCore);
        writeFixtureFile(root, "extension/src/background-save.ts", validSave);
        writeFixtureFile(root, rel, content);
      },
      (root) => assert.ok(checkExtensionSenderAuth(root).some((v) => v.ruleId === "LP-SEC-003"), label)
    );
  }
});


