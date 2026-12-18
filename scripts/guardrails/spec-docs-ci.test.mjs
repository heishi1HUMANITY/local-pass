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

test("LP-DOC-001 validates FEATURE_MAP Quick Feature Index line ranges and modular guardrails size budgets", () => {
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      const slicedMap = [
        "# Feature Map",
        "",
        "| Feature ID | Feature | Section Lines |",
        "| :--- | :--- | :--- |",
        "| **FEAT-01** | Alpha | `L10-L15` |",
        "| **FEAT-02** | Beta | `L19-L24` |",
        "",
        "---",
        "",
        "## FEAT-01: Alpha",
        "- Path: [alpha.rs](../crates/localpass-core/src/alpha.rs), `android/app/src/main/java/com/localpass/app/autofill/`, `alpha.test.ts`, `LP-SPEC-001`, `LP-DOC-001`",
        "",
        "| TLA+ Module & Actions | Checked Safety / Liveness Properties |",
        "| :--- | :--- |",
        "| [AlphaModel.tla](../formal/AlphaModel.tla) (`Start`, `Approve`) | `AlphaModel.cfg`: `TypeOK`, `SafeRelease`, `Terminates` |",
        "",
        "---",
        "",
        "## FEAT-02: Beta",
        "- Path: `crates/vault/src/beta.rs`, `LP-ARCH-001`, `LP-DOC-002`",
        "",
        "| TLA+ Module & Actions | Checked Safety / Liveness Properties |",
        "| :--- | :--- |",
        "| [BetaModel.tla](../formal/BetaModel.tla) (`Commit`) | `BetaModel.cfg`: `TypeOK`, `NoLeak` |",
        "",
      ].join("\n");
      writeFixtureFile(root, "docs/FEATURE_MAP.md", slicedMap);
    },
    (root) => {
      assert.deepEqual(checkDocAndModelIntegrity(root), []);

      // Drifted line range in Quick Feature Index must trigger LP-DOC-001 with exact remediation
      const drifted = fs
        .readFileSync(path.join(root, "docs/FEATURE_MAP.md"), "utf8")
        .replace("`L10-L15`", "`L10-L16`");
      writeFixtureFile(root, "docs/FEATURE_MAP.md", drifted);
      const driftViolations = checkDocAndModelIntegrity(root);
      assert.ok(driftViolations.some((v) => v.ruleId === "LP-DOC-001" && v.message.includes("L10-L15")));
    }
  );

  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      writeFixtureFile(root, "scripts/guardrails/oversized.mjs", "// " + "x".repeat(82000));
    },
    (root) => {
      const sizeViolations = checkDocAndModelIntegrity(root);
      assert.ok(sizeViolations.some((v) => v.ruleId === "LP-DOC-001" && v.rel === "scripts/guardrails/oversized.mjs"));
    }
  );
});

test("LP-CI-001 enforces single-source delegation to scripts/resolve-verification-scope.mjs", () => {
  withTempFixture(
    (root) => {
      writeValidDependabot(root);
      writeFixtureFile(root, "scripts/resolve-verification-scope.mjs", "export {};\n");
      writeFixtureFile(
        root,
        ".github/workflows/ci.yml",
        `jobs:
  guardrails:
    runs-on: ubuntu-latest
    steps:
      - run: echo "inline scope"
  rust-qa:
    if: needs.guardrails.outputs.rust == 'true'
    runs-on: ubuntu-latest
    steps:
      - run: cargo test --locked
`
      );
      writeFixtureFile(root, "scripts/verify-all-lib.ps1", "function Convert-ChangedFilesToVerificationScope {}\n");
    },
    (root) => {
      const violations = checkSupplyChainGuardrails(root);
      assert.ok(violations.some((v) => v.ruleId === "LP-CI-001" && v.rel === ".github/workflows/ci.yml"));
      assert.ok(violations.some((v) => v.ruleId === "LP-CI-001" && v.rel === "scripts/verify-all-lib.ps1"));
    }
  );
});

test("LP-DOC-001 enforces formal/models.manifest.json model inventory, Fault coverage, and expect invariants", () => {
  // Missing manifest
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      fs.unlinkSync(path.join(root, "formal/models.manifest.json"));
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /Missing formal\/models\.manifest\.json/.test(v.message)),
        `Expected missing manifest violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Missing Fault mutation coverage + stale fault + unchecked expect invariant
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      writeFixtureFile(
        root,
        "formal/models.manifest.json",
        JSON.stringify(
          {
            schemaVersion: "1.0.0",
            models: [
              { name: "AlphaModel", deadlock: false, faults: [] },
              {
                name: "BetaModel",
                deadlock: true,
                faults: [{ fault: "staleFault", expect: "UncheckedInv" }],
              },
            ],
          },
          null,
          2
        )
      );
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /Fault 'leak'.*missing/.test(v.message)),
        `Expected missing Fault 'leak' violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /Stale fault 'staleFault'/.test(v.message)),
        `Expected stale fault violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /'UncheckedInv'.*not checked/.test(v.message)),
        `Expected unchecked expect invariant violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-CI-001 rejects outer-loop-fuzz.yml fabricating PASS for unexecuted checks or omitting --profile outer-loop", () => {
  withTempFixture(
    (root) => {
      writeValidDependabot(root);
      writeFixtureFile(
        root,
        ".github/workflows/outer-loop-fuzz.yml",
        `jobs:
  outer-loop:
    runs-on: ubuntu-latest
    steps:
      - run: |
          node scripts/generate-qa-report.mjs \\
            --guardrails PASS \\
            --fmt PASS \\
            --ext-tests PASS
`
      );
    },
    (root) => {
      const violations = checkSupplyChainGuardrails(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-CI-001" && /--profile outer-loop/.test(v.message)),
        `Expected missing --profile outer-loop violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-CI-001" && /--fmt PASS/.test(v.message)),
        `Expected --fmt PASS violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-CI-001" && /--ext-tests PASS/.test(v.message)),
        `Expected --ext-tests PASS violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

test("LP-DOC-001 enforces 1:1 conformance adapter registration for every formal/*.tla model", () => {
  // Missing adapters/index.mjs
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      fs.rmSync(path.join(root, "formal/conformance/adapters/index.mjs"));
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /Missing formal\/conformance\/adapters\/index\.mjs/.test(v.message)),
        `Expected missing adapters/index.mjs violation, got: ${JSON.stringify(violations)}`
      );
    }
  );

  // Missing adapter for BetaModel + orphan adapter for GhostModel
  withTempFixture(
    (root) => {
      createValidDocModelFixture(root);
      writeFixtureFile(
        root,
        "formal/conformance/adapters/index.mjs",
        `const ADAPTERS = new Map([
  ["AlphaModel", { model: "AlphaModel" }],
  ["GhostModel", { model: "GhostModel" }],
]);
export function listSupportedModels() { return Array.from(ADAPTERS.keys()); }
`
      );
    },
    (root) => {
      const violations = checkDocAndModelIntegrity(root);
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /BetaModel\.tla.*no registered conformance adapter/.test(v.message)),
        `Expected missing BetaModel adapter violation, got: ${JSON.stringify(violations)}`
      );
      assert.ok(
        violations.some((v) => v.ruleId === "LP-DOC-001" && /GhostModel.*no matching formal\/GhostModel\.tla/.test(v.message)),
        `Expected orphan GhostModel adapter violation, got: ${JSON.stringify(violations)}`
      );
    }
  );
});

