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
