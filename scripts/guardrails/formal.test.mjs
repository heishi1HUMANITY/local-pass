import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { checkFormalIntegrity } from "../guardrails.mjs";
import {
  SPEC_MANIFEST_REL,
  buildSpecManifest,
  hashBufferNormalized,
  parseCfgSummary,
} from "./formal.mjs";
import {
  ALLOW_SPEC_CHANGE_LABEL,
  computeCfgDelta,
  evaluateSpecChangeGate,
  extractLabelNames,
  isProtectedTcbPath,
} from "../check-spec-change-gate.mjs";
import { REPO_ROOT, withTempFixture, writeFixtureFile } from "./test-helpers.mjs";

const UPDATE_MANIFEST_SCRIPT = path.join(REPO_ROOT, "scripts", "update-spec-manifest.mjs");
const GATE_SCRIPT = path.join(REPO_ROOT, "scripts", "check-spec-change-gate.mjs");

const VALID_CI_YML = `name: LocalPass Quality Gate
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
    types: [opened, synchronize, reopened, labeled, unlabeled]
jobs:
  guardrails:
    runs-on: ubuntu-latest
    steps:
      - name: Enforce Two-Surface Spec & TCB Boundary Gate (LP-FORMAL-001)
        if: github.event_name == 'pull_request'
        env:
          PR_LABELS_JSON: \${{ toJSON(github.event.pull_request.labels) }}
        run: |
          node scripts/check-spec-change-gate.mjs \\
            --event "\${{ github.event_name }}" \\
            --base "\${{ github.event.pull_request.base.sha }}" \\
            --head "\${{ github.sha }}" \\
            --labels-env PR_LABELS_JSON \\
            --step-summary "$GITHUB_STEP_SUMMARY"
`;

function createValidFormalFixture(root) {
  writeFixtureFile(
    root,
    "formal/SampleModel.tla",
    "---- MODULE SampleModel ----\nVARIABLE x\nInit == x = 0\nNext == x' = x\nSpec == Init /\\ [][Next]_x\nInv == x = 0\n====\n"
  );
  writeFixtureFile(
    root,
    "formal/SampleModel.cfg",
    "SPECIFICATION Spec\nCONSTANTS\n    MaxClock = 2\n    Origins = {\"https://bank.example\"}\nINVARIANTS\n    Inv\n"
  );
  writeFixtureFile(root, "formal/models.manifest.json", JSON.stringify({ schemaVersion: "1.0.0", models: [] }) + "\n");
  writeFixtureFile(root, "formal/run-tla-models.mjs", "export {};\n");
  writeFixtureFile(root, "formal/check_generation_models.py", "# ok\n");
  writeFixtureFile(root, "formal/password_generation_policy_check.py", "# ok\n");
  writeFixtureFile(root, "formal/conformance/schema.json", "{}\n");
  writeFixtureFile(root, "formal/conformance/schema.mjs", "export {};\n");
  writeFixtureFile(root, "formal/conformance/adapters/sample.mjs", "export {};\n");
  writeFixtureFile(root, "formal/conformance/fixtures/valid-sample.json", "{\"ok\":true}\n");
  writeFixtureFile(root, "formal/conformance/scenarios/SampleModel.scenarios.json", "{\"scenarios\":[]}\n");
  writeFixtureFile(root, "formal/conformance/runners/rust/run-scenarios.mjs", "export {};\n");
  writeFixtureFile(root, ".github/workflows/ci.yml", VALID_CI_YML);

  const manifest = buildSpecManifest(root);
  writeFixtureFile(root, SPEC_MANIFEST_REL, `${JSON.stringify(manifest, null, 2)}\n`);
}

function runGit(args, cwd) {
  const res = spawnSync("git", args, { cwd, encoding: "utf8" });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(" ")} failed: ${res.stderr || res.stdout}`);
  }
  return res.stdout.trim();
}

test("LP-FORMAL-001 passes on the real repository and update-spec-manifest.mjs --check succeeds", () => {
  assert.deepEqual(checkFormalIntegrity(REPO_ROOT), []);
  const res = spawnSync(process.execPath, [UPDATE_MANIFEST_SCRIPT, "--check"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal(res.status, 0, res.stderr || res.stdout);
});

test("LP-FORMAL-001 passes on valid fixture and normalizes CRLF vs LF identically", () => {
  const lf = Buffer.from("line1\nline2\nline3\n", "utf8");
  const crlf = Buffer.from("line1\r\nline2\r\nline3\r\n", "utf8");
  const cr = Buffer.from("line1\rline2\rline3\r", "utf8");
  assert.equal(hashBufferNormalized(lf), hashBufferNormalized(crlf));
  assert.equal(hashBufferNormalized(lf), hashBufferNormalized(cr));

  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      const tlaPath = path.join(root, "formal/SampleModel.tla");
      fs.writeFileSync(tlaPath, fs.readFileSync(tlaPath, "utf8").replaceAll("\n", "\r\n"), "utf8");
    },
    (root) => {
      assert.deepEqual(checkFormalIntegrity(root), []);
    }
  );
});

test("LP-FORMAL-001 rejects tampered specs, configs, conformance oracles, missing/unlisted files, and bad manifest", () => {
  const tamperTargets = [
    "formal/SampleModel.tla",
    "formal/SampleModel.cfg",
    "formal/conformance/fixtures/valid-sample.json",
    "formal/conformance/scenarios/SampleModel.scenarios.json",
    "formal/conformance/adapters/sample.mjs",
  ];
  for (const rel of tamperTargets) {
    withTempFixture(
      (root) => {
        createValidFormalFixture(root);
        const full = path.join(root, ...rel.split("/"));
        fs.writeFileSync(full, fs.readFileSync(full, "utf8") + " ", "utf8");
      },
      (root) => {
        const v = checkFormalIntegrity(root);
        assert.ok(
          v.some((x) => x.ruleId === "LP-FORMAL-001" && x.message.includes("SHA-256 mismatch") && x.message.includes(rel)),
          `Expected SHA-256 mismatch for ${rel}, got: ${JSON.stringify(v)}`
        );
      }
    );
  }

  // Missing pinned file
  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      fs.unlinkSync(path.join(root, "formal/conformance/fixtures/valid-sample.json"));
    },
    (root) => {
      const v = checkFormalIntegrity(root);
      assert.ok(v.some((x) => x.ruleId === "LP-FORMAL-001" && /missing from disk/i.test(x.message)));
    }
  );

  // Unlisted .tla, .cfg, fixture, scenario
  for (const [rel, content] of [
    ["formal/Extra.tla", "---- MODULE Extra ----\n====\n"],
    ["formal/Extra.cfg", "SPECIFICATION Spec\nINVARIANT Inv\n"],
    ["formal/conformance/fixtures/unlisted.json", "{}\n"],
    ["formal/conformance/scenarios/Unlisted.scenarios.json", "{}\n"],
  ]) {
    withTempFixture(
      (root) => {
        createValidFormalFixture(root);
        writeFixtureFile(root, rel, content);
      },
      (root) => {
        const v = checkFormalIntegrity(root);
        assert.ok(
          v.some((x) => x.ruleId === "LP-FORMAL-001" && x.message.includes("Unlisted formal/conformance artifact") && x.message.includes(rel)),
          `Expected unlisted violation for ${rel}, got: ${JSON.stringify(v)}`
        );
      }
    );
  }

  // Missing and malformed manifest
  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      fs.unlinkSync(path.join(root, SPEC_MANIFEST_REL));
    },
    (root) => {
      const v = checkFormalIntegrity(root);
      assert.ok(v.some((x) => x.ruleId === "LP-FORMAL-001" && /Missing formal\/SPEC_MANIFEST\.json/.test(x.message)));
    }
  );
  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(root, SPEC_MANIFEST_REL, "{not-json");
    },
    (root) => {
      const v = checkFormalIntegrity(root);
      assert.ok(v.some((x) => x.ruleId === "LP-FORMAL-001" && /Invalid JSON/.test(x.message)));
    }
  );
});

test("LP-FORMAL-001 .cfg anti-vacuity lints catch missing specs, empty/trivial/commented invariants, and degenerate constants", () => {
  const cases = [
    { name: "missing SPECIFICATION/INIT/NEXT", cfg: "INVARIANTS Inv\n", pattern: /SPECIFICATION/ },
    { name: "INIT FALSE", cfg: "INIT FALSE\nNEXT Next\nINVARIANTS Inv\n", pattern: /INIT FALSE/ },
    { name: "missing INVARIANT/PROPERTY", cfg: "SPECIFICATION Spec\n", pattern: /at least one active INVARIANT or PROPERTY/ },
    { name: "trivial INVARIANT TRUE", cfg: "SPECIFICATION Spec\nINVARIANT TRUE\n", pattern: /Trivial invariant 'TRUE'/ },
    { name: "CONSTRAINT FALSE", cfg: "SPECIFICATION Spec\nCONSTRAINT FALSE\nINVARIANT Inv\n", pattern: /CONSTRAINT containing FALSE/ },
    { name: "commented-out INVARIANT directive", cfg: "SPECIFICATION Spec\n\\* INVARIANT OldInv\nPROPERTY Term\n", pattern: /Commented-out TLC directive/ },
    { name: "commented-out single invariant inside INVARIANTS", cfg: "SPECIFICATION Spec\nINVARIANTS\n  InvA\n  \\* ZeroPcDiskPersistence\n", pattern: /Commented-out entry inside INVARIANTS/ },
    { name: "block-commented PROPERTY directive", cfg: "SPECIFICATION Spec\nINVARIANT Inv\n(* PROPERTY Term *)\n", pattern: /Commented-out TLC directive/ },
    { name: "MaxClock = 0", cfg: "SPECIFICATION Spec\nCONSTANT MaxClock = 0\nINVARIANT Inv\n", pattern: /Degenerate numeric constant/ },
    { name: "MaxGen = -1", cfg: "SPECIFICATION Spec\nCONSTANT MaxGen = -1\nINVARIANT Inv\n", pattern: /Degenerate numeric constant/ },
    { name: "Origins = {}", cfg: "SPECIFICATION Spec\nCONSTANT Origins = {}\nINVARIANT Inv\n", pattern: /Empty set constant/ },
  ];

  for (const { name, cfg, pattern } of cases) {
    const summary = parseCfgSummary(cfg);
    assert.ok(
      summary.issues.some((i) => pattern.test(i.message)),
      `Expected anti-vacuity issue for '${name}', got: ${JSON.stringify(summary.issues)}`
    );
  }

  // Verify checkFormalIntegrity surfaces .cfg anti-vacuity even if manifest is re-synced
  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(root, "formal/SampleModel.cfg", "SPECIFICATION Spec\nCONSTANT MaxClock = 0\nINVARIANTS Inv\n");
      writeFixtureFile(root, SPEC_MANIFEST_REL, `${JSON.stringify(buildSpecManifest(root), null, 2)}\n`);
    },
    (root) => {
      const v = checkFormalIntegrity(root);
      assert.ok(v.some((x) => x.ruleId === "LP-FORMAL-001" && /anti-vacuity failure/.test(x.message)));
    }
  );
});

test("LP-FORMAL-001 blocks unapproved Rust #[ignore] while preserving tight test_vectors allowlist and ignoring strings/comments", () => {
  const badRustCases = [
    ["crates/localpass-core/src/lib.rs", "#[cfg(test)]\nmod tests {\n  #[test]\n  #[ignore]\n  fn skipped() {}\n}\n"],
    ["crates/localpass-core/tests/a.rs", "#[test]\n#[ignore = \"later\"]\nfn skipped() {}\n"],
    ["crates/localpass-core/tests/b.rs", "#[test]\n#[cfg_attr(all(), ignore)]\nfn skipped() {}\n"],
    ["crates/vault/tests/test_vectors.rs", "#[test]\n#[ignore = \"not allowed here\"]\nfn other_test() {}\n"],
    ["crates/vault/tests/test_vectors.rs", "#[test]\n#[ignore]\nfn regenerate_spec_test_vectors() {}\n"],
  ];

  for (const [rel, code] of badRustCases) {
    withTempFixture(
      (root) => {
        createValidFormalFixture(root);
        writeFixtureFile(root, rel, code);
      },
      (root) => {
        const v = checkFormalIntegrity(root);
        assert.ok(
          v.some((x) => x.ruleId === "LP-FORMAL-001" && /Rust test-skip attribute/.test(x.message)),
          `Expected Rust skip violation in ${rel}, got: ${JSON.stringify(v)}`
        );
      }
    );
  }

  // Allowed case + comments/string literals must pass
  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(
        root,
        "crates/vault/tests/test_vectors.rs",
        "// #[ignore] in comment\nlet s = \"#[ignore]\";\n#[test]\n#[ignore = \"writes spec/test-vectors.json when explicitly requested\"]\nfn regenerate_spec_test_vectors() {}\n"
      );
    },
    (root) => {
      assert.deepEqual(checkFormalIntegrity(root), []);
    }
  );
});

test("LP-FORMAL-001 blocks JS/TS test skips/only/todo while allowing { skip: false }, t.skip(), and string fixtures", () => {
  const badJsCases = [
    ["extension/tests/a.test.ts", "test.skip('x', () => {});\n"],
    ["extension/tests/b.test.ts", "it.skip('x', () => {});\n"],
    ["extension/tests/c.test.ts", "describe.skip('x', () => {});\n"],
    ["extension/tests/d.test.ts", "test.only('x', () => {});\n"],
    ["extension/tests/e.test.ts", "test.todo('x');\n"],
    ["scripts/foo.test.mjs", "test('x', { skip: true }, () => {});\n"],
    ["formal/conformance/bar.test.mjs", "test('x', { skip: 'later' }, () => {});\n"],
  ];

  for (const [rel, code] of badJsCases) {
    withTempFixture(
      (root) => {
        createValidFormalFixture(root);
        writeFixtureFile(root, rel, code);
      },
      (root) => {
        const v = checkFormalIntegrity(root);
        assert.ok(
          v.some((x) => x.ruleId === "LP-FORMAL-001" && /JS\/TS test/.test(x.message)),
          `Expected JS/TS skip violation in ${rel}, got: ${JSON.stringify(v)}`
        );
      }
    );
  }

  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(
        root,
        "scripts/ok.test.mjs",
        "// test.skip('commented', () => {});\nconst snippet = \"test.skip('str', () => {}) { skip: true }\";\ntest('ok', { skip: false }, (t) => { t.skip('host unavailable'); });\n"
      );
    },
    (root) => {
      assert.deepEqual(checkFormalIntegrity(root), []);
    }
  );
});

test("LP-FORMAL-001 blocks Android @Ignore / @Disabled annotations while ignoring strings/comments", () => {
  const badAndroidCases = [
    ["android/app/src/test/java/com/localpass/app/A.kt", "@Ignore\nfun skipped() {}\n"],
    ["android/app/src/test/java/com/localpass/app/B.kt", "@Ignore(\"flaky\")\nfun skipped() {}\n"],
    ["android/app/src/test/java/com/localpass/app/C.kt", "@org.junit.Ignore\nfun skipped() {}\n"],
    ["android/app/src/androidTest/java/com/localpass/app/D.kt", "@Disabled\nfun skipped() {}\n"],
    ["android/app/src/androidTest/java/com/localpass/app/E.kt", "@org.junit.jupiter.api.Disabled\nfun skipped() {}\n"],
  ];

  for (const [rel, code] of badAndroidCases) {
    withTempFixture(
      (root) => {
        createValidFormalFixture(root);
        writeFixtureFile(root, rel, code);
      },
      (root) => {
        const v = checkFormalIntegrity(root);
        assert.ok(
          v.some((x) => x.ruleId === "LP-FORMAL-001" && /Android test-skip annotation/.test(x.message)),
          `Expected Android skip violation in ${rel}, got: ${JSON.stringify(v)}`
        );
      }
    );
  }

  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(
        root,
        "android/app/src/test/java/com/localpass/app/Ok.kt",
        "// @Ignore in comment\nval s = \"@Disabled\"\nfun ok() {}\n"
      );
    },
    (root) => {
      assert.deepEqual(checkFormalIntegrity(root), []);
    }
  );
});

test("LP-FORMAL-001 rejects missing check-spec-change-gate.mjs or labeled/unlabeled trigger in ci.yml", () => {
  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(
        root,
        ".github/workflows/ci.yml",
        VALID_CI_YML.replace("types: [opened, synchronize, reopened, labeled, unlabeled]\n", "")
      );
    },
    (root) => {
      const v = checkFormalIntegrity(root);
      assert.ok(v.some((x) => x.ruleId === "LP-FORMAL-001" && /labeled.*unlabeled/.test(x.message)));
    }
  );

  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(
        root,
        ".github/workflows/ci.yml",
        VALID_CI_YML.replace("scripts/check-spec-change-gate.mjs", "scripts/noop.mjs")
      );
    },
    (root) => {
      const v = checkFormalIntegrity(root);
      assert.ok(v.some((x) => x.ruleId === "LP-FORMAL-001" && /check-spec-change-gate\.mjs/.test(x.message)));
    }
  );
});

test("update-spec-manifest.mjs --check detects drift and regenerates cleanly", () => {
  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(root, "formal/SampleModel.tla", "---- MODULE SampleModel ----\nVARIABLE y\n====\n");
    },
    (root) => {
      const stale = spawnSync(process.execPath, [UPDATE_MANIFEST_SCRIPT, "--root", root, "--check"], {
        encoding: "utf8",
      });
      assert.equal(stale.status, 1);
      assert.match(stale.stderr, /changed:\s+formal\/SampleModel\.tla/);

      const regen = spawnSync(process.execPath, [UPDATE_MANIFEST_SCRIPT, "--root", root], {
        encoding: "utf8",
      });
      assert.equal(regen.status, 0);

      const ok = spawnSync(process.execPath, [UPDATE_MANIFEST_SCRIPT, "--root", root, "--check"], {
        encoding: "utf8",
      });
      assert.equal(ok.status, 0);
    }
  );
});

test("check-spec-change-gate.mjs enforces Two-Surface Boundary Gate, label approval, rename tracking, and receipt diffs", () => {
  assert.equal(isProtectedTcbPath("formal/LocalPassProtocol.tla"), true);
  assert.equal(isProtectedTcbPath("formal/SPEC_MANIFEST.json"), true);
  assert.equal(isProtectedTcbPath("scripts/guardrails/formal.mjs"), true);
  assert.equal(isProtectedTcbPath("scripts/guardrails.mjs"), true);
  assert.equal(isProtectedTcbPath("scripts/guardrails.test.mjs"), true);
  assert.equal(isProtectedTcbPath("scripts/update-spec-manifest.mjs"), true);
  assert.equal(isProtectedTcbPath("scripts/check-spec-change-gate.mjs"), true);
  assert.equal(isProtectedTcbPath(".github/workflows/ci.yml"), true);
  assert.equal(isProtectedTcbPath("crates/localpass-core/src/lib.rs"), false);

  assert.deepEqual(
    [...extractLabelNames(JSON.stringify([{ name: "priority:p0" }, { name: ALLOW_SPEC_CHANGE_LABEL }]))].sort(),
    [ALLOW_SPEC_CHANGE_LABEL, "priority:p0"]
  );

  const delta = computeCfgDelta(
    "SPECIFICATION Spec\nCONSTANT MaxClock = 3\nINVARIANTS InvA InvB\n",
    "SPECIFICATION Spec\nCONSTANT MaxClock = 5\nINVARIANTS InvA InvC\nPROPERTY Term\n"
  );
  assert.deepEqual(delta.invariantsAdded, ["InvC"]);
  assert.deepEqual(delta.invariantsRemoved, ["InvB"]);
  assert.deepEqual(delta.propertiesAdded, ["Term"]);
  assert.deepEqual(delta.constantsModified, [{ name: "MaxClock", oldValue: "3", newValue: "5" }]);

  withTempFixture(
    (root) => {
      createValidFormalFixture(root);
      writeFixtureFile(root, "src/app.txt", "v1\n");
      runGit(["init"], root);
      runGit(["config", "user.email", "ci@example.invalid"], root);
      runGit(["config", "user.name", "CI Test"], root);
      runGit(["add", "."], root);
      runGit(["commit", "-m", "base"], root);
    },
    (root) => {
      const baseSha = runGit(["rev-parse", "HEAD"], root);

      // 1) Non-TCB change without label passes
      writeFixtureFile(root, "src/app.txt", "v2\n");
      runGit(["add", "src/app.txt"], root);
      runGit(["commit", "-m", "non-tcb"], root);
      const nonTcbSha = runGit(["rev-parse", "HEAD"], root);
      const nonTcbRes = evaluateSpecChangeGate({
        event: "pull_request",
        base: baseSha,
        head: nonTcbSha,
        labels: new Set(),
        repoRoot: root,
      });
      assert.equal(nonTcbRes.ok, true);
      assert.equal(nonTcbRes.protectedChanges.length, 0);

      // 2) Protected TCB edit (cfg + manifest) without label fails and writes blocked summary
      writeFixtureFile(
        root,
        "formal/SampleModel.cfg",
        "SPECIFICATION Spec\nCONSTANTS\n    MaxClock = 4\n    Origins = {\"https://bank.example\"}\nINVARIANTS\n    Inv\n    Inv2\n"
      );
      writeFixtureFile(root, SPEC_MANIFEST_REL, `${JSON.stringify(buildSpecManifest(root), null, 2)}\n`);
      runGit(["add", "formal/SampleModel.cfg", SPEC_MANIFEST_REL], root);
      runGit(["commit", "-m", "spec change"], root);
      const specSha = runGit(["rev-parse", "HEAD"], root);

      const blockedSummaryPath = path.join(root, "summary-blocked.md");
      const blockedRes = evaluateSpecChangeGate({
        event: "pull_request",
        base: baseSha,
        head: specSha,
        labels: new Set(),
        repoRoot: root,
        stepSummaryPath: blockedSummaryPath,
      });
      assert.equal(blockedRes.ok, false);
      assert.match(blockedRes.error, /allow-spec-change/);
      assert.match(fs.readFileSync(blockedSummaryPath, "utf8"), /BLOCKED/);

      // 3) Same PR with allow-spec-change label passes and emits SHA-256 + .cfg delta receipt
      const approvedSummaryPath = path.join(root, "summary-approved.md");
      const approvedRes = evaluateSpecChangeGate({
        event: "pull_request",
        base: baseSha,
        head: specSha,
        labels: new Set([ALLOW_SPEC_CHANGE_LABEL]),
        repoRoot: root,
        stepSummaryPath: approvedSummaryPath,
      });
      assert.equal(approvedRes.ok, true);
      const summaryMd = fs.readFileSync(approvedSummaryPath, "utf8");
      assert.match(summaryMd, /APPROVED/);
      assert.match(summaryMd, /[0-9a-f]{64}` -> `[0-9a-f]{64}/);
      assert.match(summaryMd, /\+ INVARIANT `Inv2`/);
      assert.match(summaryMd, /~ CONSTANT `MaxClock`: `2` -> `4`/);

      // 4) Rename out of protected path is still caught
      runGit(["mv", "formal/conformance/adapters/sample.mjs", "moved-sample.mjs"], root);
      runGit(["commit", "-m", "rename protected"], root);
      const renameSha = runGit(["rev-parse", "HEAD"], root);
      const renameRes = evaluateSpecChangeGate({
        event: "pull_request",
        base: specSha,
        head: renameSha,
        labels: new Set(),
        repoRoot: root,
      });
      assert.equal(renameRes.ok, false);
      assert.match(renameRes.error, /formal\/conformance\/adapters\/sample\.mjs -> moved-sample\.mjs/);

      // 5) Non-PR event skips cleanly; missing/bad base SHA fails closed via CLI
      const pushRes = evaluateSpecChangeGate({
        event: "push",
        base: "",
        head: specSha,
        labels: new Set(),
        repoRoot: root,
      });
      assert.equal(pushRes.ok, true);
      assert.equal(pushRes.skipped, true);

      const failClosed = spawnSync(
        process.execPath,
        [GATE_SCRIPT, "--event", "pull_request", "--base", "deadbeef", "--head", specSha, "--repo-root", root],
        { encoding: "utf8" }
      );
      assert.equal(failClosed.status, 1);
      assert.match(failClosed.stderr, /FAIL/);
    }
  );
});
