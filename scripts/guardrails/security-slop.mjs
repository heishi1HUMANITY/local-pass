import fs from "node:fs";
import path from "node:path";
import { validateHygiene } from "../../formal/conformance/hygiene.mjs";
import { validateSchema } from "../../formal/conformance/schema.mjs";
import {
  ANDROID_SRC_EXTS,
  DEFAULT_ROOT,
  EXT_SRC_EXTS,
  createReporter,
  lineNumberAt,
  scanLines,
  scanMultiLine,
  stripKotlinComments,
  stripKotlinImports,
  stripPsComments,
  stripRustComments,
  stripRustTestSection,
  stripTsComments,
  walkFiles,
} from "./shared.mjs";

// ---------------------------------------------------------------------------
// LP-SLOP-001: Ban Raw Timers, Stdout Leaks, Stubs & Excuse Comments
// ---------------------------------------------------------------------------
export function checkAntiSlopRules(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const extFiles = walkFiles(path.join(root, "extension", "src"), EXT_SRC_EXTS);
  for (const file of extFiles) {
    const rel = path.relative(root, file).replace(/\\/g, "/");
    if (rel === "extension/src/shared/timers.ts") continue;
    const cleaned = stripTsComments(fs.readFileSync(file, "utf8"));
    scanMultiLine(
      addViolation,
      file,
      cleaned,
      [
        { regex: /\bsetTimeout\b/g, message: "Direct setTimeout() is prohibited outside shared/timers.ts." },
        { regex: /\bsetInterval\b/g, message: "Direct setInterval() is prohibited outside shared/timers.ts." },
      ],
      "LP-SLOP-001",
      "Use event-driven promises or UI-only helpers in extension/src/shared/timers.ts."
    );
  }

  const rustProdFiles = walkFiles(path.join(root, "crates"), [".rs"]).filter((f) => {
    const rel = path.relative(root, f).replace(/\\/g, "/");
    return rel.includes("/src/") && !rel.startsWith("crates/e2e-tests/");
  });

  const allowedAllowUnsafeFiles = new Set([
    "crates/pc-helper/src/keystore.rs",
    "crates/mobile-ffi/src/lib.rs",
    "crates/mobile-ffi/src/error.rs",
    "crates/extension-wasm/src/lib.rs",
  ]);

  for (const file of rustProdFiles) {
    const rel = path.relative(root, file).replace(/\\/g, "/");
    const prodNoComments = stripRustComments(stripRustTestSection(fs.readFileSync(file, "utf8")));

    scanMultiLine(
      addViolation,
      file,
      prodNoComments,
      [
        { regex: /\b(?:std\s*::\s*)?thread\s*::\s*sleep(?:_ms)?\b/g, message: "Blocking std::thread::sleep in production Rust code is prohibited." },
        { regex: /\buse\s+std\s*::\s*thread\s*::\s*\{[^}]*\bsleep\b/g, message: "Importing std::thread::sleep in production Rust code is prohibited." },
        { regex: /\btodo\s*!\s*[(\[{]/g, message: "Unfinished todo!() macro is prohibited in production code." },
        { regex: /\bunimplemented\s*!\s*[(\[{]/g, message: "unimplemented!() macro is prohibited in production code." },
        { regex: /\bdbg\s*!\s*[(\[{]/g, message: "dbg!() macro is prohibited in production code." },
      ],
      "LP-SLOP-001",
      "Replace blocking sleeps/debug macros with async channels, proper error returns, or tracing::debug!."
    );

    const isCodegenOrPhoneSimCli =
      (rel.startsWith("crates/phone-sim/") && rel.endsWith("/main.rs")) ||
      rel.endsWith("/bin/uniffi_bindgen.rs") ||
      rel.endsWith("/bin/export_ts_types.rs") ||
      rel.endsWith("/bin/wasm_bindgen_cli.rs");
    if (!isCodegenOrPhoneSimCli && (rel.startsWith("crates/pc-helper/") || rel.startsWith("crates/localpass-core/") || rel.startsWith("crates/localpass-transport/") || rel.startsWith("crates/vault/") || rel.startsWith("crates/mobile-ffi/") || rel.startsWith("crates/extension-wasm/"))) {
      scanMultiLine(
        addViolation,
        file,
        prodNoComments,
        [
          { regex: /\bprintln\s*!\s*[(\[{]/g, message: "println!() in production crate modules (including pc-helper/src/main.rs) risks corrupting Native Messaging stdout framing." },
          { regex: /\bprint\s*!\s*[(\[{]/g, message: "print!() in production crate modules (including pc-helper/src/main.rs) risks corrupting Native Messaging stdout framing." },
        ],
        "LP-SLOP-001",
        "Use tracing::* (stderr) or explicit Write targets instead of stdout println!/print!."
      );
    }

    if (rel !== "crates/pc-helper/src/keystore.rs") {
      scanMultiLine(
        addViolation,
        file,
        prodNoComments,
        [
          { regex: /\bunsafe\s*\{/g, message: "Hand-written unsafe blocks are prohibited outside audited DPAPI FFI in crates/pc-helper/src/keystore.rs." },
          { regex: /\bunsafe\s+(?:fn|impl|trait|extern)\b|\bunsafe\s*\(/g, message: "Hand-written unsafe fn/impl/trait/extern/attribute declarations are prohibited in production Rust crates." },
        ],
        "LP-SLOP-001",
        "Keep production Rust crates free of hand-written unsafe; rely solely on audited DPAPI FFI and proc-macro bridges."
      );
    } else {
      const keystoreUnsafeBlocks = prodNoComments.match(/\bunsafe\s*\{/g) ?? [];
      if (keystoreUnsafeBlocks.length > 4 || /\bunsafe\s+(?:fn|impl|trait|extern)\b|\bunsafe\s*\(/.test(prodNoComments)) {
        addViolation(
          "LP-SLOP-001",
          file,
          1,
          "crates/pc-helper/src/keystore.rs exceeded the 4 audited DPAPI unsafe { ... } blocks.",
          "Keep unsafe in keystore.rs strictly bounded to the 4 audited DPAPI FFI blocks."
        );
      }
    }

    if (!allowedAllowUnsafeFiles.has(rel)) {
      scanMultiLine(
        addViolation,
        file,
        prodNoComments,
        [
          { regex: /\b(?:allow|expect)\s*\([^)]*\bunsafe_code\b[^)]*\)/g, message: "#[allow(unsafe_code)] / #[expect(unsafe_code)] is prohibited outside the 4 audited FFI/WASM/DPAPI sites." },
        ],
        "LP-SLOP-001",
        "Keep workspace unsafe_code = \"deny\" intact without #[allow(unsafe_code)] or #[expect(unsafe_code)]."
      );
    }
  }

  const allProdFiles = [
    ...rustProdFiles,
    ...walkFiles(path.join(root, "extension", "src"), EXT_SRC_EXTS),
    ...walkFiles(path.join(root, "android", "app", "src", "main"), ANDROID_SRC_EXTS),
  ];

  for (const file of allProdFiles) {
    const raw = fs.readFileSync(file, "utf8");
    const content = file.endsWith(".rs") ? stripRustTestSection(raw) : raw;
    scanLines(
      addViolation,
      file,
      content,
      [
        { regex: /(?:\/\/|\/\*)\s*(?:HACK|FIXME|XXX):/, message: "Hack/workaround marker comments (HACK:/FIXME:/XXX:) are prohibited." },
        { regex: /(?:\/\/|\/\*).*?\b(?:temporary hack|sleep to wait|workaround)\b/i, message: "Workaround/excuse comment detected; fix root cause or enforce via lint." },
      ],
      "LP-SLOP-001",
      "Resolve the underlying design issue rather than documenting a workaround in comments."
    );
  }
  return violations;
}


// ---------------------------------------------------------------------------
// LP-SEC-004: Conformance Fixture, Scenario & Runner Hygiene
// ---------------------------------------------------------------------------
const RUNNER_SYNTHETIC_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "example", "test", "invalid"]);
const RUNNER_SYNTHETIC_SUFFIXES = [".example", ".example.com", ".example.org", ".example.net", ".test", ".invalid", ".local"];

function isSyntheticRunnerHost(host) {
  const lower = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (RUNNER_SYNTHETIC_HOSTS.has(lower)) return true;
  return RUNNER_SYNTHETIC_SUFFIXES.some((suffix) => lower.endsWith(suffix));
}

export function checkConformanceHygiene(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const conformanceDir = path.join(root, "formal", "conformance");
  const remediation =
    "Use synthetic IDs/hosts (.example/.invalid) and omit secret keys/values in formal/conformance/ artifacts.";

  const fixturesDir = path.join(conformanceDir, "fixtures");
  for (const file of walkFiles(fixturesDir, [".json"])) {
    let data;
    try {
      data = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (err) {
      addViolation("LP-SEC-004", file, 1, `Invalid JSON in conformance fixture: ${err.message}`, remediation);
      continue;
    }

    const base = path.basename(file);
    const isIntentionalHygieneNeg =
      base.startsWith("neg-hygiene-") && data?.metadata?.expectedPhase === "hygiene";
    const isIntentionalSchemaNeg =
      base.startsWith("neg-schema-") && data?.metadata?.expectedPhase === "schema";
    if (!isIntentionalHygieneNeg && !isIntentionalSchemaNeg) {
      const hygiene = validateHygiene(data);
      for (const v of hygiene.violations) {
        addViolation("LP-SEC-004", file, 1, `[${v.rule}] ${v.path}: ${v.message}`, remediation);
      }
    }

    if (!isIntentionalSchemaNeg) {
      const schema = validateSchema(data);
      for (const e of schema.errors) {
        addViolation("LP-SEC-004", file, 1, `[SCHEMA] ${e.path}: ${e.message}`, remediation);
      }
    }
  }

  const scenariosDir = path.join(conformanceDir, "scenarios");
  for (const file of walkFiles(scenariosDir, [".json"])) {
    let bundle;
    try {
      bundle = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (err) {
      addViolation("LP-SEC-004", file, 1, `Invalid JSON in conformance scenario bundle: ${err.message}`, remediation);
      continue;
    }

    const bundleHygiene = validateHygiene(bundle);
    for (const v of bundleHygiene.violations) {
      addViolation("LP-SEC-004", file, 1, `[${v.rule}] ${v.path}: ${v.message}`, remediation);
    }

    if (Array.isArray(bundle?.scenarios)) {
      for (let i = 0; i < bundle.scenarios.length; i++) {
        const trace = bundle.scenarios[i]?.trace;
        const schema = validateSchema(trace);
        for (const e of schema.errors) {
          addViolation(
            "LP-SEC-004",
            file,
            1,
            `[SCHEMA] scenarios[${i}].trace.${e.path}: ${e.message}`,
            remediation
          );
        }
      }
    }
  }

  const runnersDir = path.join(conformanceDir, "runners");
  const runnerSecretPatterns = [
    { regex: /\bLPBK[-_A-Za-z0-9]{8,}\b/i, message: "Conformance runner must not embed LPBK recovery key literals." },
    { regex: /\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*\b/i, message: "Conformance runner must not embed raw Bearer token literals." },
    { regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/, message: "Conformance runner must not embed JWT literals." },
    { regex: /-----BEGIN\s+[A-Z0-9 ]+-----/, message: "Conformance runner must not embed PEM key/certificate headers." },
  ];
  for (const file of walkFiles(runnersDir, [".mjs", ".js"])) {
    const content = fs.readFileSync(file, "utf8");
    scanLines(addViolation, file, content, runnerSecretPatterns, "LP-SEC-004", remediation);

    const lines = content.split(/\r?\n/);
    const urlRegex = /\bhttps?:\/\/([^\s/:?#"'`]+)(?::\d+)?(?:[/?#][^\s"'`]*)?/gi;
    for (let i = 0; i < lines.length; i++) {
      urlRegex.lastIndex = 0;
      let match;
      while ((match = urlRegex.exec(lines[i])) !== null) {
        if (!isSyntheticRunnerHost(match[1])) {
          addViolation(
            "LP-SEC-004",
            file,
            i + 1,
            `Conformance runner contains non-synthetic URL host "${match[1]}".`,
            remediation
          );
        }
      }
    }
  }

  const expectedTracesPath = path.join(conformanceDir, "runners", "android", "expected-traces.json");
  if (fs.existsSync(expectedTracesPath)) {
    try {
      const expectedData = JSON.parse(fs.readFileSync(expectedTracesPath, "utf8"));
      const hygiene = validateHygiene(expectedData);
      for (const v of hygiene.violations) {
        addViolation("LP-SEC-004", expectedTracesPath, 1, `[${v.rule}] ${v.path}: ${v.message}`, remediation);
      }
    } catch (err) {
      addViolation(
        "LP-SEC-004",
        expectedTracesPath,
        1,
        `Invalid JSON in expected-traces.json: ${err.message}`,
        remediation
      );
    }
  }

  return violations;
}

// ---------------------------------------------------------------------------
// LP-SEC-005: CSPRNG & Test-RNG Production Guardrail
// ---------------------------------------------------------------------------
export function checkCsprngAndTestRngGuardrails(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const tsRemediation =
    "Use crypto.getRandomValues() for production randomness and never import or re-export test RNG hooks in extension/src/.";
  const ktRemediation =
    "Use OS-seeded java.security.SecureRandom for production randomness and never import or reference java.util.Random, kotlin.random.Random, or test RNG hooks in android/app/src/main/.";

  const extSrcDir = path.join(root, "extension", "src");
  const extFiles = walkFiles(extSrcDir, EXT_SRC_EXTS);
  const tsPatterns = [
    {
      regex: /\bMath\s*\??\.\s*random\b/g,
      message: "Non-cryptographic Math.random is prohibited in production extension code.",
    },
    {
      regex: /\bMath\s*(?:\?\.\s*)?\[\s*["'`]random["'`]\s*\]/g,
      message: "Bracket-indexed Math['random'] is prohibited in production extension code.",
    },
    {
      regex: /\{[^}]*\brandom\b[^}]*\}\s*=\s*(?:(?:globalThis|self|window)\s*\??\.\s*)?Math\b/g,
      message: "Destructuring/aliasing Math.random is prohibited in production extension code.",
    },
    {
      regex: /\bReflect\s*\.\s*get\s*\(\s*(?:(?:globalThis|self|window)\s*\??\.\s*)?Math\s*,\s*["'`]random["'`]\s*\)/g,
      message: "Reflect.get(Math, 'random') is prohibited in production extension code.",
    },
    {
      regex: /\b(?:TestRng|DeterministicRng|setTestRng|withTestRng)\b/g,
      message: "Deterministic test RNG hooks are prohibited in production extension code.",
    },
    {
      regex: /["'][^"']*test-rng[^"']*["']|\btest-rng\b/g,
      message: "Test RNG module references ('test-rng') are prohibited in production extension code.",
    },
    {
      regex: /(?:import|export)\b[^;\r\n]*\bfrom\s+["'][^"']*(?:^|[/.])(?:tests|src\/test)(?:\/|["'])/g,
      message: "Production extension code must not import or re-export from tests/ or src/test/.",
    },
    {
      regex: /\b(?:import|require)\s*\(\s*["'][^"']*(?:^|[/.])(?:tests|src\/test)(?:\/|["'])\s*\)/g,
      message: "Production extension code must not dynamically import or require from tests/ or src/test/.",
    },
  ];

  for (const file of extFiles) {
    const cleaned = stripTsComments(fs.readFileSync(file, "utf8"));
    scanMultiLine(addViolation, file, cleaned, tsPatterns, "LP-SEC-005", tsRemediation);
  }

  const androidMainDir = path.join(root, "android", "app", "src", "main");
  const ktFiles = walkFiles(androidMainDir, ANDROID_SRC_EXTS);
  const ktBasePatterns = [
    {
      regex: /\bjava\.util\.Random\b/g,
      message: "java.util.Random (direct, aliased, or qualified) is prohibited in production Android code.",
    },
    {
      regex: /\bkotlin\.random\.Random\b/g,
      message: "kotlin.random.Random (direct, aliased, or qualified) is prohibited in production Android code.",
    },
    {
      regex: /\bRandom\.Default\b/g,
      message: "kotlin.random.Random.Default is prohibited in production Android code.",
    },
    {
      regex: /\b(?:java\.util\.concurrent\.)?ThreadLocalRandom\b/g,
      message: "ThreadLocalRandom is non-cryptographic and prohibited in production Android code.",
    },
    {
      regex: /\b(?:java\.util\.)?SplittableRandom\b/g,
      message: "SplittableRandom is non-cryptographic and prohibited in production Android code.",
    },
    {
      regex: /\b(?:java\.util\.random\.)?RandomGenerator(?:Factory)?\b/g,
      message: "java.util.random.RandomGenerator is prohibited in production Android code; use SecureRandom.",
    },
    {
      regex: /\bXorWowRandom\b/g,
      message: "XorWowRandom is non-cryptographic and prohibited in production Android code.",
    },
    {
      regex: /\b(?:java\.lang\.)?Math\s*(?:\.|::)\s*random\b/g,
      message: "Math.random is non-cryptographic and prohibited in production Android code.",
    },
    {
      regex: /\b(?:TestRng|DeterministicRng|setTestRng|withTestRng)\b/g,
      message: "Deterministic test RNG hooks are prohibited in production Android code.",
    },
    {
      regex: /test-rng/g,
      message: "Test RNG references ('test-rng') are prohibited in production Android code.",
    },
    {
      regex: /^[ \t]*import[ \t]+[^\r\n]*(?:\.test\.|tests\/|src\/test\/)/gm,
      message: "Production Android code must not import from test packages or test directories.",
    },
    {
      regex: /:\s*(?:java\.security\.)?SecureRandom\s*\(|object\s*:\s*(?:java\.security\.)?SecureRandom\b/g,
      message: "Subclassing SecureRandom is prohibited in production Android code.",
    },
    {
      regex: /\.setSeed\s*\(|\b(?:java\.security\.)?SecureRandom\s*\(\s*[^)\s]/g,
      message: "Seeding SecureRandom (setSeed or non-empty constructor arguments) is prohibited in production Android code.",
    },
    {
      regex: /\bgenerateWithRandom\s*\(/g,
      message: "Calling generateWithRandom(...) is prohibited in production Android code.",
    },
  ];

  for (const file of ktFiles) {
    const cleaned = stripKotlinComments(fs.readFileSync(file, "utf8"));
    const patterns = [...ktBasePatterns, {
      regex: /\b(?:generateForTest|generateWithByteSourceForTest|[A-Za-z0-9_]*ForTest)\s*\(/g,
      message: "Calling *ForTest(...) helpers is prohibited in production Android code.",
    }];
    if (/^[ \t]*import[ \t]+java\.util\.\*/m.test(cleaned)) {
      patterns.push({
        regex: /\bRandom\s*(?:\(|::|\.)|:\s*Random\b/g,
        message: "Wildcard import java.util.* with Random usage is prohibited in production Android code.",
      });
    }
    if (/^[ \t]*import[ \t]+kotlin\.random\.\*/m.test(cleaned)) {
      patterns.push({
        regex: /\bRandom\b/g,
        message: "Wildcard import kotlin.random.* with Random usage is prohibited in production Android code.",
      });
    }
    scanMultiLine(addViolation, file, cleaned, patterns, "LP-SEC-005", ktRemediation);
  }

  const rustRngFiles = walkFiles(path.join(root, "crates"), [".rs"]).filter((f) => {
    const rel = path.relative(root, f).replace(/\\/g, "/");
    return rel.includes("/src/") && !rel.startsWith("crates/e2e-tests/");
  });
  const rustRngPatterns = [
    {
      regex: /\b(?:SmallRng|StdRng|StepRng|SeedableRng|ThreadRng|TestRng|DeterministicRng|MockRng|ChaCha\d*Rng|XorShiftRng|Pcg\d*(?:Mcg)?|Hc128Rng|Isaac(?:64)?Rng|fastrand|oorandom|rand_(?:chacha|pcg|xorshift|hc|isaac))\b/g,
      message: "Non-CSPRNG, userspace PRNG, or seedable RNG is prohibited in production Rust code.",
    },
    {
      regex: /\b(?:thread_rng|from_seed|seed_from_u64)\b/g,
      message: "thread_rng() / deterministic seed constructors are prohibited in production Rust code; use OsRng.",
    },
    {
      regex: /\brand\s*::\s*(?:random|prelude)\b/g,
      message: "rand::random / rand::prelude is prohibited in production Rust code; use OsRng.",
    },
    {
      regex: /\buse\s+rand\s*::\s*\{[^}]*\brandom\b/g,
      message: "Importing rand::random is prohibited in production Rust code; use OsRng.",
    },
    {
      regex: /(?<!\.)\brandom\s*(?:::<[^>]+>)?\s*\(\s*\)/g,
      message: "Unqualified random() call is prohibited in production Rust code; use OsRng.",
    },
    {
      regex: /\bfor_test\b/g,
      message: "Test-RNG helper ('for_test') is prohibited in production Rust code.",
    },
  ];
  for (const file of rustRngFiles) {
    if (!fs.existsSync(file)) continue;
    const prod = stripRustComments(stripRustTestSection(fs.readFileSync(file, "utf8")));
    scanMultiLine(
      addViolation,
      file,
      prod,
      rustRngPatterns,
      "LP-SEC-005",
      "Use OsRng (and try_fill_bytes() on WASM/password generation) with zero non-OS or test RNG hooks."
    );
  }

  return violations;
}

// ---------------------------------------------------------------------------
// LP-SEC-001: Native Host Installer & Uninstaller Registry / Path Guardrails
// ---------------------------------------------------------------------------
export function checkInstallerGuardrails(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);

  const installPath = path.join(root, "scripts", "install-native-host.ps1");
  if (fs.existsSync(installPath)) {
    const raw = fs.readFileSync(installPath, "utf8");
    const content = stripPsComments(raw);
    if (/\bHKLM:/i.test(content)) {
      addViolation(
        "LP-SEC-001",
        installPath,
        1,
        "install-native-host.ps1 must not touch HKLM:.",
        "Register Native Messaging manifests under HKCU: only."
      );
    }
    if (!/-cnotmatch\b/.test(content) || /(?:^|[^c])-(?:i?not|i)?match\s+['"]\^\[a-p\]\{32\}\$['"]/i.test(content)) {
      addViolation(
        "LP-SEC-001",
        installPath,
        1,
        "install-native-host.ps1 must use case-sensitive -cnotmatch for extension ID validation.",
        "Replace case-insensitive -notmatch/-match/-inotmatch/-imatch with -cnotmatch '^[a-p]{32}$'."
      );
    }
    if (!content.includes("com.localpass.helper.chrome.json") || !content.includes("com.localpass.helper.edge.json")) {
      addViolation(
        "LP-SEC-001",
        installPath,
        1,
        "install-native-host.ps1 must write separate Chrome and Edge manifests.",
        "Use com.localpass.helper.chrome.json and com.localpass.helper.edge.json."
      );
    }
    const iLines = content.split(/\r?\n/);
    for (let i = 0; i < iLines.length; i++) {
      if (/\b(?:Test-Path|Get-Item|Resolve-Path|Set-ItemProperty)\b/.test(iLines[i]) && !/-LiteralPath\b/.test(iLines[i])) {
        addViolation(
          "LP-SEC-001",
          installPath,
          i + 1,
          `Path cmdlet without -LiteralPath in install-native-host.ps1: ${iLines[i].trim()}`,
          "Pass -LiteralPath to Test-Path, Get-Item, Resolve-Path, and Set-ItemProperty."
        );
      }
    }
  }

  const uninstallPath = path.join(root, "scripts", "uninstall-native-host.ps1");
  if (fs.existsSync(uninstallPath)) {
    const uContent = stripPsComments(fs.readFileSync(uninstallPath, "utf8"));
    if (/\bHKLM:/i.test(uContent)) {
      addViolation(
        "LP-SEC-001",
        uninstallPath,
        1,
        "uninstall-native-host.ps1 must not touch HKLM:.",
        "Remove Native Messaging keys from HKCU: only."
      );
    }
    const uLines = uContent.split(/\r?\n/);
    for (let i = 0; i < uLines.length; i++) {
      if (/\b(?:Test-Path|Get-ItemProperty|Remove-Item)\b/.test(uLines[i]) && !/-LiteralPath\b/.test(uLines[i])) {
        addViolation(
          "LP-SEC-001",
          uninstallPath,
          i + 1,
          `Test-Path / Get-ItemProperty / Remove-Item without -LiteralPath in uninstall-native-host.ps1: ${uLines[i].trim()}`,
          "Pass -LiteralPath to all Test-Path, Get-ItemProperty, and Remove-Item calls."
        );
      }
    }
  }
  return violations;
}
