#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const violations = [];

function addViolation(ruleId, filePath, line, message, remediation) {
  const rel = path.relative(ROOT, filePath).replace(/\\/g, "/");
  violations.push({ ruleId, rel, line, message, remediation });
}

function walkFiles(dir, exts, excludeDirs = new Set(["target", "node_modules", "dist", ".test-dist", ".gradle", "build"])) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!excludeDirs.has(entry.name)) {
        results.push(...walkFiles(path.join(dir, entry.name), exts, excludeDirs));
      }
    } else if (exts.some((ext) => entry.name.endsWith(ext))) {
      results.push(path.join(dir, entry.name));
    }
  }
  return results;
}

function stripRustTestSection(content) {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length - 1; i++) {
    const attribute = /^(\s*)#\[cfg\(test\)\]\s*$/.exec(lines[i]);
    if (!attribute) continue;
    const indent = attribute[1];
    let opening = i + 1;
    while (/^\s*#\[/.test(lines[opening] ?? "")) opening++;
    if (!/^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{\s*$/.test(lines[opening] ?? "")) {
      continue;
    }
    // rustfmt places a module's closing brace at the indentation of its declaration.
    const closing = lines.findIndex((line, index) =>
      index > opening && line.trimEnd() === indent + "}");
    if (closing < 0) continue;
    lines.fill("", i, closing + 1);
    i = closing;
  }
  return lines.join("\n");
}

function scanLines(filePath, content, patterns, ruleId, remediation) {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const { regex, message } of patterns) {
      if (regex.test(line)) {
        addViolation(ruleId, filePath, i + 1, message, remediation);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// LP-ARCH-001: Rust Crate Boundary Enforcement
// ---------------------------------------------------------------------------
function checkRustCrateBoundaries() {
  const pcHelperToml = path.join(ROOT, "crates", "pc-helper", "Cargo.toml");
  if (fs.existsSync(pcHelperToml)) {
    const text = fs.readFileSync(pcHelperToml, "utf8");
    const prodSection = text.split("[dev-dependencies]")[0];
    if (/\blocalpass-vault\b/.test(prodSection)) {
      addViolation(
        "LP-ARCH-001",
        pcHelperToml,
        1,
        "pc-helper must never depend on localpass-vault (PC is stateless and stores zero vault data).",
        "Remove localpass-vault from crates/pc-helper/Cargo.toml and pass only FillRequest/FillResponse via Noise_KK."
      );
    }
  }

  const protocolToml = path.join(ROOT, "crates", "protocol", "Cargo.toml");
  if (fs.existsSync(protocolToml)) {
    const text = fs.readFileSync(protocolToml, "utf8");
    const prodSection = text.split("[dev-dependencies]")[0];
    for (const forbidden of ["localpass-vault", "localpass-pc-helper", "localpass-phone-sim"]) {
      if (new RegExp(`\\b${forbidden}\\b`).test(prodSection)) {
        addViolation(
          "LP-ARCH-001",
          protocolToml,
          1,
          `localpass-protocol must stay a pure shared wire crate and cannot depend on ${forbidden}.`,
          `Move shared types into crates/protocol and remove ${forbidden} from crates/protocol/Cargo.toml.`
        );
      }
    }
  }
}

// ---------------------------------------------------------------------------
// LP-ARCH-002 & LP-SEC-001: Browser Extension Boundary & Security Guardrails
// ---------------------------------------------------------------------------
function checkExtensionGuardrails() {
  const manifestPath = path.join(ROOT, "extension", "manifest.json");
  if (fs.existsSync(manifestPath)) {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const allowed = new Set(["nativeMessaging", "activeTab", "tabs"]);
    for (const perm of manifest.permissions ?? []) {
      if (!allowed.has(perm)) {
        addViolation(
          "LP-SEC-001",
          manifestPath,
          1,
          `Forbidden extension permission '${perm}' requested in manifest.json.`,
          "Restrict permissions strictly to ['nativeMessaging', 'activeTab', 'tabs'] (no clipboard or storage)."
        );
      }
    }
    for (const perm of manifest.optional_permissions ?? []) {
      if (perm !== "webNavigation") {
        addViolation(
          "LP-SEC-001",
          manifestPath,
          1,
          `Forbidden optional extension permission '${perm}' requested in manifest.json.`,
          "Restrict optional_permissions to webNavigation for the opt-in password save flow."
        );
      }
    }
    for (const key of ["host_permissions", "optional_host_permissions"]) {
      if (Object.hasOwn(manifest, key)) {
        addViolation(
          "LP-SEC-001",
          manifestPath,
          1,
          `Forbidden host permission declaration '${key}' in manifest.json.`,
          `Remove ${key}; keep URL access scoped to the existing content script matches.`
        );
      }
    }
  }

  const extFiles = walkFiles(path.join(ROOT, "extension", "src"), [".ts"]);
  const nativeMessagingPattern = {
    regex: /\b(?:sendNativeMessage|connectNative)\b/,
    message: "Only the extension background worker may communicate with the native host.",
  };
  const secPatterns = [
    { regex: /\bnavigator\.clipboard\b/, message: "Clipboard access is prohibited; inject credentials directly into DOM inputs." },
    { regex: /\bexecCommand\b/, message: "document.execCommand is prohibited; use native HTMLInputElement value setter." },
    { regex: /\bchrome\.storage\b/, message: "chrome.storage is prohibited to prevent credential or secret persistence." },
    { regex: /\blocalStorage\b/, message: "localStorage is prohibited in extension code." },
    { regex: /\bsessionStorage\b/, message: "sessionStorage is prohibited in extension code." },
    { regex: /\bindexedDB\b/, message: "indexedDB is prohibited in extension code." },
    { regex: /\.innerHTML\s*=/, message: "innerHTML assignment is prohibited; construct DOM nodes via createElement/textContent." },
    { regex: /\.outerHTML\s*=/, message: "outerHTML assignment is prohibited." },
    { regex: /\beval\s*\(/, message: "eval() is prohibited in MV3 extension code." },
    { regex: /\bnew\s+Function\b/, message: "Dynamic code evaluation via new Function is prohibited." },
  ];

  for (const file of extFiles) {
    const text = fs.readFileSync(file, "utf8");
    const rel = path.relative(ROOT, file).replace(/\\/g, "/");

    scanLines(
      file,
      text,
      secPatterns,
      "LP-SEC-001",
      "Use direct DOM native value setter, chrome.runtime messaging, and createElement/textContent."
    );

    if (rel.startsWith("extension/src/content")) {
      scanLines(
        file,
        text,
        [
          { regex: /from\s+["'][^"']*(background|popup)/, message: "Content scripts must not import background or popup modules." },
          nativeMessagingPattern,
          { regex: /\bchrome\.tabs\b/, message: "Content scripts must not access chrome.tabs; derive tab origin in background." },
        ],
        "LP-ARCH-002",
        "Route requests through background.ts via chrome.runtime.sendMessage."
      );
    }

    if (rel.startsWith("extension/src/background")) {
      scanLines(
        file,
        text,
        [
          { regex: /from\s+["'][^"']*(content|popup)/, message: "Background worker must not import content or popup modules." },
          { regex: /\bdocument\./, message: "Service worker must not reference DOM document." },
          { regex: /\bwindow\./, message: "Service worker must not reference window." },
        ],
        "LP-ARCH-002",
        "Keep DOM logic in content.ts and use globalThis/chrome APIs in background."
      );
    }

    if (rel.startsWith("extension/src/popup/")) {
      scanLines(
        file,
        text,
        [
          { regex: /from\s+["'][^"']*content/, message: "Popup scripts must not import content script modules." },
          nativeMessagingPattern,
        ],
        "LP-ARCH-002",
        "Send structured BackgroundRequest messages to background.ts."
      );
    }
  }
}

// ---------------------------------------------------------------------------
// LP-SEC-002: Android Keystore & Backup Invariants
// ---------------------------------------------------------------------------
function checkAndroidInvariants() {
  const manifestPath = path.join(ROOT, "android", "app", "src", "main", "AndroidManifest.xml");
  if (fs.existsSync(manifestPath)) {
    const xml = fs.readFileSync(manifestPath, "utf8");
    if (!/android:allowBackup="false"/.test(xml)) {
      addViolation(
        "LP-SEC-002",
        manifestPath,
        1,
        'AndroidManifest.xml must enforce android:allowBackup="false".',
        'Set android:allowBackup="false" on <application> to prevent cloud backup of vault/keys.'
      );
    }
    if (!/android:dataExtractionRules="@xml\/data_extraction_rules"/.test(xml)) {
      addViolation(
        "LP-SEC-002",
        manifestPath,
        1,
        'AndroidManifest.xml must bind android:dataExtractionRules="@xml/data_extraction_rules".',
        "Reference @xml/data_extraction_rules to block cloud/D2D extraction."
      );
    }
    if (!/android:fullBackupContent="@xml\/backup_rules"/.test(xml)) {
      addViolation(
        "LP-SEC-002",
        manifestPath,
        1,
        'AndroidManifest.xml must bind android:fullBackupContent="@xml/backup_rules".',
        "Reference @xml/backup_rules for legacy backup exclusion."
      );
    }
  }

  const keystorePath = path.join(ROOT, "android", "app", "src", "main", "java", "com", "localpass", "app", "crypto", "KeystoreManager.kt");
  if (fs.existsSync(keystorePath)) {
    const kt = fs.readFileSync(keystorePath, "utf8");
    if (!/AUTH_BIOMETRIC_STRONG/.test(kt)) {
      addViolation(
        "LP-SEC-002",
        keystorePath,
        1,
        "Device KEK must require Class 3 strong biometrics (AUTH_BIOMETRIC_STRONG).",
        "Specify KeyProperties.AUTH_BIOMETRIC_STRONG in setUserAuthenticationParameters."
      );
    }
    if (!/setUserAuthenticationParameters\s*\(\s*0\s*,/.test(kt)) {
      addViolation(
        "LP-SEC-002",
        keystorePath,
        1,
        "Device KEK must enforce timeout = 0 (per-operation biometric authorization).",
        "Pass 0 as the timeout parameter to setUserAuthenticationParameters(0, ...)."
      );
    }
  }

  const mainActivityPath = path.join(ROOT, "android", "app", "src", "main", "java", "com", "localpass", "app", "MainActivity.kt");
  if (fs.existsSync(mainActivityPath)) {
    const kt = fs.readFileSync(mainActivityPath, "utf8");
    if (!/FLAG_SECURE/.test(kt)) {
      addViolation("LP-SEC-002", mainActivityPath, 1, "FLAG_SECURE is required.",
        "Protect the approval and vault UI with WindowManager.LayoutParams.FLAG_SECURE.");
    }
    if (!/BiometricPrompt\.CryptoObject/.test(kt)) {
      addViolation(
        "LP-SEC-002",
        mainActivityPath,
        1,
        "Biometric authentication must be cryptographically bound via BiometricPrompt.CryptoObject.",
        "Pass CryptoObject(cipher) into BiometricPrompt.authenticate(...) so DEK unwrap requires TEE/StrongBox proof."
      );
    }
  }
  const pairingPath = path.join(ROOT, "android", "app", "src", "main", "java", "com", "localpass", "app", "vault", "PairingStore.kt");
  const pairing = fs.readFileSync(pairingPath, "utf8");
  if (!pairing.includes('"pairing_store.enc"') || !/wrapper\.protect\(plaintext\)/.test(pairing) ||
      /\blegacyFile\.write(?:Text|Bytes)\(/.test(pairing)) {
    addViolation("LP-SEC-002", pairingPath, 1, "Pairing store must be encrypted before writing.",
      "Write only the protected pairing data and read the plaintext format solely for migration.");
  }
}

// ---------------------------------------------------------------------------
// LP-SLOP-001: Ban Raw Timers, Stdout Leaks, Stubs & Excuse Comments
// ---------------------------------------------------------------------------
function checkAntiSlopRules() {
  const extFiles = walkFiles(path.join(ROOT, "extension", "src"), [".ts"]);
  for (const file of extFiles) {
    const rel = path.relative(ROOT, file).replace(/\\/g, "/");
    if (rel === "extension/src/shared/timers.ts") continue;
    const text = fs.readFileSync(file, "utf8");
    scanLines(
      file,
      text,
      [
        { regex: /\b(?:window\.|globalThis\.)?setTimeout\s*\(/, message: "Direct setTimeout() is prohibited outside shared/timers.ts." },
        { regex: /\b(?:window\.|globalThis\.)?setInterval\s*\(/, message: "Direct setInterval() is prohibited outside shared/timers.ts." },
      ],
      "LP-SLOP-001",
      "Use event-driven promises or UI-only helpers in extension/src/shared/timers.ts."
    );
  }

  const rustProdFiles = walkFiles(path.join(ROOT, "crates"), [".rs"]).filter((f) => {
    const rel = path.relative(ROOT, f).replace(/\\/g, "/");
    return rel.includes("/src/") && !rel.startsWith("crates/e2e-tests/");
  });

  for (const file of rustProdFiles) {
    const rel = path.relative(ROOT, file).replace(/\\/g, "/");
    const prod = stripRustTestSection(fs.readFileSync(file, "utf8"));

    scanLines(
      file,
      prod,
      [
        { regex: /\bstd::thread::sleep\b/, message: "Blocking std::thread::sleep in production Rust code is prohibited." },
        { regex: /\btodo!\s*\(/, message: "Unfinished todo!() macro is prohibited in production code." },
        { regex: /\bunimplemented!\s*\(/, message: "unimplemented!() macro is prohibited in production code." },
        { regex: /\bdbg!\s*\(/, message: "dbg!() macro is prohibited in production code." },
      ],
      "LP-SLOP-001",
      "Replace blocking sleeps/debug macros with async channels, proper error returns, or tracing::debug!."
    );

    const isCliEntrypoint = rel.endsWith("/main.rs");
    if (!isCliEntrypoint && (rel.startsWith("crates/pc-helper/") || rel.startsWith("crates/protocol/") || rel.startsWith("crates/vault/"))) {
      scanLines(
        file,
        prod,
        [
          { regex: /\bprintln!\s*\(/, message: "println!() in non-entrypoint crate modules risks corrupting Native Messaging stdout framing." },
          { regex: /\bprint!\s*\(/, message: "print!() in non-entrypoint crate modules risks corrupting Native Messaging stdout framing." },
        ],
        "LP-SLOP-001",
        "Use tracing::* (stderr) or explicit Write targets instead of stdout println!/print!."
      );
    }
  }

  const allProdFiles = [
    ...rustProdFiles,
    ...walkFiles(path.join(ROOT, "extension", "src"), [".ts"]),
    ...walkFiles(path.join(ROOT, "android", "app", "src", "main"), [".kt"]),
  ];

  for (const file of allProdFiles) {
    const raw = fs.readFileSync(file, "utf8");
    const content = file.endsWith(".rs") ? stripRustTestSection(raw) : raw;
    scanLines(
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
}

// ---------------------------------------------------------------------------
// LP-SPEC-001: Cross-Language Protocol Constant Synchronization
// ---------------------------------------------------------------------------
function checkSpecSync() {
  const requiredConstants = [
    "localpass-v1-pair",
    "localpass-v1-sess",
    "localpass-sas-v1",
    "localpass-vault-v1",
    "localpass-backup-v1",
    "65536",
    "5000",
  ];

  const readDirAll = (dir, exts) =>
    walkFiles(dir, exts).map((f) => fs.readFileSync(f, "utf8")).join("\n");

  const specText = fs.readFileSync(path.join(ROOT, "spec", "protocol.md"), "utf8");
  const rustText = [
    readDirAll(path.join(ROOT, "crates", "protocol", "src"), [".rs"]),
    readDirAll(path.join(ROOT, "crates", "vault", "src"), [".rs"]),
  ].join("\n");
  const androidText = readDirAll(path.join(ROOT, "android", "app", "src", "main"), [".kt"]);

  for (const token of requiredConstants) {
    if (!specText.includes(token)) {
      addViolation("LP-SPEC-001", path.join(ROOT, "spec", "protocol.md"), 1, `Missing protocol constant '${token}' in spec/protocol.md.`, "Keep spec/protocol.md synchronized.");
    }
    if (!rustText.includes(token)) {
      addViolation("LP-SPEC-001", path.join(ROOT, "crates", "protocol"), 1, `Missing protocol constant '${token}' in Rust core crates.`, "Verify Rust protocol/vault crates match spec/protocol.md.");
    }
    if (!androidText.includes(token)) {
      addViolation("LP-SPEC-001", path.join(ROOT, "android", "app", "src", "main"), 1, `Missing protocol constant '${token}' in Android app sources.`, "Verify Android Kotlin sources match spec/protocol.md.");
    }
  }
}

checkRustCrateBoundaries();
checkExtensionGuardrails();
const backgroundAdapterPath = path.join(ROOT, "extension", "src", "background.ts");
const backgroundControllerPath = path.join(ROOT, "extension", "src", "background-core.ts");
const backgroundAdapter = fs.readFileSync(backgroundAdapterPath, "utf8");
const backgroundController = fs.readFileSync(backgroundControllerPath, "utf8");
if (!/sender\.id === chrome\.runtime\.id/.test(backgroundAdapter) ||
    !/sender\.tab === undefined/.test(backgroundAdapter) ||
    !/sender\.url === chrome\.runtime\.getURL\("popup\.html"\)/.test(backgroundAdapter)) {
  addViolation("LP-SEC-003", backgroundAdapterPath, 1, "Missing verified popup context.",
    "Verify the extension ID, absence of a tab, and exact popup URL.");
}
if (!/sender\.isPopupContext !== true/.test(backgroundController) ||
    !/sender\.tab\?\.id == null/.test(backgroundController) ||
    !/FORBIDDEN_SENDER/.test(backgroundController)) {
  addViolation("LP-SEC-003", backgroundControllerPath, 1, "Missing sender authorization.",
    "Authorize the sender before dispatching extension commands.");
}
checkAndroidInvariants();
checkAntiSlopRules();
checkSpecSync();

if (violations.length > 0) {
  console.error(`\n[guardrails] FAILED with ${violations.length} violation(s):\n`);
  for (const v of violations) {
    console.error(`[${v.ruleId}] ${v.rel}:${v.line} — ${v.message}`);
    console.error(`  Remediation: ${v.remediation}\n`);
  }
  process.exit(1);
}

console.log("[guardrails] OK — all architecture, security, anti-slop, and spec-sync invariants passed.");
