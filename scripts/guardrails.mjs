#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateHygiene } from "../formal/conformance/hygiene.mjs";
import { validateSchema } from "../formal/conformance/schema.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = path.resolve(__dirname, "..");

export const SENSITIVE_ACTIVITIES = [
  { relPath: "MainActivity.kt", authenticates: true },
  { relPath: "autofill/NativeFillActivity.kt", authenticates: true },
  { relPath: "autofill/BrowserSaveReviewActivity.kt", authenticates: true },
];

function createReporter(root, violations) {
  return (ruleId, filePath, line, message, remediation) => {
    const rel = path.relative(root, filePath).replace(/\\/g, "/");
    violations.push({ ruleId, rel, line, message, remediation });
  };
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

function stripKotlinComments(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '"' && next === '"' && source[i + 2] === '"') {
      out += '"""';
      i += 3;
      while (i < n) {
        if (source[i] === '"' && source[i + 1] === '"' && source[i + 2] === '"') {
          out += '"""';
          i += 3;
          break;
        }
        out += source[i++];
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      out += source[i++];
      while (i < n) {
        const c = source[i++];
        out += c;
        if (c === "\\" && i < n) {
          out += source[i++];
        } else if (c === quote) {
          break;
        }
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      out += "  ";
      i += 2;
      while (i < n && source[i] !== "\n" && source[i] !== "\r") {
        out += " ";
        i++;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      let depth = 1;
      out += "  ";
      i += 2;
      while (i < n && depth > 0) {
        if (source[i] === "/" && source[i + 1] === "*") {
          depth++;
          out += "  ";
          i += 2;
        } else if (source[i] === "*" && source[i + 1] === "/") {
          depth--;
          out += "  ";
          i += 2;
        } else {
          out += source[i] === "\n" || source[i] === "\r" ? source[i] : " ";
          i++;
        }
      }
      continue;
    }
    out += source[i++];
  }
  return out;
}

function stripKotlinImports(source) {
  return source.replace(/^[ \t]*import[ \t]+[^\r\n]*/gm, (line) => " ".repeat(line.length));
}

function stripXmlComments(xml) {
  return xml.replace(/<!--[\s\S]*?-->/g, (match) => match.replace(/[^\r\n]/g, " "));
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function parseManifestActivities(xml) {
  const cleaned = stripXmlComments(xml);
  const activities = [];
  const tagRegex = /<activity(?:-alias)?(?=\s|\/|>)([^>]*)>/g;
  let match;
  while ((match = tagRegex.exec(cleaned)) !== null) {
    const attrsText = match[1] ?? "";
    const attrs = {};
    const attrRegex = /([A-Za-z0-9_.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
    let attrMatch;
    while ((attrMatch = attrRegex.exec(attrsText)) !== null) {
      attrs[attrMatch[1]] = attrMatch[2] ?? attrMatch[3] ?? "";
    }
    activities.push({
      line: lineNumberAt(cleaned, match.index),
      name: attrs["android:name"] ?? null,
      exported: attrs["android:exported"] ?? null,
      excludeFromRecents: attrs["android:excludeFromRecents"] ?? null,
      attrs,
    });
  }
  return activities;
}

function isMainActivityName(name) {
  return name === ".MainActivity" || name === "MainActivity" || name === "com.localpass.app.MainActivity";
}

function scanLines(addViolation, filePath, content, patterns, ruleId, remediation) {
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
export function checkRustCrateBoundaries(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const pcHelperToml = path.join(root, "crates", "pc-helper", "Cargo.toml");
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

  const protocolToml = path.join(root, "crates", "protocol", "Cargo.toml");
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
  return violations;
}

// ---------------------------------------------------------------------------
// LP-ARCH-002 & LP-SEC-001: Browser Extension Boundary & Security Guardrails
// ---------------------------------------------------------------------------
export function checkExtensionGuardrails(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const manifestPath = path.join(root, "extension", "manifest.json");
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

  const extFiles = walkFiles(path.join(root, "extension", "src"), [".ts"]);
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
    const rel = path.relative(root, file).replace(/\\/g, "/");

    scanLines(
      addViolation,
      file,
      text,
      secPatterns,
      "LP-SEC-001",
      "Use direct DOM native value setter, chrome.runtime messaging, and createElement/textContent."
    );

    if (rel.startsWith("extension/src/content")) {
      scanLines(
        addViolation,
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
        addViolation,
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
        addViolation,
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
  return violations;
}

// ---------------------------------------------------------------------------
// LP-SEC-003: Extension Sender Verification
// ---------------------------------------------------------------------------
export function checkExtensionSenderAuth(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const backgroundAdapterPath = path.join(root, "extension", "src", "background.ts");
  const backgroundControllerPath = path.join(root, "extension", "src", "background-core.ts");
  if (!fs.existsSync(backgroundAdapterPath)) {
    addViolation("LP-SEC-003", backgroundAdapterPath, 1, "Missing extension background adapter.",
      "Keep extension/src/background.ts with verified popup context checks.");
  } else {
    const backgroundAdapter = fs.readFileSync(backgroundAdapterPath, "utf8");
    if (!/sender\.id === chrome\.runtime\.id/.test(backgroundAdapter) ||
        !/sender\.tab === undefined/.test(backgroundAdapter) ||
        !/sender\.url === chrome\.runtime\.getURL\("popup\.html"\)/.test(backgroundAdapter)) {
      addViolation("LP-SEC-003", backgroundAdapterPath, 1, "Missing verified popup context.",
        "Verify the extension ID, absence of a tab, and exact popup URL.");
    }
  }
  if (!fs.existsSync(backgroundControllerPath)) {
    addViolation("LP-SEC-003", backgroundControllerPath, 1, "Missing extension background controller.",
      "Keep extension/src/background-core.ts with sender authorization checks.");
  } else {
    const backgroundController = fs.readFileSync(backgroundControllerPath, "utf8");
    if (!/sender\.isPopupContext !== true/.test(backgroundController) ||
        !/sender\.tab\?\.id == null/.test(backgroundController) ||
        !/FORBIDDEN_SENDER/.test(backgroundController)) {
      addViolation("LP-SEC-003", backgroundControllerPath, 1, "Missing sender authorization.",
        "Authorize the sender before dispatching extension commands.");
    }
  }
  return violations;
}

// ---------------------------------------------------------------------------
// LP-SEC-002: Android Keystore, Manifest, Sensitive Surfaces & Storage Invariants
// ---------------------------------------------------------------------------
export function checkAndroidInvariants(root = DEFAULT_ROOT, violations = [], options = {}) {
  const addViolation = createReporter(root, violations);
  const sensitiveActivities = options.sensitiveActivities ?? SENSITIVE_ACTIVITIES;
  const androidMain = path.join(root, "android", "app", "src", "main");
  const androidAppDir = path.join(androidMain, "java", "com", "localpass", "app");

  const manifestPath = path.join(androidMain, "AndroidManifest.xml");
  if (!fs.existsSync(manifestPath)) {
    addViolation(
      "LP-SEC-002",
      manifestPath,
      1,
      "Missing AndroidManifest.xml.",
      "Maintain AndroidManifest.xml with backup exclusion and strict activity export rules."
    );
  } else {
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

    const activities = parseManifestActivities(xml);
    let mainActivityCount = 0;
    for (const activity of activities) {
      const label = activity.name ?? "<unnamed>";
      if (isMainActivityName(activity.name)) {
        mainActivityCount++;
        if (activity.exported !== "true") {
          addViolation(
            "LP-SEC-002",
            manifestPath,
            activity.line,
            `MainActivity (${label}) must explicitly declare android:exported="true".`,
            'Keep android:exported="true" exclusively on MainActivity.'
          );
        }
      } else {
        if (activity.exported !== "false") {
          addViolation(
            "LP-SEC-002",
            manifestPath,
            activity.line,
            `Non-main activity '${label}' must set android:exported="false" (only MainActivity may be exported="true").`,
            `Set android:exported="false" on '${label}' in AndroidManifest.xml.`
          );
        }
        if (activity.excludeFromRecents !== "true") {
          addViolation(
            "LP-SEC-002",
            manifestPath,
            activity.line,
            `Non-main activity '${label}' must set android:excludeFromRecents="true".`,
            `Set android:excludeFromRecents="true" on '${label}' in AndroidManifest.xml.`
          );
        }
      }
    }
    if (mainActivityCount === 0) {
      addViolation(
        "LP-SEC-002",
        manifestPath,
        1,
        "AndroidManifest.xml must declare .MainActivity.",
        "Declare .MainActivity as the sole exported activity in AndroidManifest.xml."
      );
    }
  }

  const keystorePath = path.join(androidAppDir, "crypto", "KeystoreManager.kt");
  if (!fs.existsSync(keystorePath)) {
    addViolation(
      "LP-SEC-002",
      keystorePath,
      1,
      "Missing KeystoreManager.kt.",
      "Maintain KeystoreManager.kt with AUTH_BIOMETRIC_STRONG and timeout = 0."
    );
  } else {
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

  const sensitiveWindowPath = path.join(androidAppDir, "security", "SensitiveWindow.kt");
  if (!fs.existsSync(sensitiveWindowPath)) {
    addViolation(
      "LP-SEC-002",
      sensitiveWindowPath,
      1,
      "Missing security/SensitiveWindow.kt.",
      "Maintain SensitiveWindow.kt with FLAG_SECURE, setHideOverlayWindows(true), and obscured-touch rejection."
    );
  } else {
    const code = stripKotlinImports(stripKotlinComments(fs.readFileSync(sensitiveWindowPath, "utf8")));
    const requiredWindowTokens = [
      { regex: /\bFLAG_SECURE\b/, label: "FLAG_SECURE" },
      { regex: /\bsetHideOverlayWindows\s*\(\s*true\s*\)/, label: "setHideOverlayWindows(true)" },
      { regex: /\bFLAG_WINDOW_IS_OBSCURED\b/, label: "FLAG_WINDOW_IS_OBSCURED" },
      { regex: /\bFLAG_WINDOW_IS_PARTIALLY_OBSCURED\b/, label: "FLAG_WINDOW_IS_PARTIALLY_OBSCURED" },
    ];
    for (const { regex, label } of requiredWindowTokens) {
      if (!regex.test(code)) {
        addViolation(
          "LP-SEC-002",
          sensitiveWindowPath,
          1,
          `SensitiveWindow.kt must enforce ${label}.`,
          `Add ${label} enforcement to SensitiveWindow.kt.`
        );
      }
    }
  }

  for (const entry of sensitiveActivities) {
    const activityPath = path.join(androidAppDir, ...entry.relPath.split("/"));
    if (!fs.existsSync(activityPath)) {
      addViolation(
        "LP-SEC-002",
        activityPath,
        1,
        `Sensitive activity '${entry.relPath}' is missing from the Android app sources.`,
        `Create or restore ${entry.relPath} with SensitiveWindow, SensitiveSurfaceCoordinator, and biometric protection.`
      );
      continue;
    }
    const raw = fs.readFileSync(activityPath, "utf8");
    const noComments = stripKotlinComments(raw);
    const code = stripKotlinImports(noComments);

    const hasSensitiveWindow = /\bSensitiveWindow\b/.test(code);
    const hasInlineWindowProtection =
      /\bFLAG_SECURE\b/.test(code) &&
      /\bsetHideOverlayWindows\s*\(\s*true\s*\)/.test(code) &&
      /\bFLAG_WINDOW_IS_OBSCURED\b/.test(code) &&
      /\bFLAG_WINDOW_IS_PARTIALLY_OBSCURED\b/.test(code);
    if (!hasSensitiveWindow && !hasInlineWindowProtection) {
      addViolation(
        "LP-SEC-002",
        activityPath,
        1,
        `Sensitive activity '${entry.relPath}' must use SensitiveWindow (or FLAG_SECURE + setHideOverlayWindows(true) + obscured-touch rejection).`,
        "Apply SensitiveWindow.protect/rejectTouch/guardedCallback to every sensitive activity."
      );
    }

    if (!/\b(?:SensitiveSurfaceCoordinator|surfaceCoordinator)\b/.test(code)) {
      addViolation(
        "LP-SEC-002",
        activityPath,
        1,
        `Sensitive activity '${entry.relPath}' must coordinate through SensitiveSurfaceCoordinator / surfaceCoordinator.`,
        "Acquire a SensitiveSurfaceCoordinator lease so only one sensitive surface and BiometricPrompt can run at once."
      );
    }

    const authenticates = entry.authenticates || /\bBiometricPrompt\b/.test(code);
    if (authenticates && !/\bBiometricPrompt\.CryptoObject\b/.test(code)) {
      addViolation(
        "LP-SEC-002",
        activityPath,
        1,
        `Sensitive activity '${entry.relPath}' must cryptographically bind biometric authentication via BiometricPrompt.CryptoObject.`,
        "Pass BiometricPrompt.CryptoObject(cipher) into BiometricPrompt.authenticate(...) so DEK unwrap requires TEE/StrongBox proof."
      );
    }
  }

  const mainActivityPath = path.join(androidAppDir, "MainActivity.kt");
  if (fs.existsSync(mainActivityPath)) {
    const noComments = stripKotlinComments(fs.readFileSync(mainActivityPath, "utf8"));
    const externalIntentPatterns = [
      {
        regex: /\bgetIntent\s*\(\s*\)/,
        message: "MainActivity.kt must not read external intent data/extras via getIntent().",
      },
      {
        regex: /\b(?:this\.)?intent\s*\??\.\s*(?:data|dataString|extras|clipData|getExtras|hasExtra|get[A-Z]\w*Extra\w*)\b/,
        message: "MainActivity.kt must not read external intent data or extras.",
      },
      {
        regex: /\.\s*(?:getExtras|hasExtra|get[A-Z]\w*Extra\w*)\s*\(/,
        message: "MainActivity.kt must not read external intent extras.",
      },
    ];
    const onNewIntentMatch = /\boverride\s+fun\s+onNewIntent\s*\(\s*([A-Za-z_]\w*)\s*:/.exec(noComments);
    if (onNewIntentMatch) {
      const param = onNewIntentMatch[1];
      externalIntentPatterns.push({
        regex: new RegExp(`\\b${param}\\s*\\??\\.\\s*(?:data|dataString|extras|clipData)\\b`),
        message: `MainActivity.kt must not read external intent data/extras from onNewIntent parameter '${param}'.`,
      });
    }
    scanLines(
      addViolation,
      mainActivityPath,
      noComments,
      externalIntentPatterns,
      "LP-SEC-002",
      "Drive sensitive UI exclusively from in-process runtime state, never from external MainActivity intent data or extras."
    );
  }

  const sharedPrefsPattern = [
    {
      regex: /\b(?:SharedPreferences|EncryptedSharedPreferences|getSharedPreferences|getPreferences|PreferenceManager)\b/,
      message: "SharedPreferences must not be used in PairingStore.kt or save/ (use encrypted PairingStore / runtime state).",
    },
  ];

  const pairingPath = path.join(androidAppDir, "vault", "PairingStore.kt");
  if (!fs.existsSync(pairingPath)) {
    addViolation(
      "LP-SEC-002",
      pairingPath,
      1,
      "Missing vault/PairingStore.kt.",
      "Maintain encrypted PairingStore.kt backed by pairing_store.enc."
    );
  } else {
    const pairing = fs.readFileSync(pairingPath, "utf8");
    if (!pairing.includes('"pairing_store.enc"') || !/wrapper\.protect\(plaintext\)/.test(pairing) ||
        /\blegacyFile\.write(?:Text|Bytes)\(/.test(pairing)) {
      addViolation("LP-SEC-002", pairingPath, 1, "Pairing store must be encrypted before writing.",
        "Write only the protected pairing data and read the plaintext format solely for migration.");
    }
    scanLines(
      addViolation,
      pairingPath,
      stripKotlinComments(pairing),
      sharedPrefsPattern,
      "LP-SEC-002",
      "Persist pairing and save policy only via encrypted pairing_store.enc, never SharedPreferences."
    );
  }

  const saveFiles = walkFiles(path.join(androidAppDir, "save"), [".kt"]);
  for (const saveFile of saveFiles) {
    const kt = fs.readFileSync(saveFile, "utf8");
    scanLines(
      addViolation,
      saveFile,
      stripKotlinComments(kt),
      sharedPrefsPattern,
      "LP-SEC-002",
      "Keep save state in memory and persist save policy only via encrypted PairingStore, never SharedPreferences."
    );
  }

  return violations;
}

// ---------------------------------------------------------------------------
// LP-SLOP-001: Ban Raw Timers, Stdout Leaks, Stubs & Excuse Comments
// ---------------------------------------------------------------------------
export function checkAntiSlopRules(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const extFiles = walkFiles(path.join(root, "extension", "src"), [".ts"]);
  for (const file of extFiles) {
    const rel = path.relative(root, file).replace(/\\/g, "/");
    if (rel === "extension/src/shared/timers.ts") continue;
    const text = fs.readFileSync(file, "utf8");
    scanLines(
      addViolation,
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

  const rustProdFiles = walkFiles(path.join(root, "crates"), [".rs"]).filter((f) => {
    const rel = path.relative(root, f).replace(/\\/g, "/");
    return rel.includes("/src/") && !rel.startsWith("crates/e2e-tests/");
  });

  for (const file of rustProdFiles) {
    const rel = path.relative(root, file).replace(/\\/g, "/");
    const prod = stripRustTestSection(fs.readFileSync(file, "utf8"));

    scanLines(
      addViolation,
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
        addViolation,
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
    ...walkFiles(path.join(root, "extension", "src"), [".ts"]),
    ...walkFiles(path.join(root, "android", "app", "src", "main"), [".kt"]),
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
// LP-SPEC-001: Cross-Language Protocol Constant Synchronization
// ---------------------------------------------------------------------------
export function checkSpecSync(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const requiredConstants = [
    "localpass-v1-pair",
    "localpass-v1-sess",
    "localpass-sas-v1",
    "localpass-vault-v1",
    "localpass-backup-v1",
    "65536",
    "5000",
  ];

  const exactTokenRegex = (token) =>
    new RegExp(`(?<![A-Za-z0-9_])${token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9_])`);

  const saveConstants = [
    { name: "0x03", spec: /\b0x03\b/i, code: /\b0x03\b/i },
    { name: "localpass-v1-save", spec: /localpass-v1-save/, code: /localpass-v1-save/ },
    { name: "512", spec: /\b512\b/, code: /\b512\b/ },
    { name: "1024", spec: /\b1024\b/, code: /\b1024\b/ },
    { name: "120000", spec: /\b120000\b/, code: /\b120_?000\b/ },
    { name: "save_quote_req", spec: exactTokenRegex("save_quote_req"), code: exactTokenRegex("save_quote_req") },
    { name: "save_quote_res", spec: exactTokenRegex("save_quote_res"), code: exactTokenRegex("save_quote_res") },
    { name: "save_req", spec: exactTokenRegex("save_req"), code: exactTokenRegex("save_req") },
    { name: "save_res", spec: exactTokenRegex("save_res"), code: exactTokenRegex("save_res") },
    { name: "save_status_req", spec: exactTokenRegex("save_status_req"), code: exactTokenRegex("save_status_req") },
    { name: "save_status_res", spec: exactTokenRegex("save_status_res"), code: exactTokenRegex("save_status_res") },
    { name: "save_cancel_req", spec: exactTokenRegex("save_cancel_req"), code: exactTokenRegex("save_cancel_req") },
    { name: "save_cancel_res", spec: exactTokenRegex("save_cancel_res"), code: exactTokenRegex("save_cancel_res") },
  ];

  const readDirAll = (dir, exts, transform = (s) => s) =>
    walkFiles(dir, exts).map((f) => transform(fs.readFileSync(f, "utf8"))).join("\n");

  const specPath = path.join(root, "spec", "protocol.md");
  const specText = fs.existsSync(specPath) ? fs.readFileSync(specPath, "utf8") : "";
  const rustProtocolDir = path.join(root, "crates", "protocol", "src");
  const rustProtocolText = readDirAll(rustProtocolDir, [".rs"], stripRustTestSection);
  const rustVaultText = readDirAll(path.join(root, "crates", "vault", "src"), [".rs"], stripRustTestSection);
  const rustAllText = [rustProtocolText, rustVaultText].join("\n");
  const androidMainDir = path.join(root, "android", "app", "src", "main");
  const androidText = readDirAll(androidMainDir, [".kt"], stripKotlinComments);

  for (const token of requiredConstants) {
    if (!specText.includes(token)) {
      addViolation("LP-SPEC-001", specPath, 1, `Missing protocol constant '${token}' in spec/protocol.md.`, "Keep spec/protocol.md synchronized.");
    }
    if (!rustAllText.includes(token)) {
      addViolation("LP-SPEC-001", path.join(root, "crates", "protocol"), 1, `Missing protocol constant '${token}' in Rust core crates.`, "Verify Rust protocol/vault crates match spec/protocol.md.");
    }
    if (!androidText.includes(token)) {
      addViolation("LP-SPEC-001", androidMainDir, 1, `Missing protocol constant '${token}' in Android app sources.`, "Verify Android Kotlin sources match spec/protocol.md.");
    }
  }

  for (const constant of saveConstants) {
    if (!constant.spec.test(specText)) {
      addViolation("LP-SPEC-001", specPath, 1, `Missing save protocol constant '${constant.name}' in spec/protocol.md.`, "Keep save constants synchronized across spec/protocol.md, Rust, and Android.");
    }
    if (!constant.code.test(rustProtocolText)) {
      addViolation("LP-SPEC-001", rustProtocolDir, 1, `Missing save protocol constant '${constant.name}' in crates/protocol/src.`, "Keep save constants synchronized in crates/protocol/src.");
    }
    if (!constant.code.test(androidText)) {
      addViolation("LP-SPEC-001", androidMainDir, 1, `Missing save protocol constant '${constant.name}' in Android main sources.`, "Keep save constants synchronized in android/app/src/main.");
    }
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

  return violations;
}

export function runGuardrails(root = DEFAULT_ROOT) {
  const violations = [];
  checkRustCrateBoundaries(root, violations);
  checkExtensionGuardrails(root, violations);
  checkExtensionSenderAuth(root, violations);
  checkAndroidInvariants(root, violations);
  checkAntiSlopRules(root, violations);
  checkSpecSync(root, violations);
  checkConformanceHygiene(root, violations);
  return violations;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  const entry = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32"
    ? entry.toLowerCase() === self.toLowerCase()
    : entry === self;
})();

if (isMain) {
  const violations = runGuardrails(DEFAULT_ROOT);
  if (violations.length > 0) {
    console.error(`\n[guardrails] FAILED with ${violations.length} violation(s):\n`);
    for (const v of violations) {
      console.error(`[${v.ruleId}] ${v.rel}:${v.line} — ${v.message}`);
      console.error(`  Remediation: ${v.remediation}\n`);
    }
    process.exit(1);
  }
  console.log("[guardrails] OK — all architecture, security, anti-slop, and spec-sync invariants passed.");
}
