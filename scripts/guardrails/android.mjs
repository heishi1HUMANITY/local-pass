import fs from "node:fs";
import path from "node:path";
import {
  ANDROID_SRC_EXTS,
  DEFAULT_ROOT,
  createReporter,
  isMainActivityName,
  lineNumberAt,
  parseManifestActivities,
  scanLines,
  scanMultiLine,
  stripKotlinComments,
  stripKotlinImports,
  stripXmlComments,
  walkFiles,
} from "./shared.mjs";

export const SENSITIVE_ACTIVITIES = [
  { relPath: "MainActivity.kt", authenticates: true },
  { relPath: "autofill/NativeFillActivity.kt", authenticates: true },
  { relPath: "autofill/BrowserSaveReviewActivity.kt", authenticates: true },
];

// ---------------------------------------------------------------------------
// LP-SEC-002: Android Keystore, Manifest, Sensitive Surfaces & Storage Invariants
// ---------------------------------------------------------------------------
function maskKotlinLiterals(code) {
  const chars = code.split("");
  const n = code.length;
  const blank = (idx) => {
    if (chars[idx] !== "\n" && chars[idx] !== "\r") chars[idx] = " ";
  };
  const stack = [];
  let i = 0;
  while (i < n) {
    const top = stack[stack.length - 1];
    if (top && top.braceDepth === 0) {
      if (top.raw) {
        if (code[i] === '"' && code[i + 1] === '"' && code[i + 2] === '"') {
          let run = 3;
          while (code[i + run] === '"') run++;
          for (let k = 0; k < run; k++) blank(i + k);
          i += run;
          stack.pop();
          continue;
        }
        if (code[i] === "$" && code[i + 1] === "{") {
          blank(i);
          blank(i + 1);
          i += 2;
          top.braceDepth = 1;
          continue;
        }
        blank(i++);
        continue;
      } else {
        if (code[i] === "\\" && i + 1 < n) {
          blank(i);
          blank(i + 1);
          i += 2;
          continue;
        }
        if (code[i] === '"') {
          blank(i++);
          stack.pop();
          continue;
        }
        if (code[i] === "$" && code[i + 1] === "{") {
          blank(i);
          blank(i + 1);
          i += 2;
          top.braceDepth = 1;
          continue;
        }
        blank(i++);
        continue;
      }
    }

    if (code[i] === '"' && code[i + 1] === '"' && code[i + 2] === '"') {
      blank(i);
      blank(i + 1);
      blank(i + 2);
      i += 3;
      stack.push({ raw: true, braceDepth: 0 });
      continue;
    }
    if (code[i] === '"') {
      blank(i++);
      stack.push({ raw: false, braceDepth: 0 });
      continue;
    }
    if (code[i] === "'") {
      blank(i++);
      while (i < n) {
        const c = code[i];
        blank(i++);
        if (c === "\\" && i < n) {
          blank(i++);
        } else if (c === "'") {
          break;
        }
      }
      continue;
    }
    if (top) {
      if (code[i] === "{") {
        top.braceDepth++;
      } else if (code[i] === "}") {
        top.braceDepth--;
        if (top.braceDepth === 0) {
          blank(i++);
          continue;
        }
      }
    }
    i++;
  }
  return chars.join("");
}

function extractKotlinFunctionBody(code, signatureRegex) {
  const masked = maskKotlinLiterals(code);
  const match = signatureRegex.exec(masked);
  if (!match) return "";
  let i = match.index + match[0].length;
  let parens = 0;
  let brackets = 0;
  let angles = 0;
  for (; i < masked.length; i++) {
    const ch = masked[i];
    if (ch === "\n" && parens === 0 && brackets === 0 && angles === 0 &&
        /^\s*(?:(?:private|public|internal|protected|override|suspend|open|final|abstract|inline)\s+)*(?:fun|class|object|val|var)\b/.test(masked.slice(i + 1))) return "";
    if (ch === "(") parens++;
    else if (ch === ")") parens--;
    else if (ch === "[") brackets++;
    else if (ch === "]") brackets--;
    else if (ch === "<") angles++;
    else if (ch === ">" && angles > 0) angles--;
    if (parens !== 0 || brackets !== 0 || angles !== 0) continue;
    if (ch === "}") return "";
    if (ch === "{") {
      let depth = 1;
      const start = ++i;
      for (; i < masked.length; i++) {
        if (masked[i] === "{") depth++;
        else if (masked[i] === "}" && --depth === 0) return code.slice(start, i);
      }
      return "";
    }
    if (ch === "=") {
      const start = ++i;
      let round = 0, square = 0, curly = 0;
      for (; i < masked.length; i++) {
        const c = masked[i];
        if ((c === "\n" || c === ";" || c === "}") && round === 0 && square === 0 && curly === 0) break;
        if (c === "(") round++;
        else if (c === ")") round--;
        else if (c === "[") square++;
        else if (c === "]") square--;
        else if (c === "{") curly++;
        else if (c === "}") curly--;
      }
      return code.slice(start, i);
    }
  }
  return "";
}

function extractKotlinClassBody(code, name) {
  return extractKotlinFunctionBody(code, new RegExp(`\\bclass\\s+${name}\\b`));
}

export function checkAndroidInvariants(root = DEFAULT_ROOT, violations = [], options = {}) {
  const addViolation = createReporter(root, violations);
  const sensitiveActivities = options.sensitiveActivities ?? SENSITIVE_ACTIVITIES;
  const androidMain = path.join(root, "android", "app", "src", "main");
  const androidAppDir = path.join(androidMain, "java", "com", "localpass", "app");

  function lifecycleBody(file, signature) {
    const target = path.join(androidAppDir, file);
    const code = fs.existsSync(target) ? stripKotlinComments(fs.readFileSync(target, "utf8")) : "";
    return { target, body: maskKotlinLiterals(extractKotlinFunctionBody(code, signature)) };
  }
  function requireLifecycle(target, body, required, message) {
    if (!required.test(body)) addViolation("LP-SEC-002", target, 1, message, "Restore deterministic fill teardown.");
  }
  const edit = lifecycleBody("ui/viewmodel/VaultViewModel.kt", /\bfun\s+editVaultEntry\b/);
  const update = lifecycleBody("vault/VaultRepository.kt", /\bfun\s+updateEntryMetadataAndSecret\b/);
  for (const [item, name, required, forbidden] of [
    [edit, "editVaultEntry", /\bupdateEntryMetadataAndSecret\s*\(/, /\b(?:exportSnapshot|addOrUpdateEntry)\s*\(/],
    [update, "updateEntryMetadataAndSecret", /\bdecryptStoredSecret\s*\(/, /\bexportSnapshot\s*\(/],
  ]) {
    if (!item.body.trim() || !required.test(item.body) || forbidden.test(item.body))
      addViolation("LP-SEC-002", item.target, 1, `${name} must edit only the selected entry.`, "Restore single-entry editing.");
  }
  if (!/\bencryptEntry\s*\(/.test(update.body))
    addViolation("LP-SEC-002", update.target, 1, "updateEntryMetadataAndSecret must encrypt the selected entry.", "Restore entry encryption.");
  const screen = lifecycleBody("ui/BackupRestoreScreen.kt", /\bfun\s+BackupRestoreScreen\b/);
  const screenCode = fs.existsSync(screen.target)
    ? maskKotlinLiterals(stripKotlinComments(fs.readFileSync(screen.target, "utf8"))) : "";
  function extractBalancedBlocks(source, header) {
    const blocks = [];
    for (const match of source.matchAll(header)) {
      const open = match.index + match[0].lastIndexOf("{");
      let depth = 1;
      for (let i = open + 1; i < source.length; i++) {
        if (source[i] === "{") depth++;
        else if (source[i] === "}" && --depth === 0) {
          blocks.push(source.slice(open + 1, i));
          break;
        }
      }
    }
    return blocks;
  }
  function launcherBlock(name) {
    const start = screen.body.search(new RegExp(`\\bval\\s+${name}\\b`));
    if (start < 0) return "";
    return extractBalancedBlocks(screen.body.slice(start), /\)\s*\{/g)[0] ?? "";
  }
  const exportBlock = launcherBlock("exportLauncher");
  const importBlock = launcherBlock("importLauncher");
  const launchedBlocks = extractBalancedBlocks(screen.body, /\bLaunchedEffect\s*\([^)]*\)\s*\{/g);
  const onDisposeBlocks = extractBalancedBlocks(screen.body, /\bonDispose\s*\{/g);
  const clearsClipboard = /\b\w*[Cc]lipboard\w*\.clearNow\s*\(/;
  const screenChecks = [
    [screen.body.trim() && !/\bHandler\s*\(|\.postDelayed\s*\(/.test(screenCode), "must avoid Handler and postDelayed"],
    [/\bwithContext\s*\(/.test(exportBlock), "exportLauncher must use withContext"],
    [/\bwithContext\s*\(/.test(importBlock), "importLauncher must use withContext"],
    [launchedBlocks.some((block) => clearsClipboard.test(block)), "session lock must clear clipboard"],
    [onDisposeBlocks.some((block) => clearsClipboard.test(block)), "onDispose must clear clipboard"],
  ];
  for (const [ok, message] of screenChecks) if (!ok)
    addViolation("LP-SEC-002", screen.target, 1, `BackupRestoreScreen ${message}.`, "Restore backup security handling.");
  const mainStop = lifecycleBody("MainActivity.kt", /override\s+fun\s+onStop\s*\([^)]*\)/);
  requireLifecycle(mainStop.target, mainStop.body, /cancelActiveFillApproval\s*\(|fillApprovalController\.cancelActiveAttempt\s*\(/, "MainActivity.onStop must cancel fill approval");
  const cancelFill = lifecycleBody("ui/viewmodel/FillApprovalViewModel.kt", /fun\s+cancelActiveFillApproval\s*\([^)]*\)/);
  requireLifecycle(cancelFill.target, cancelFill.body, /fillApprovalController\.cancelActiveAttempt\s*\(/, "cancelActiveFillApproval must cancel the active attempt");
  const mainCancel = lifecycleBody("MainActivity.kt", /fun\s+cancelActiveFillApproval\s*\([^)]*\)/);
  requireLifecycle(mainCancel.target, mainCancel.body, /fillApprovalViewModel\.cancelActiveFillApproval\s*\(/, "MainActivity.cancelActiveFillApproval must delegate to the fill approval ViewModel");
  const selectFill = lifecycleBody("ui/viewmodel/FillApprovalViewModel.kt", /fun\s+selectAndRelease\s*\([^\n]*\)/);
  requireLifecycle(selectFill.target, selectFill.body, /releaseIfStillPaired\s*\(|findByPublicKey\s*\(/, "selectAndRelease must recheck pairing");
  requireLifecycle(selectFill.target, selectFill.body, /\.zeroize\s*\(/, "selectAndRelease must zeroize its IO copy");
  const finish = lifecycleBody("autofill/NativeFillActivity.kt", /override\s+fun\s+finish\s*\([^)]*\)/);
  if (!/teardown\.teardown\s*\(/.test(finish.body) && !(/activePrompt\?\.cancelAuthentication\s*\(/.test(finish.body) && /biometricLease\?\.close\s*\(/.test(finish.body)))
    addViolation("LP-SEC-002", finish.target, 1, "NativeFillActivity.finish must invoke teardown.", "Restore native fill teardown.");
  const nativeStop = lifecycleBody("autofill/NativeFillActivity.kt", /override\s+fun\s+onStop\s*\([^)]*\)/);
  requireLifecycle(nativeStop.target, nativeStop.body, /teardown\.teardown\s*\(|\bfinish\s*\(/, "NativeFillActivity.onStop must invoke teardown or finish");
  for (const { target, body } of [finish, nativeStop]) {
    if (/\bRESULT_CANCELED\b/.test(body)) addViolation("LP-SEC-002", target, 1, "Native fill teardown must preserve the result.", "Set the default result only in onCreate.");
  }
  const removePc = lifecycleBody("LocalPassRuntime.kt", /fun\s+removePairedPc\s*\([^)]*\)/);
  requireLifecycle(removePc.target, removePc.body, /cancelMatchingPeer\s*\(/, "removePairedPc must cancel matching fill approval");
  const sessionPeer = lifecycleBody("FillSessionCoordinator.kt", /fun\s+cancelMatchingPeer\s*\([^)]*\)/);
  requireLifecycle(sessionPeer.target, sessionPeer.body, /approvalRegistry\.cancelMatchingPeer\s*\(|fillApprovalRegistry\.cancelMatchingPeer\s*\(/, "FillSessionCoordinator.cancelMatchingPeer must delegate to the approval registry");
  const lifecyclePath = path.join(androidAppDir, "FillApprovalLifecycle.kt");
  const lifecycleCode = fs.existsSync(lifecyclePath) ? stripKotlinComments(fs.readFileSync(lifecyclePath, "utf8")) : "";
  const controllerClass = extractKotlinClassBody(lifecycleCode, "FillApprovalAttemptController");
  const attemptBody = maskKotlinLiterals(extractKotlinFunctionBody(controllerClass, /fun\s+cancelActiveAttempt\s*\([^)]*\)/));
  for (const [required, label] of [
    [/\.cancelAuthentication\s*\(/, "cancel the prompt"], [/\.close\s*\(/, "close the lease"],
    [/\.zeroize\s*\(/, "zeroize the DEK"], [/\.cancel\s*\(/, "cancel the job"],
    [/\bclearSelection\s*\(/, "clear selection"],
  ]) requireLifecycle(lifecyclePath, attemptBody, required, `cancelActiveAttempt must ${label}.`);
  const teardownClass = extractKotlinClassBody(lifecycleCode, "NativeFillTeardown");
  const nativeTeardownBody = maskKotlinLiterals(extractKotlinFunctionBody(teardownClass, /fun\s+teardown\s*\([^)]*\)/));
  for (const [required, label] of [
    [/activePrompt\?\.cancelAuthentication\s*\(/, "cancel the prompt"],
    [/activeBiometricLease\?\.close\s*\(/, "close the biometric lease"],
    [/dek\?\.zeroize\s*\(/, "zeroize the DEK"],
    [/activeSurfaceLease\?\.close\s*\(/, "close the surface lease"],
    [/\btornDown\s*=\s*true\b/, "mark teardown complete"],
  ]) requireLifecycle(lifecyclePath, nativeTeardownBody, required, `NativeFillTeardown.teardown must ${label}.`);
  const registry = maskKotlinLiterals(extractKotlinClassBody(lifecycleCode, "FillApprovalRegistry"));
  requireLifecycle(lifecyclePath, registry, /fun\s+cancelMatchingPeer\s*\(/, "FillApprovalRegistry must cancel matching peers.");
  requireLifecycle(lifecyclePath, registry, /FillStatus\.DENIED\b/, "FillApprovalRegistry must deny cancelled requests.");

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
    const cleanXml = stripXmlComments(xml);
    const appTagMatch = /<application(?=\s|>)([^>]*)>/s.exec(cleanXml);
    const appAttrs = {};
    if (appTagMatch) {
      const attrRegex = /([A-Za-z0-9_.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
      let attrMatch;
      while ((attrMatch = attrRegex.exec(appTagMatch[1] ?? "")) !== null) {
        appAttrs[attrMatch[1]] = attrMatch[2] ?? attrMatch[3] ?? "";
      }
    }
    if (!appTagMatch || appAttrs["android:allowBackup"] !== "false") {
      addViolation(
        "LP-SEC-002",
        manifestPath,
        1,
        'AndroidManifest.xml must enforce android:allowBackup="false".',
        'Set android:allowBackup="false" on <application> to prevent cloud backup of vault/keys.'
      );
    }
    if (!appTagMatch || appAttrs["android:dataExtractionRules"] !== "@xml/data_extraction_rules") {
      addViolation(
        "LP-SEC-002",
        manifestPath,
        1,
        'AndroidManifest.xml must bind android:dataExtractionRules="@xml/data_extraction_rules".',
        "Reference @xml/data_extraction_rules to block cloud/D2D extraction."
      );
    }
    if (!appTagMatch || appAttrs["android:fullBackupContent"] !== "@xml/backup_rules") {
      addViolation(
        "LP-SEC-002",
        manifestPath,
        1,
        'AndroidManifest.xml must bind android:fullBackupContent="@xml/backup_rules".',
        "Reference @xml/backup_rules for legacy backup exclusion."
      );
    }

    const activities = parseManifestActivities(cleanXml);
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
    const keystoreCode = stripKotlinComments(kt);
    const keystoreNoStrings = maskKotlinLiterals(keystoreCode);
    const authParamMatches = [...keystoreNoStrings.matchAll(/setUserAuthenticationParameters\s*\(([^)]*)\)/g)];
    const validAuthParams =
      authParamMatches.length > 0 &&
      authParamMatches.every((m) => /^0\s*,\s*(?:KeyProperties\s*\.\s*)?AUTH_BIOMETRIC_STRONG$/.test(m[1].trim()));
    if (!validAuthParams || /\bAUTH_DEVICE_CREDENTIAL\b/.test(keystoreNoStrings)) {
      addViolation(
        "LP-SEC-002",
        keystorePath,
        1,
        "Device KEK must require Class 3 strong biometrics (AUTH_BIOMETRIC_STRONG) with timeout = 0.",
        "Specify setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG) and never AUTH_DEVICE_CREDENTIAL."
      );
    }
    for (const durMatch of keystoreNoStrings.matchAll(/setUserAuthenticationValidityDurationSeconds\s*\(([^)]*)\)/g)) {
      if (durMatch[1].trim() !== "-1") {
        addViolation(
          "LP-SEC-002",
          keystorePath,
          lineNumberAt(keystoreNoStrings, durMatch.index ?? 0),
          "Legacy API < 30 setUserAuthenticationValidityDurationSeconds must be -1 (per-operation auth).",
          "Pass -1 to setUserAuthenticationValidityDurationSeconds(-1)."
        );
      }
    }
    if (!/\bSECURITY_LEVEL_STRONGBOX\b/.test(keystoreNoStrings) || !/\bisInsideSecureHardware\b/.test(keystoreNoStrings)) {
      addViolation(
        "LP-SEC-002",
        keystorePath,
        1,
        "KeystoreManager.kt must verify hardware backing via SECURITY_LEVEL_STRONGBOX (API 31+) and isInsideSecureHardware (API 29-30).",
        "Enforce hardware-backed KeyInfo checks in KeystoreManager.kt."
      );
    }
    const strongBoxBody = extractKotlinFunctionBody(keystoreCode, /fun\s+isStrongBoxBacked\s*\([^)]*\)/);
    if (!strongBoxBody.trim() || /\bisInsideSecureHardware\b/.test(maskKotlinLiterals(strongBoxBody))) {
      addViolation(
        "LP-SEC-002",
        keystorePath,
        1,
        "KeystoreManager.isStrongBoxBacked() must exist and must not fall back to isInsideSecureHardware on API 29-30.",
        "Return false on API < 31 in isStrongBoxBacked()."
      );
    }
  }

  const androidAppDirRoot = path.join(root, "android", "app");
  const gradlePath = path.join(androidAppDirRoot, "build.gradle.kts");
  const proguardPath = path.join(androidAppDirRoot, "proguard-rules.pro");
  const legacyDepPatterns = [
    { regex: /org\.bouncycastle|bcprov-jdk18on/, message: "BouncyCastle is prohibited on Android; use localpass-core-ffi." },
    { regex: /co\.nstant\.in(?::cbor|\.`?in`?\.cbor)/, message: "co.nstant.in:cbor is prohibited on Android; use localpass-core-ffi." },
  ];
  for (const cfgFile of [gradlePath, proguardPath]) {
    if (fs.existsSync(cfgFile)) {
      scanLines(
        addViolation,
        cfgFile,
        fs.readFileSync(cfgFile, "utf8"),
        legacyDepPatterns,
        "LP-SEC-002",
        "Remove BouncyCastle and co.nstant.in:cbor from Android build/proguard configuration."
      );
    }
  }
  for (const ktFile of [
    ...walkFiles(path.join(androidAppDirRoot, "src", "main"), ANDROID_SRC_EXTS),
    ...walkFiles(path.join(androidAppDirRoot, "src", "test"), ANDROID_SRC_EXTS),
  ]) {
    scanLines(
      addViolation,
      ktFile,
      stripKotlinComments(fs.readFileSync(ktFile, "utf8")),
      legacyDepPatterns,
      "LP-SEC-002",
      "Remove BouncyCastle and co.nstant.in:cbor from Android Kotlin sources and tests."
    );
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
    const pairingCode = stripKotlinComments(pairing);
    const pairingNoStrings = maskKotlinLiterals(pairingCode);
    const hasPlaintextWrite =
      /\blegacyFile\s*\.\s*(?:write\w*|append\w*|outputStream|bufferedWriter|printWriter|writer|copyTo)\s*\(/.test(pairingNoStrings) ||
      /\bFile(?:OutputStream|Writer)\s*\(\s*legacyFile\b/.test(pairingNoStrings) ||
      /\bFiles\s*\.\s*(?:write\w*|newOutputStream|newBufferedWriter|copy|move)\s*\([^)]*\blegacyFile\b/.test(pairingNoStrings) ||
      /\.\s*write(?:Bytes|Text)?\s*\(\s*plaintext\b/.test(pairingNoStrings);
    if (!pairingCode.includes('"pairing_store.enc"') ||
        !/\bwrapper\s*\.\s*protect\s*\(\s*plaintext\s*\)/.test(pairingNoStrings) ||
        hasPlaintextWrite) {
      addViolation("LP-SEC-002", pairingPath, 1, "Pairing store must be encrypted before writing.",
        "Write only the protected pairing data and read the plaintext format solely for migration.");
    }
    scanLines(
      addViolation,
      pairingPath,
      pairingCode,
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

  scanTapjackingSurfaces(addViolation, androidAppDir);

  return violations;
}

// Every Compose/platform dialog must go through the protected wrapper; ViewModels stay platform-free.
function scanTapjackingSurfaces(addViolation, androidAppDir) {
  const requireTokens = (relPath, tokens, advice) => {
    const target = path.join(androidAppDir, ...relPath.split("/"));
    if (!fs.existsSync(target)) {
      addViolation("LP-SEC-002", target, 1, `Missing ${relPath}.`, advice);
      return;
    }
    const code = stripKotlinImports(stripKotlinComments(fs.readFileSync(target, "utf8")));
    for (const { regex, label } of tokens) {
      if (!regex.test(code)) addViolation("LP-SEC-002", target, 1, `${relPath} must enforce ${label}.`, advice);
    }
  };
  requireTokens("security/BiometricAuthCoordinator.kt", [
    { regex: /\bBIOMETRIC_STRONG\b/, label: "BIOMETRIC_STRONG" },
    { regex: /\bBiometricPrompt\.CryptoObject\b/, label: "BiometricPrompt.CryptoObject" },
  ], "Keep strong-biometric CryptoObject binding in the shared coordinator.");
  requireTokens("ui/SecureAlertDialog.kt", [
    { regex: /\bSensitiveWindow\.protect\s*\(/, label: "SensitiveWindow.protect" },
    { regex: /\bSensitiveWindow\.guardedCallback\s*\(/, label: "SensitiveWindow.guardedCallback" },
    { regex: /\bSecureFlagPolicy\.SecureOn\b/, label: "SecureFlagPolicy.SecureOn" },
  ], "SecureAlertDialog must apply FLAG_SECURE, overlay hiding, and obscured-touch rejection.");

  const composeDialogPatterns = [
    { regex: /(?<![\w.])(?:AlertDialog|BasicAlertDialog|ModalBottomSheet)\s*\(/, message: "Raw Compose dialog surfaces are prohibited; use SecureAlertDialog." },
    { regex: /(?<![\w.])Dialog\s*\(/, message: "Raw Compose Dialog is prohibited; use SecureAlertDialog." },
    { regex: /androidx\.compose\.material3\.(?:AlertDialog|BasicAlertDialog|ModalBottomSheet)\b/, message: "Import of a raw Compose dialog surface is prohibited; use SecureAlertDialog." },
    { regex: /androidx\.compose\.ui\.window\.Dialog\b/, message: "Import of androidx.compose.ui.window.Dialog is prohibited; use SecureAlertDialog." },
  ];
  const viewModelPatterns = [
    { regex: /\bAndroidViewModel\b/, message: "ViewModels must not extend AndroidViewModel." },
    { regex: /\bandroid\.app\.Activity\b/, message: "ViewModels must not reference Activity." },
    { regex: /\bFragmentActivity\b/, message: "ViewModels must not reference FragmentActivity." },
    { regex: /\bandroid\.content\.Context\b/, message: "ViewModels must not reference Context." },
    { regex: /\bBiometricPrompt\b/, message: "ViewModels must not use BiometricPrompt directly; use BiometricAuthenticator." },
  ];
  for (const ktFile of walkFiles(androidAppDir, ANDROID_SRC_EXTS)) {
    const rel = path.relative(androidAppDir, ktFile).replace(/\\/g, "/");
    const code = stripKotlinComments(fs.readFileSync(ktFile, "utf8"));
    if (rel !== "ui/SecureAlertDialog.kt") {
      scanLines(addViolation, ktFile, code, composeDialogPatterns, "LP-SEC-002", "Route every dialog through ui/SecureAlertDialog.kt.");
    }
    if (rel !== "security/SensitiveWindow.kt" && /\bandroid\.app\.(?:AlertDialog|Dialog)\b/.test(code) &&
        !/\bSensitiveWindow\.protectDialog\s*\(/.test(code)) {
      addViolation("LP-SEC-002", ktFile, 1, "Platform dialogs must be protected with SensitiveWindow.protectDialog.", "Call SensitiveWindow.protectDialog(dialog, remask) before showing the dialog.");
    }
    if (rel.startsWith("ui/viewmodel/")) {
      scanLines(addViolation, ktFile, code, viewModelPatterns, "LP-SEC-002", "Pass platform capabilities per call through BiometricAuthenticator and callbacks.");
    }
  }
}

