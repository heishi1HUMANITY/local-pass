import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { listSupportedModels } from "../../formal/conformance/adapters/index.mjs";
import {
  DEFAULT_ROOT,
  canonicalFsPath,
  createReporter,
  extractCargoProductionDepSections,
  extractTomlPaths,
  lineNumberAt,
  scanLines,
  scanMultiLine,
  stripHashCommentsPerLine,
  stripKotlinComments,
  stripPsComments,
  stripRustComments,
  stripRustTestSection,
  stripTsComments,
  walkFiles,
} from "./shared.mjs";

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
  const rustCoreDir = path.join(root, "crates", "localpass-core", "src");
  const rustCoreText = readDirAll(rustCoreDir, [".rs"], (s) => stripRustComments(stripRustTestSection(s)));
  const rustVaultText = readDirAll(path.join(root, "crates", "vault", "src"), [".rs"], (s) => stripRustComments(stripRustTestSection(s)));
  const rustAllText = [rustCoreText, rustVaultText].join("\n");
  const mobileFfiTomlPath = path.join(root, "crates", "mobile-ffi", "Cargo.toml");
  const androidAppJavaDir = path.join(root, "android", "app", "src", "main", "java", "com", "localpass", "app");
  const androidText = readDirAll(androidAppJavaDir, [".kt"], stripKotlinComments);

  for (const token of requiredConstants) {
    if (!specText.includes(token)) {
      addViolation("LP-SPEC-001", specPath, 1, `Missing protocol constant '${token}' in spec/protocol.md.`, "Keep spec/protocol.md synchronized.");
    }
    if (!rustAllText.includes(token)) {
      addViolation("LP-SPEC-001", path.join(root, "crates", "localpass-core"), 1, `Missing protocol constant '${token}' in Rust core crates.`, "Verify Rust localpass-core/vault crates match spec/protocol.md.");
    }
  }

  for (const constant of saveConstants) {
    if (!constant.spec.test(specText)) {
      addViolation("LP-SPEC-001", specPath, 1, `Missing save protocol constant '${constant.name}' in spec/protocol.md.`, "Keep save constants synchronized across spec/protocol.md and Rust.");
    }
    if (!constant.code.test(rustCoreText)) {
      addViolation("LP-SPEC-001", rustCoreDir, 1, `Missing save protocol constant '${constant.name}' in crates/localpass-core/src.`, "Keep save constants synchronized in crates/localpass-core/src.");
    }
  }

  if (!fs.existsSync(mobileFfiTomlPath)) {
    addViolation("LP-SPEC-001", mobileFfiTomlPath, 1, "Missing crates/mobile-ffi/Cargo.toml for Android UniFFI single-source-of-truth.", "Provide crates/mobile-ffi bridging localpass-core and localpass-vault.");
  } else {
    const ffiToml = extractCargoProductionDepSections(fs.readFileSync(mobileFfiTomlPath, "utf8"));
    if (!/\blocalpass-core\b/.test(ffiToml) || !/\blocalpass-vault\b/.test(ffiToml)) {
      addViolation("LP-SPEC-001", mobileFfiTomlPath, 1, "crates/mobile-ffi/Cargo.toml must depend on localpass-core and localpass-vault.", "Bind mobile-ffi to localpass-core and localpass-vault.");
    }
  }

  if (!/\buniffi\.localpass_core_ffi\b/.test(androidText)) {
    addViolation("LP-SPEC-001", androidAppJavaDir, 1, "Android sources must bind to Rust via uniffi.localpass_core_ffi.", "Import and delegate protocol/crypto operations to uniffi.localpass_core_ffi.");
  }

  const extWasmTomlPath = path.join(root, "crates", "extension-wasm", "Cargo.toml");
  if (!fs.existsSync(extWasmTomlPath)) {
    addViolation("LP-SPEC-001", extWasmTomlPath, 1, "Missing crates/extension-wasm/Cargo.toml for Extension WASM single-source-of-truth.", "Provide crates/extension-wasm depending on localpass-core.");
  } else {
    const wasmToml = extractCargoProductionDepSections(fs.readFileSync(extWasmTomlPath, "utf8"));
    if (!/\blocalpass-core\b/.test(wasmToml)) {
      addViolation("LP-SPEC-001", extWasmTomlPath, 1, "crates/extension-wasm/Cargo.toml must depend on localpass-core.", "Bind localpass-wasm to localpass-core.");
    }
  }

  const extOriginPath = path.join(root, "extension", "src", "shared", "origin.ts");
  if (fs.existsSync(extOriginPath)) {
    const extOrigin = stripTsComments(fs.readFileSync(extOriginPath, "utf8"));
    if (!/wasm-runtime/.test(extOrigin) || /\bDEV_LOCALHOST_HOSTS\b/.test(extOrigin)) {
      addViolation("LP-SPEC-001", extOriginPath, 1, "extension/src/shared/origin.ts must delegate to localpass-wasm without manual origin/PSL logic.", "Delegate origin validation to getWasmBindings() in wasm-runtime.ts.");
    }
  }

  const extPwGenPath = path.join(root, "extension", "src", "shared", "password-generator.ts");
  if (fs.existsSync(extPwGenPath)) {
    const extPwGen = stripTsComments(fs.readFileSync(extPwGenPath, "utf8"));
    if (!/wasm-runtime/.test(extPwGen) || /\bcountFromCounts\b/.test(extPwGen)) {
      addViolation("LP-SPEC-001", extPwGenPath, 1, "extension/src/shared/password-generator.ts must delegate to localpass-wasm without manual BigInt/CSPRNG logic.", "Delegate password policy and generation to getWasmBindings() in wasm-runtime.ts.");
    }
  }

  const generatedProtoPath = path.join(root, "extension", "src", "shared", "generated", "native-protocol.ts");
  if (!fs.existsSync(generatedProtoPath)) {
    addViolation("LP-SPEC-001", generatedProtoPath, 1, "Missing auto-generated extension/src/shared/generated/native-protocol.ts.", "Run `cargo run --locked -p localpass-pc-helper --features ts-export --bin export-ts-types`.");
  } else {
    const genText = fs.readFileSync(generatedProtoPath, "utf8");
    if (!genText.startsWith("// @generated")) {
      addViolation("LP-SPEC-001", generatedProtoPath, 1, "native-protocol.ts must start with // @generated header.", "Regenerate via export-ts-types.");
    }
    const requiredProtoTokens = [
      "status", "set_preferences", "start_pair", "bind_addr", "wait_pair", "timeout_ms",
      "get_pair_status", "confirm_pair", "list_devices", "remove_device", "fill", "endpoint",
      "received_at_ms", "save_quote", "save_status", "save_cancel", "save_password",
    ];
    for (const tok of requiredProtoTokens) {
      if (!new RegExp(`"${tok}"|\\b${tok}\\b`).test(genText)) {
        addViolation("LP-SPEC-001", generatedProtoPath, 1, `Generated native-protocol.ts is missing '${tok}'.`, "Regenerate via export-ts-types.");
      }
    }
  }

  const extProtoPath = path.join(root, "extension", "src", "shared", "protocol.ts");
  if (fs.existsSync(extProtoPath)) {
    const protoText = stripTsComments(fs.readFileSync(extProtoPath, "utf8"));
    if (!/\.\/generated\/native-protocol\.js/.test(protoText) || /\bexport\s+(?:type|interface)\s+(?:NativeCommand|NativeResponse|FillAction|FillStatus)\b/.test(protoText)) {
      addViolation("LP-SPEC-001", extProtoPath, 1, "extension/src/shared/protocol.ts must re-export Native Messaging types from ./generated/native-protocol.js without manual duplicates.", "Re-export from ./generated/native-protocol.js.");
    }
  }

  const extSaveProtoPath = path.join(root, "extension", "src", "shared", "save-protocol.ts");
  if (fs.existsSync(extSaveProtoPath)) {
    const saveProtoText = stripTsComments(fs.readFileSync(extSaveProtoPath, "utf8"));
    if (!/\.\/generated\/native-protocol\.js/.test(saveProtoText) || /\bexport\s+type\s+(?:SaveMode|SaveStatus)\b/.test(saveProtoText)) {
      addViolation("LP-SPEC-001", extSaveProtoPath, 1, "extension/src/shared/save-protocol.ts must re-export SaveMode/SaveStatus from ./generated/native-protocol.js without manual duplicates.", "Re-export from ./generated/native-protocol.js.");
    }
  }

  return violations;
}


// ---------------------------------------------------------------------------
// LP-DOC-001: Model & Document Reference Integrity
// ---------------------------------------------------------------------------
const DOC_WALK_EXCLUDE_DIRS = new Set([
  ".git",
  ".idea",
  ".codex-attachments",
  ".localpass-sim",
  "target",
  "node_modules",
  "dist",
  ".test-dist",
  ".wasm-pkg",
  ".gradle",
  "build",
  "states",
]);

const KNOWN_FILE_EXT_REGEX =
  /^[A-Za-z0-9._-]+\.(?:rs|ts|tsx|kt|kts|tla|cfg|mjs|cjs|js|ps1|yml|yaml|json|md|xml)$/;

function stripTlaComments(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "\\" && next === "*") {
      out += "  ";
      i += 2;
      while (i < n && source[i] !== "\n" && source[i] !== "\r") {
        out += " ";
        i++;
      }
      continue;
    }
    if (ch === "(" && next === "*") {
      let depth = 1;
      out += "  ";
      i += 2;
      while (i < n && depth > 0) {
        if (source[i] === "(" && source[i + 1] === "*") {
          depth++;
          out += "  ";
          i += 2;
        } else if (source[i] === "*" && source[i + 1] === ")") {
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

function parseTlaOperators(source) {
  const cleaned = stripTlaComments(source);
  const ops = new Set();
  const defRegex = /^[ \t]*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\([^)\r\n]*\))?\s*==/gm;
  let match;
  while ((match = defRegex.exec(cleaned)) !== null) {
    ops.add(match[1]);
  }
  return ops;
}

function parseCfgProperties(source) {
  const cleaned = stripTlaComments(source);
  const props = new Set();
  const sectionKeywords = new Set([
    "SPECIFICATION",
    "INIT",
    "NEXT",
    "CONSTANT",
    "CONSTANTS",
    "INVARIANT",
    "INVARIANTS",
    "PROPERTY",
    "PROPERTIES",
    "SYMMETRY",
    "CONSTRAINT",
    "CONSTRAINTS",
    "ACTION_CONSTRAINT",
    "ACTION_CONSTRAINTS",
    "VIEW",
    "CHECK_DEADLOCK",
    "ALIAS",
    "POSTCONDITION",
  ]);
  let inPropSection = false;
  for (const rawLine of cleaned.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const tokens = line.split(/\s+/);
    let idx = 0;
    if (sectionKeywords.has(tokens[0])) {
      inPropSection =
        tokens[0] === "INVARIANT" ||
        tokens[0] === "INVARIANTS" ||
        tokens[0] === "PROPERTY" ||
        tokens[0] === "PROPERTIES";
      idx = 1;
    }
    if (inPropSection) {
      for (; idx < tokens.length; idx++) {
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(tokens[idx])) {
          props.add(tokens[idx]);
        }
      }
    }
  }
  return props;
}

function parseTlaFaultNames(source) {
  const cleaned = stripTlaComments(source);
  const faults = new Set();
  for (const match of cleaned.matchAll(/\bFault\s*(?:=|\/=|#)\s*"([^"]+)"/g)) {
    if (match[1] !== "none") {
      faults.add(match[1]);
    }
  }
  for (const match of cleaned.matchAll(/\bFault\s*\\in\s*\{([^}]*)\}/g)) {
    for (const item of match[1].matchAll(/"([^"]+)"/g)) {
      if (item[1] !== "none") {
        faults.add(item[1]);
      }
    }
  }
  return faults;
}

function collectKnownGuardrailRuleIds(root) {
  const selfDir = path.dirname(fileURLToPath(import.meta.url));
  const candidateDir = path.join(root, "scripts", "guardrails");
  const candidateEntry = path.join(root, "scripts", "guardrails.mjs");

  const filesToScan = [];
  if (fs.existsSync(candidateDir)) {
    for (const entry of fs.readdirSync(candidateDir)) {
      if (entry.endsWith(".mjs") && !entry.endsWith(".test.mjs")) {
        filesToScan.push(path.join(candidateDir, entry));
      }
    }
  }
  if (fs.existsSync(candidateEntry)) {
    filesToScan.push(candidateEntry);
  }
  if (filesToScan.length === 0) {
    for (const entry of fs.readdirSync(selfDir)) {
      if (entry.endsWith(".mjs") && !entry.endsWith(".test.mjs")) {
        filesToScan.push(path.join(selfDir, entry));
      }
    }
    const fallbackEntry = path.resolve(selfDir, "..", "guardrails.mjs");
    if (fs.existsSync(fallbackEntry)) {
      filesToScan.push(fallbackEntry);
    }
  }

  const ruleIds = new Set();
  for (const filePath of filesToScan) {
    const source = fs.readFileSync(filePath, "utf8");
    for (const line of source.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed.startsWith("//") || trimmed.startsWith("*")) continue;
      for (const match of line.matchAll(/["'](LP-[A-Z]+-\d+)["']/g)) {
        ruleIds.add(match[1]);
      }
    }
  }
  return ruleIds;
}

function extractVerifyAllModels(ps1Text) {
  const cleaned = stripHashCommentsPerLine(ps1Text);
  const startMatch = /\$models\s*=\s*@\(/i.exec(cleaned);
  if (!startMatch) {
    return { foundBlock: false, models: new Set() };
  }
  let idx = startMatch.index + startMatch[0].length;
  let depth = 1;
  while (idx < cleaned.length && depth > 0) {
    if (cleaned[idx] === "(") depth++;
    else if (cleaned[idx] === ")") depth--;
    idx++;
  }
  const block = cleaned.slice(startMatch.index + startMatch[0].length, idx - 1);
  const models = new Set();
  for (const match of block.matchAll(/\bname\s*=\s*["']([^"']+)["']/gi)) {
    models.add(match[1].trim());
  }
  return { foundBlock: true, models };
}

function extractYamlJobBlock(ymlText, jobName) {
  const lines = ymlText.split(/\r?\n/);
  let startIdx = -1;
  let jobIndent = 0;
  const escaped = jobName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const headerRe = new RegExp(`^([ \\t]*)${escaped}:\\s*(?:#.*)?$`);
  for (let i = 0; i < lines.length; i++) {
    const match = headerRe.exec(lines[i]);
    if (match) {
      startIdx = i;
      jobIndent = match[1].length;
      break;
    }
  }
  if (startIdx < 0) {
    return null;
  }
  let endIdx = lines.length;
  for (let i = startIdx + 1; i < lines.length; i++) {
    const nextJob = /^([ \t]*)[A-Za-z0-9_-]+:\s*(?:#.*)?$/.exec(lines[i]);
    if (nextJob && nextJob[1].length <= jobIndent) {
      endIdx = i;
      break;
    }
  }
  return lines.slice(startIdx, endIdx).join("\n");
}

function extractCiTlaModels(ymlText) {
  const rawBlock = extractYamlJobBlock(ymlText, "formal-tla");
  if (rawBlock === null) {
    return { foundJob: false, models: new Set() };
  }
  const jobBlock = stripHashCommentsPerLine(rawBlock).replace(/\\\r?\n/g, " ");
  const models = new Set();
  for (const match of jobBlock.matchAll(/\bfor\s+[A-Za-z_]\w*\s+in\s+([^;\r\n]+)/g)) {
    for (const rawToken of match[1].trim().split(/\s+/)) {
      const token = rawToken.replace(/^["']|["']$/g, "");
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(token)) {
        models.add(token);
      }
    }
  }
  for (const match of jobBlock.matchAll(/(?<![$\w])([A-Za-z_][A-Za-z0-9_]*)\.(?:tla|cfg)\b/g)) {
    models.add(match[1]);
  }
  return { foundJob: true, models };
}

function extractAndroidConformanceTraces(root) {
  const testDir = path.join(root, "android", "app", "src", "test");
  const found = [];
  for (const file of walkFiles(testDir, [".kt"])) {
    const cleaned = stripKotlinComments(fs.readFileSync(file, "utf8"));
    let idx = 0;
    while (idx < cleaned.length) {
      const start = cleaned.indexOf("ConformanceTraceBuilder(", idx);
      if (start < 0) break;
      let cursor = start + "ConformanceTraceBuilder(".length;
      let depth = 1;
      let inString = false;
      while (cursor < cleaned.length && depth > 0) {
        const ch = cleaned[cursor];
        if (ch === '"' && cleaned[cursor - 1] !== "\\") {
          inString = !inString;
        } else if (!inString) {
          if (ch === "(") depth++;
          else if (ch === ")") depth--;
        }
        cursor++;
      }
      const argsText = cleaned.slice(start + "ConformanceTraceBuilder(".length, cursor - 1);
      const line = cleaned.slice(0, start).split(/\r?\n/).length;

      const traceIdNamed = /\btraceId\s*=\s*"([^"]+)"/.exec(argsText)?.[1] ?? null;
      const modelNamed = /\bmodel\s*=\s*"([^"]+)"/.exec(argsText)?.[1] ?? null;
      const featureNamed = /\bfeature\s*=\s*"([^"]+)"/.exec(argsText)?.[1] ?? null;

      let traceId = traceIdNamed;
      let model = modelNamed;
      let feature = featureNamed;
      if (!traceId || !model || !feature) {
        const positional = [...argsText.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
        if (!traceId && positional[0]) traceId = positional[0];
        if (!model && positional[1]) model = positional[1];
        if (!feature && positional[2]) feature = positional[2];
      }

      if (traceId && model && feature) {
        found.push({ traceId, model, feature, file, line });
      }
      idx = cursor;
    }
  }
  return found;
}

function splitMarkdownTableRow(line) {
  const trimmed = line.trim();
  if (!trimmed.startsWith("|")) return null;
  const inner = trimmed.replace(/^\|/, "").replace(/\|$/, "");
  return inner.split("|").map((cell) => cell.trim());
}

function isMarkdownSeparatorRow(cells) {
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell));
}

function parseMarkdownTables(text) {
  const lines = text.split(/\r?\n/);
  const tables = [];
  for (let i = 0; i < lines.length - 1; i++) {
    const headerCells = splitMarkdownTableRow(lines[i]);
    const sepCells = splitMarkdownTableRow(lines[i + 1]);
    if (!headerCells || !sepCells || headerCells.length !== sepCells.length || !isMarkdownSeparatorRow(sepCells)) {
      continue;
    }
    const rows = [];
    let j = i + 2;
    while (j < lines.length) {
      const rowCells = splitMarkdownTableRow(lines[j]);
      if (!rowCells || rowCells.length < headerCells.length) break;
      rows.push({ line: j + 1, cells: rowCells });
      j++;
    }
    tables.push({ headers: headerCells, rows });
    i = j - 1;
  }
  return tables;
}

function compareModelSets(addViolation, filePath, label, actualModels, expectedModels, remediation) {
  for (const model of [...expectedModels].sort()) {
    if (!actualModels.has(model)) {
      addViolation(
        "LP-DOC-001",
        filePath,
        1,
        `TLA+ model '${model}' (formal/${model}.tla) is missing from ${label}.`,
        remediation
      );
    }
  }
  for (const model of [...actualModels].sort()) {
    if (!expectedModels.has(model)) {
      addViolation(
        "LP-DOC-001",
        filePath,
        1,
        `Stale or non-existent TLA+ model '${model}' referenced in ${label} (no matching formal/${model}.tla).`,
        remediation
      );
    }
  }
}

function buildRepoBasenameIndex(root) {
  const basenames = new Set();
  const stack = [root];
  while (stack.length > 0) {
    const dir = stack.pop();
    if (!fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!DOC_WALK_EXCLUDE_DIRS.has(entry.name)) {
          stack.push(path.join(dir, entry.name));
        }
      } else {
        basenames.add(entry.name);
      }
    }
  }
  return basenames;
}

export function checkDocAndModelIntegrity(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const syncRemediation =
    "Keep formal/*.tla (with matching .cfg) synchronized across formal/models.manifest.json, scripts/verify-all.ps1, .github/workflows/ci.yml, docs/FEATURE_MAP.md, and docs/verification/tla-coverage-report.md.";

  const formalDir = path.join(root, "formal");
  const formalModels = new Set();
  const formalCfgs = new Set();
  if (!fs.existsSync(formalDir)) {
    addViolation("LP-DOC-001", formalDir, 1, "Missing formal/ directory for TLA+ specifications.", syncRemediation);
  } else {
    for (const entry of fs.readdirSync(formalDir, { withFileTypes: true })) {
      if (!entry.isFile()) continue;
      if (entry.name.endsWith(".tla")) {
        formalModels.add(entry.name.slice(0, -4));
      } else if (entry.name.endsWith(".cfg")) {
        formalCfgs.add(entry.name.slice(0, -4));
      }
    }
    if (formalModels.size === 0) {
      addViolation("LP-DOC-001", formalDir, 1, "No formal/*.tla models discovered.", syncRemediation);
    }
    for (const model of [...formalModels].sort()) {
      if (!formalCfgs.has(model)) {
        addViolation(
          "LP-DOC-001",
          path.join(formalDir, `${model}.tla`),
          1,
          `TLA+ model 'formal/${model}.tla' is missing its matching config 'formal/${model}.cfg'.`,
          `Add formal/${model}.cfg alongside formal/${model}.tla.`
        );
      }
    }
    for (const cfg of [...formalCfgs].sort()) {
      if (!formalModels.has(cfg)) {
        addViolation(
          "LP-DOC-001",
          path.join(formalDir, `${cfg}.cfg`),
          1,
          `Orphan TLC config 'formal/${cfg}.cfg' has no matching 'formal/${cfg}.tla' model.`,
          `Remove stale formal/${cfg}.cfg or add formal/${cfg}.tla.`
        );
      }
    }
  }

  // 0) formal/models.manifest.json — single source of truth for models + Fault mutation matrix
  const manifestPath = path.join(formalDir, "models.manifest.json");
  if (!fs.existsSync(manifestPath)) {
    addViolation(
      "LP-DOC-001",
      manifestPath,
      1,
      "Missing formal/models.manifest.json single-source TLA+ manifest.",
      syncRemediation
    );
  } else {
    let manifest;
    try {
      manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    } catch (err) {
      addViolation(
        "LP-DOC-001",
        manifestPath,
        1,
        `Invalid JSON in formal/models.manifest.json: ${err.message}`,
        "Fix JSON syntax in formal/models.manifest.json."
      );
      manifest = null;
    }
    if (manifest !== null) {
      if (manifest.schemaVersion !== "1.0.0" || !Array.isArray(manifest.models) || manifest.models.length === 0) {
        addViolation(
          "LP-DOC-001",
          manifestPath,
          1,
          "formal/models.manifest.json must declare schemaVersion '1.0.0' and a non-empty models array.",
          syncRemediation
        );
      } else {
        const manifestModels = new Set();
        for (const entry of manifest.models) {
          if (!entry || typeof entry.name !== "string" || entry.name.trim() === "") {
            addViolation(
              "LP-DOC-001",
              manifestPath,
              1,
              "Every model entry in formal/models.manifest.json must have a non-empty string 'name'.",
              syncRemediation
            );
            continue;
          }
          if (manifestModels.has(entry.name)) {
            addViolation(
              "LP-DOC-001",
              manifestPath,
              1,
              `Duplicate TLA+ model '${entry.name}' in formal/models.manifest.json.`,
              "List each formal/*.tla model exactly once in formal/models.manifest.json."
            );
            continue;
          }
          manifestModels.add(entry.name);
          if (typeof entry.deadlock !== "boolean") {
            addViolation(
              "LP-DOC-001",
              manifestPath,
              1,
              `Model '${entry.name}' in formal/models.manifest.json must specify boolean 'deadlock'.`,
              "Declare deadlock: true or false for each model."
            );
          }
          if (!Array.isArray(entry.faults)) {
            addViolation(
              "LP-DOC-001",
              manifestPath,
              1,
              `Model '${entry.name}' in formal/models.manifest.json must specify a 'faults' array.`,
              "Declare faults: [] (or the model's Fault mutation cases)."
            );
            continue;
          }

          if (!formalModels.has(entry.name) || !formalCfgs.has(entry.name)) {
            continue;
          }

          const tlaPath = path.join(formalDir, `${entry.name}.tla`);
          const cfgPath = path.join(formalDir, `${entry.name}.cfg`);
          const tlaText = fs.readFileSync(tlaPath, "utf8");
          const cfgText = fs.readFileSync(cfgPath, "utf8");
          const tlaOps = parseTlaOperators(tlaText);
          const cfgProps = parseCfgProperties(cfgText);
          const tlaFaults = parseTlaFaultNames(tlaText);

          for (const dep of entry.deps ?? []) {
            if (typeof dep !== "string" || !dep.endsWith(".tla") || !fs.existsSync(path.join(formalDir, dep))) {
              addViolation(
                "LP-DOC-001",
                manifestPath,
                1,
                `Model '${entry.name}' lists invalid or missing TLA+ dependency '${dep}' in formal/models.manifest.json.`,
                "Reference only existing formal/*.tla files in deps."
              );
            }
          }

          for (const witness of entry.witnesses ?? []) {
            if (!witness || typeof witness.invariant !== "string" || !tlaOps.has(witness.invariant)) {
              addViolation(
                "LP-DOC-001",
                manifestPath,
                1,
                `Model '${entry.name}' witness '${witness?.invariant ?? "<missing>"}' is not defined in formal/${entry.name}.tla.`,
                "Ensure every reachability witness references an active TLA+ operator."
              );
            }
          }

          const manifestFaults = new Set();
          for (const f of entry.faults) {
            if (!f || typeof f.fault !== "string" || !f.fault || f.fault === "none" || typeof f.expect !== "string" || !f.expect) {
              addViolation(
                "LP-DOC-001",
                manifestPath,
                1,
                `Malformed fault entry for '${entry.name}' in formal/models.manifest.json (requires non-empty fault != 'none' and expect).`,
                "Fix fault entry schema in formal/models.manifest.json."
              );
              continue;
            }
            const dupKey = `${f.route ?? ""}:${f.fault}`;
            if (manifestFaults.has(dupKey)) {
              addViolation(
                "LP-DOC-001",
                manifestPath,
                1,
                `Duplicate fault '${f.fault}' for '${entry.name}' in formal/models.manifest.json.`,
                "Remove duplicate fault entries in formal/models.manifest.json."
              );
            }
            manifestFaults.add(dupKey);

            if (!tlaFaults.has(f.fault)) {
              addViolation(
                "LP-DOC-001",
                manifestPath,
                1,
                `Stale fault '${f.fault}' for '${entry.name}' in formal/models.manifest.json (not found in formal/${entry.name}.tla).`,
                "Keep formal/models.manifest.json faults synchronized with Fault guards in formal/*.tla."
              );
            }
            if (!tlaOps.has(f.expect) || !cfgProps.has(f.expect)) {
              addViolation(
                "LP-DOC-001",
                manifestPath,
                1,
                `Expected violated invariant/property '${f.expect}' for '${entry.name}' fault '${f.fault}' is not checked in formal/${entry.name}.cfg.`,
                "Ensure every fault's expect invariant/property exists in both the .tla module and active .cfg INVARIANTS/PROPERTIES."
              );
            }
          }

          const coveredFaultNames = new Set(entry.faults.map((f) => f?.fault).filter(Boolean));
          for (const tlaFault of [...tlaFaults].sort()) {
            if (!coveredFaultNames.has(tlaFault)) {
              addViolation(
                "LP-DOC-001",
                manifestPath,
                1,
                `TLA+ Fault '${tlaFault}' defined in formal/${entry.name}.tla is missing from formal/models.manifest.json.`,
                "Add every TLA+ Fault mutation to formal/models.manifest.json so CI and verify-all.ps1 check invariant sensitivity."
              );
            }
          }
        }
        compareModelSets(addViolation, manifestPath, "formal/models.manifest.json", manifestModels, formalModels, syncRemediation);
      }
    }
  }

  // 1) scripts/verify-all.ps1
  const verifyAllPath = path.join(root, "scripts", "verify-all.ps1");
  if (!fs.existsSync(verifyAllPath)) {
    addViolation("LP-DOC-001", verifyAllPath, 1, "Missing scripts/verify-all.ps1.", syncRemediation);
  } else {
    const verifyText = fs.readFileSync(verifyAllPath, "utf8");
    const verifyClean = stripPsComments(verifyText);
    const usesUnifiedRunner =
      /formal[\\/]run-tla-models\.mjs\b/.test(verifyClean) &&
      /formal[\\/]models\.manifest\.json\b/.test(verifyClean);
    if (!usesUnifiedRunner) {
      const { foundBlock, models } = extractVerifyAllModels(verifyText);
      if (!foundBlock) {
        addViolation(
          "LP-DOC-001",
          verifyAllPath,
          1,
          "scripts/verify-all.ps1 must invoke formal/run-tla-models.mjs with formal/models.manifest.json.",
          syncRemediation
        );
      } else {
        compareModelSets(addViolation, verifyAllPath, "scripts/verify-all.ps1", models, formalModels, syncRemediation);
      }
    }
  }

  // 2) .github/workflows/ci.yml
  const ciPath = path.join(root, ".github", "workflows", "ci.yml");
  if (!fs.existsSync(ciPath)) {
    addViolation("LP-DOC-001", ciPath, 1, "Missing .github/workflows/ci.yml.", syncRemediation);
  } else {
    const ciText = fs.readFileSync(ciPath, "utf8");
    const rawFormalJob = extractYamlJobBlock(ciText, "formal-tla");
    if (rawFormalJob === null) {
      addViolation(
        "LP-DOC-001",
        ciPath,
        1,
        "Unable to locate formal-tla job in .github/workflows/ci.yml.",
        syncRemediation
      );
    } else {
      const jobClean = stripHashCommentsPerLine(rawFormalJob);
      const usesUnifiedRunner =
        /formal\/run-tla-models\.mjs\b/.test(jobClean) &&
        /formal\/models\.manifest\.json\b/.test(jobClean);
      if (!usesUnifiedRunner) {
        const { models } = extractCiTlaModels(ciText);
        if (models.size === 0) {
          addViolation(
            "LP-DOC-001",
            ciPath,
            1,
            ".github/workflows/ci.yml (formal-tla) must invoke formal/run-tla-models.mjs with formal/models.manifest.json.",
            syncRemediation
          );
        } else {
          compareModelSets(addViolation, ciPath, ".github/workflows/ci.yml (formal-tla)", models, formalModels, syncRemediation);
        }
      }
    }
  }

  // 3) docs/verification/tla-coverage-report.md
  const coverageReportPath = path.join(root, "docs", "verification", "tla-coverage-report.md");
  if (!fs.existsSync(coverageReportPath)) {
    addViolation(
      "LP-DOC-001",
      coverageReportPath,
      1,
      "Missing docs/verification/tla-coverage-report.md.",
      syncRemediation
    );
  } else {
    const reportText = fs.readFileSync(coverageReportPath, "utf8");
    const reportTlaModels = new Set(
      [...reportText.matchAll(/(?<![A-Za-z0-9_*])([A-Za-z_][A-Za-z0-9_]*)\.tla\b/g)].map((m) => m[1])
    );
    compareModelSets(
      addViolation,
      coverageReportPath,
      "docs/verification/tla-coverage-report.md (.tla table)",
      reportTlaModels,
      formalModels,
      syncRemediation
    );

    const reportTables = parseMarkdownTables(reportText);
    for (const table of reportTables) {
      const modelColIdx = table.headers.findIndex((h) => /^TLA\+\s+Model\(s\)$/i.test(h));
      if (modelColIdx < 0) continue;
      const featureModels = new Set();
      for (const row of table.rows) {
        for (const match of row.cells[modelColIdx].matchAll(/`([A-Za-z_][A-Za-z0-9_]*)`/g)) {
          featureModels.add(match[1]);
        }
      }
      compareModelSets(
        addViolation,
        coverageReportPath,
        "docs/verification/tla-coverage-report.md (feature coverage table)",
        featureModels,
        formalModels,
        syncRemediation
      );
    }
  }

  // 4) docs/security/THREAT_MODEL.md — links, repo paths, LP-* rule IDs, TLA+ models/operators & pentest suite traceability
  const knownRuleIds = collectKnownGuardrailRuleIds(root);
  const tlaOpsCache = new Map();
  const cfgPropsCache = new Map();
  const getTlaOps = (filePath) => {
    if (!tlaOpsCache.has(filePath)) {
      tlaOpsCache.set(filePath, fs.existsSync(filePath) ? parseTlaOperators(fs.readFileSync(filePath, "utf8")) : null);
    }
    return tlaOpsCache.get(filePath);
  };
  const getCfgProps = (filePath) => {
    if (!cfgPropsCache.has(filePath)) {
      cfgPropsCache.set(filePath, fs.existsSync(filePath) ? parseCfgProperties(fs.readFileSync(filePath, "utf8")) : null);
    }
    return cfgPropsCache.get(filePath);
  };

  const adaptersIndexPath = path.join(root, "formal", "conformance", "adapters", "index.mjs");
  let registeredModels = new Set();
  if (!fs.existsSync(adaptersIndexPath)) {
    addViolation(
      "LP-DOC-001",
      adaptersIndexPath,
      1,
      "Missing formal/conformance/adapters/index.mjs.",
      "Maintain TLA+ conformance adapters for all formal/*.tla models in formal/conformance/adapters/index.mjs."
    );
  } else {
    if (canonicalFsPath(root) === canonicalFsPath(DEFAULT_ROOT)) {
      registeredModels = new Set(listSupportedModels());
    } else {
      const idxText = stripTsComments(fs.readFileSync(adaptersIndexPath, "utf8"));
      for (const m of idxText.matchAll(/\bmodel\s*:\s*["']([A-Za-z0-9_]+)["']/g)) {
        registeredModels.add(m[1]);
      }
      const adaptersDir = path.dirname(adaptersIndexPath);
      for (const imp of idxText.matchAll(/from\s+["'](\.\/[^"']+)["']/g)) {
        const modPath = path.join(adaptersDir, imp[1]);
        if (fs.existsSync(modPath)) {
          const modText = stripTsComments(fs.readFileSync(modPath, "utf8"));
          for (const m of modText.matchAll(/\bmodel\s*:\s*["']([A-Za-z0-9_]+)["']/g)) {
            registeredModels.add(m[1]);
          }
        }
      }
    }
    for (const model of [...formalModels].sort()) {
      if (!registeredModels.has(model)) {
        addViolation(
          "LP-DOC-001",
          adaptersIndexPath,
          1,
          `TLA+ model '${model}.tla' has no registered conformance adapter in formal/conformance/adapters/index.mjs.`,
          `Add and register a conformance adapter for '${model}' in formal/conformance/adapters/index.mjs.`
        );
      }
    }
    for (const model of [...registeredModels].sort()) {
      if (!formalModels.has(model)) {
        addViolation(
          "LP-DOC-001",
          adaptersIndexPath,
          1,
          `Registered conformance adapter '${model}' has no matching formal/${model}.tla.`,
          `Remove stale adapter '${model}' or add formal/${model}.tla.`
        );
      }
    }
  }

  const expectedInventoryPath = path.join(root, "formal", "conformance", "runners", "android", "expected-traces.json");
  if (!fs.existsSync(expectedInventoryPath)) {
    addViolation(
      "LP-DOC-001",
      expectedInventoryPath,
      1,
      "Missing formal/conformance/runners/android/expected-traces.json.",
      "Maintain expected-traces.json synchronized with Android ConformanceTraceBuilder tests."
    );
  } else {
    let inventory;
    try {
      inventory = JSON.parse(fs.readFileSync(expectedInventoryPath, "utf8"));
    } catch (err) {
      addViolation(
        "LP-DOC-001",
        expectedInventoryPath,
        1,
        `Invalid JSON in expected-traces.json: ${err.message}`,
        "Fix JSON syntax in formal/conformance/runners/android/expected-traces.json."
      );
      inventory = null;
    }
    if (inventory !== null) {
      if (inventory.schemaVersion !== "1.0.0" || inventory.runner !== "android" || !Array.isArray(inventory.traces) || inventory.traces.length === 0) {
        addViolation(
          "LP-DOC-001",
          expectedInventoryPath,
          1,
          "expected-traces.json must declare schemaVersion '1.0.0', runner 'android', and a non-empty traces array.",
          "Update formal/conformance/runners/android/expected-traces.json."
        );
      } else {
        const expectedMap = new Map();
        const hasAdaptersIndex = fs.existsSync(adaptersIndexPath);
        for (const entry of inventory.traces) {
          if (!entry || typeof entry.traceId !== "string" || typeof entry.model !== "string" || typeof entry.feature !== "string") {
            addViolation(
              "LP-DOC-001",
              expectedInventoryPath,
              1,
              "Every entry in expected-traces.json must specify string traceId, model, and feature.",
              "Fix malformed trace entry in formal/conformance/runners/android/expected-traces.json."
            );
            continue;
          }
          if (expectedMap.has(entry.traceId)) {
            addViolation(
              "LP-DOC-001",
              expectedInventoryPath,
              1,
              `Duplicate traceId '${entry.traceId}' in expected-traces.json.`,
              "Ensure each traceId in formal/conformance/runners/android/expected-traces.json is unique."
            );
            continue;
          }
          expectedMap.set(entry.traceId, entry);
          if (!formalModels.has(entry.model)) {
            addViolation(
              "LP-DOC-001",
              expectedInventoryPath,
              1,
              `expected-traces.json entry '${entry.traceId}' references unknown TLA+ model '${entry.model}'.`,
              "Reference an existing formal/*.tla model in expected-traces.json."
            );
          }
          if (hasAdaptersIndex && !registeredModels.has(entry.model)) {
            addViolation(
              "LP-DOC-001",
              expectedInventoryPath,
              1,
              `expected-traces.json entry '${entry.traceId}' references model '${entry.model}' with no registered TLA+ trace adapter.`,
              "Register a TLA+ adapter in formal/conformance/adapters/index.mjs or fix the model name."
            );
          }
        }

        const kotlinTraces = extractAndroidConformanceTraces(root);
        const kotlinMap = new Map();
        for (const kt of kotlinTraces) {
          if (kotlinMap.has(kt.traceId)) {
            addViolation(
              "LP-DOC-001",
              kt.file,
              kt.line,
              `Duplicate Android ConformanceTraceBuilder traceId '${kt.traceId}'.`,
              "Use a unique traceId per Android conformance trace."
            );
            continue;
          }
          kotlinMap.set(kt.traceId, kt);
          const inv = expectedMap.get(kt.traceId);
          if (!inv) {
            addViolation(
              "LP-DOC-001",
              kt.file,
              kt.line,
              `Android conformance trace '${kt.traceId}' is missing from formal/conformance/runners/android/expected-traces.json.`,
              "Add the trace entry to formal/conformance/runners/android/expected-traces.json."
            );
          } else if (inv.model !== kt.model || inv.feature !== kt.feature) {
            addViolation(
              "LP-DOC-001",
              kt.file,
              kt.line,
              `Android conformance trace '${kt.traceId}' metadata mismatch vs expected-traces.json (expected ${inv.model}/${inv.feature}, got ${kt.model}/${kt.feature}).`,
              "Synchronize model and feature between Android conformance tests and expected-traces.json."
            );
          }
        }
        for (const [traceId] of expectedMap) {
          if (!kotlinMap.has(traceId)) {
            addViolation(
              "LP-DOC-001",
              expectedInventoryPath,
              1,
              `expected-traces.json entry '${traceId}' is not emitted by any Android *ConformanceTest.kt.`,
              "Emit the trace in Android conformance tests or remove the stale entry from expected-traces.json."
            );
          }
        }
      }
    }
  }

  if (fs.existsSync(ciPath)) {
    const ciText = fs.readFileSync(ciPath, "utf8");
    const fcBlock = extractYamlJobBlock(ciText, "formal-conformance");
    if (!fcBlock || !/validate-android-traces\.mjs/.test(stripHashCommentsPerLine(fcBlock))) {
      addViolation(
        "LP-DOC-001",
        ciPath,
        1,
        ".github/workflows/ci.yml formal-conformance job must invoke validate-android-traces.mjs.",
        "Invoke formal/conformance/runners/android/validate-android-traces.mjs in the formal-conformance job."
      );
    }
  }

  if (fs.existsSync(verifyAllPath)) {
    const verifyText = stripPsComments(fs.readFileSync(verifyAllPath, "utf8"));
    const verifyLibPath = path.join(root, "scripts", "verify-all-lib.ps1");
    const verifyLibText = fs.existsSync(verifyLibPath) ? stripPsComments(fs.readFileSync(verifyLibPath, "utf8")) : "";
    if (!/validate-android-traces\.mjs/.test(verifyText) && !/validate-android-traces\.mjs/.test(verifyLibText)) {
      addViolation(
        "LP-DOC-001",
        verifyAllPath,
        1,
        "scripts/verify-all.ps1 must invoke validate-android-traces.mjs to validate fresh Android traces.",
        "Invoke formal/conformance/runners/android/validate-android-traces.mjs in scripts/verify-all.ps1."
      );
    }
  }

  const threatModelPath = path.join(root, "docs", "security", "THREAT_MODEL.md");
  const pentestArtifacts = [
    ".github/workflows/security-pentest.yml",
    "crates/e2e-tests/tests/pentest_protocol_crypto.rs",
    "extension/tests/pentest-dom-extension.test.ts",
    "android/app/src/test/java/com/localpass/app/security/AndroidSecurityPentestTest.kt",
    "crates/pc-helper/tests/pentest_ipc_installer.rs",
    "scripts/pentest-installer.test.mjs",
  ];
  for (const relArtifact of pentestArtifacts) {
    const absArtifact = path.join(root, ...relArtifact.split("/"));
    if (!fs.existsSync(absArtifact)) {
      addViolation(
        "LP-DOC-001",
        absArtifact,
        1,
        `Missing continuous pentest artifact '${relArtifact}'.`,
        "Maintain .github/workflows/security-pentest.yml and all 5 automated pentest suite files."
      );
    }
  }
  if (!fs.existsSync(threatModelPath)) {
    addViolation(
      "LP-DOC-001",
      threatModelPath,
      1,
      "Missing docs/security/THREAT_MODEL.md.",
      "Maintain docs/security/THREAT_MODEL.md synchronized with repo paths, TLA+ models, LP-* rules, and pentest suites."
    );
  } else {
    const tmText = fs.readFileSync(threatModelPath, "utf8");
    const tmDir = path.dirname(threatModelPath);
    const tmLines = tmText.split(/\r?\n/);
    const nonFencedLines = [];
    const repoPrefixes = ["./", "../", "crates/", "extension/", "android/", "formal/", "scripts/", "spec/", "docs/", ".github/"];
    let inFence = false;
    for (let i = 0; i < tmLines.length; i++) {
      const line = tmLines[i];
      const lineNo = i + 1;
      if (/^\s*```/.test(line)) {
        inFence = !inFence;
        continue;
      }
      if (inFence) continue;
      nonFencedLines.push(line);

      for (const match of line.matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
        const rawTarget = match[1].trim();
        if (!rawTarget || /^(?:https?:|mailto:|#)/i.test(rawTarget)) continue;
        const cleanTarget = rawTarget.split(/[?#]/)[0];
        if (!cleanTarget) continue;
        const resolved = path.resolve(tmDir, cleanTarget);
        if (!fs.existsSync(resolved)) {
          addViolation(
            "LP-DOC-001",
            threatModelPath,
            lineNo,
            `Broken relative markdown link '${rawTarget}' in docs/security/THREAT_MODEL.md.`,
            "Update or remove the broken link in docs/security/THREAT_MODEL.md."
          );
        }
      }

      for (const match of line.matchAll(/`([^`]+)`/g)) {
        const token = match[1].trim();
        if (!token || /\s/.test(token) || /:\/\/|[<>|*]/.test(token)) continue;
        if (token.includes("/") && repoPrefixes.some((p) => token.startsWith(p))) {
          const cleanPath = token.replace(/:L?\d+(?:-L?\d+)?$/, "");
          const resolved =
            cleanPath.startsWith("./") || cleanPath.startsWith("../")
              ? path.resolve(tmDir, cleanPath)
              : path.join(root, cleanPath);
          if (!fs.existsSync(resolved)) {
            addViolation(
              "LP-DOC-001",
              threatModelPath,
              lineNo,
              `Backticked repository path '${token}' in docs/security/THREAT_MODEL.md does not exist on disk.`,
              "Update docs/security/THREAT_MODEL.md so every repo-prefixed path matches an existing file or directory."
            );
          }
        }
      }

      for (const match of line.matchAll(/\b(LP-[A-Z]+-\d+)\b/g)) {
        const ruleId = match[1];
        if (!knownRuleIds.has(ruleId)) {
          addViolation(
            "LP-DOC-001",
            threatModelPath,
            lineNo,
            `Unknown guardrail rule ID '${ruleId}' referenced in docs/security/THREAT_MODEL.md.`,
            `Use a valid guardrail rule ID from scripts/guardrails.mjs (${[...knownRuleIds].sort().join(", ")}).`
          );
        }
      }

      for (const match of line.matchAll(/(?<![A-Za-z0-9_*])([A-Za-z_][A-Za-z0-9_]*)\.(tla|cfg)\b/g)) {
        const modelName = match[1];
        const ext = match[2];
        const modelFile = path.join(formalDir, `${modelName}.${ext}`);
        if (!fs.existsSync(modelFile)) {
          addViolation(
            "LP-DOC-001",
            threatModelPath,
            lineNo,
            `Referenced TLA+ file '${modelName}.${ext}' in docs/security/THREAT_MODEL.md does not exist in formal/.`,
            "Reference only existing formal/*.tla and formal/*.cfg files in docs/security/THREAT_MODEL.md."
          );
        }
      }

      for (const match of line.matchAll(/`([A-Za-z_][A-Za-z0-9_]*)\.tla`\s*\(([^)\r\n]+)\)/g)) {
        const modelName = match[1];
        const ops = getTlaOps(path.join(formalDir, `${modelName}.tla`));
        if (!ops) continue;
        for (const opMatch of match[2].matchAll(/`([A-Za-z_][A-Za-z0-9_]*)`/g)) {
          const opName = opMatch[1];
          if (!ops.has(opName)) {
            addViolation(
              "LP-DOC-001",
              threatModelPath,
              lineNo,
              `TLA+ action/operator '${opName}' referenced in docs/security/THREAT_MODEL.md is not defined in ${modelName}.tla.`,
              `Keep action/operator names in docs/security/THREAT_MODEL.md synchronized with definitions in formal/${modelName}.tla.`
            );
          }
        }
      }
    }

    const nonFencedText = nonFencedLines.join("\n");
    for (const relArtifact of pentestArtifacts) {
      const base = path.basename(relArtifact);
      if (!nonFencedText.includes(relArtifact) && !nonFencedText.includes(base)) {
        addViolation(
          "LP-DOC-001",
          threatModelPath,
          1,
          `docs/security/THREAT_MODEL.md does not reference continuous pentest artifact '${relArtifact}'.`,
          "Document every pentest suite and .github/workflows/security-pentest.yml in docs/security/THREAT_MODEL.md."
        );
      }
    }
  }

  // 5) docs/FEATURE_MAP.md — model sync, links, repo paths, rule IDs, and TLA+ actions/properties
  const featureMapPath = path.join(root, "docs", "FEATURE_MAP.md");
  if (!fs.existsSync(featureMapPath)) {
    addViolation("LP-DOC-001", featureMapPath, 1, "Missing docs/FEATURE_MAP.md.", syncRemediation);
    return violations;
  }

  const featureMapText = fs.readFileSync(featureMapPath, "utf8");
  const featureMapDir = path.dirname(featureMapPath);
  const featureMapTlaModels = new Set(
    [...featureMapText.matchAll(/(?<![A-Za-z0-9_*])([A-Za-z_][A-Za-z0-9_]*)\.tla\b/g)].map((m) => m[1])
  );
  compareModelSets(
    addViolation,
    featureMapPath,
    "docs/FEATURE_MAP.md (.tla references)",
    featureMapTlaModels,
    formalModels,
    syncRemediation
  );

  const featureMapCfgModels = new Set(
    [...featureMapText.matchAll(/(?<![A-Za-z0-9_*])([A-Za-z_][A-Za-z0-9_]*)\.cfg\b/g)].map((m) => m[1])
  );
  compareModelSets(
    addViolation,
    featureMapPath,
    "docs/FEATURE_MAP.md (.cfg references)",
    featureMapCfgModels,
    formalModels,
    syncRemediation
  );

  const repoBasenames = buildRepoBasenameIndex(root);
  const lines = featureMapText.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;

    // Relative markdown links: [label](target)
    for (const match of line.matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
      const rawTarget = match[1].trim();
      if (!rawTarget || /^(?:https?:|mailto:|#)/i.test(rawTarget)) continue;
      const cleanTarget = rawTarget.split(/[?#]/)[0];
      if (!cleanTarget) continue;
      const resolved = path.resolve(featureMapDir, cleanTarget);
      if (!fs.existsSync(resolved)) {
        addViolation(
          "LP-DOC-001",
          featureMapPath,
          lineNo,
          `Broken relative markdown link '${rawTarget}' in docs/FEATURE_MAP.md.`,
          "Update or remove the broken path so every link in docs/FEATURE_MAP.md points to an existing file or directory."
        );
      }
    }

    // Backticked repo file/directory paths
    for (const match of line.matchAll(/`([^`]+)`/g)) {
      const token = match[1].trim();
      if (!token || /\s/.test(token) || /:\/\/|[<>|]/.test(token)) continue;
      if (token.includes("/")) {
        if (token.includes("*")) {
          const baseDir = token.slice(0, token.indexOf("*")).replace(/\/+$/, "");
          if (baseDir) {
            const resolvedBase =
              baseDir.startsWith("./") || baseDir.startsWith("../")
                ? path.resolve(featureMapDir, baseDir)
                : path.join(root, baseDir);
            if (!fs.existsSync(resolvedBase)) {
              addViolation(
                "LP-DOC-001",
                featureMapPath,
                lineNo,
                `Backticked glob path '${token}' references non-existent directory '${baseDir}'.`,
                "Fix the directory path in docs/FEATURE_MAP.md so it points to an existing repository directory."
              );
            }
          }
          continue;
        }
        const resolved =
          token.startsWith("./") || token.startsWith("../")
            ? path.resolve(featureMapDir, token)
            : path.join(root, token);
        if (!fs.existsSync(resolved)) {
          addViolation(
            "LP-DOC-001",
            featureMapPath,
            lineNo,
            `Backticked repository path '${token}' does not exist on disk.`,
            "Update docs/FEATURE_MAP.md so every backticked repo path matches an existing file or directory."
          );
        }
      } else if (KNOWN_FILE_EXT_REGEX.test(token)) {
        const exists =
          token.endsWith(".tla") || token.endsWith(".cfg")
            ? fs.existsSync(path.join(formalDir, token))
            : repoBasenames.has(token);
        if (!exists) {
          addViolation(
            "LP-DOC-001",
            featureMapPath,
            lineNo,
            `Backticked file reference '${token}' does not exist in the repository.`,
            "Update docs/FEATURE_MAP.md to reference an existing file."
          );
        }
      }
    }

    // LP-* guardrail rule IDs
    for (const match of line.matchAll(/\b(LP-[A-Z]+-\d+)\b/g)) {
      const ruleId = match[1];
      if (!knownRuleIds.has(ruleId)) {
        addViolation(
          "LP-DOC-001",
          featureMapPath,
          lineNo,
          `Unknown guardrail rule ID '${ruleId}' referenced in docs/FEATURE_MAP.md (not defined in scripts/guardrails.mjs).`,
          `Use a valid guardrail rule ID from scripts/guardrails.mjs (${[...knownRuleIds].sort().join(", ")}).`
        );
      }
    }
  }

  // Validate TLA+ action/operator names and .cfg invariants/properties in FEATURE_MAP tables

  for (const table of parseMarkdownTables(featureMapText)) {
    const tlaColIdx = table.headers.findIndex((h) => /TLA\+\s+Module/i.test(h));
    const propColIdx = table.headers.findIndex((h) => /Checked\s+Safety|Liveness\s+Properties/i.test(h));

    for (const row of table.rows) {
      if (tlaColIdx >= 0) {
        const cell = row.cells[tlaColIdx];
        for (const match of cell.matchAll(/\[([^\]\r\n]+\.tla)\]\(([^)\r\n]+)\)\s*\(([^)\r\n]+)\)/g)) {
          const modelLabel = match[1];
          const resolvedTla = path.resolve(featureMapDir, match[2].trim().split(/[?#]/)[0]);
          const ops = getTlaOps(resolvedTla);
          if (!ops) continue;
          for (const opMatch of match[3].matchAll(/`([A-Za-z_][A-Za-z0-9_]*)`/g)) {
            const opName = opMatch[1];
            if (!ops.has(opName)) {
              addViolation(
                "LP-DOC-001",
                featureMapPath,
                row.line,
                `TLA+ action/operator '${opName}' referenced in docs/FEATURE_MAP.md is not defined in ${modelLabel}.`,
                `Keep action/operator names in docs/FEATURE_MAP.md synchronized with definitions in formal/${modelLabel}.`
              );
            }
          }
        }
      }

      if (propColIdx >= 0) {
        const cell = row.cells[propColIdx];
        for (const seg of cell.split(";")) {
          const cfgMatch = /`([A-Za-z_][A-Za-z0-9_]*\.cfg)`\s*:(.*)/.exec(seg);
          if (!cfgMatch) continue;
          const cfgName = cfgMatch[1];
          const cfgPath = path.join(formalDir, cfgName);
          const props = getCfgProps(cfgPath);
          if (!props) continue;
          for (const propMatch of cfgMatch[2].matchAll(/`([A-Za-z_][A-Za-z0-9_]*)`/g)) {
            const propName = propMatch[1];
            if (!props.has(propName)) {
              addViolation(
                "LP-DOC-001",
                featureMapPath,
                row.line,
                `TLA+ property/invariant '${propName}' referenced in docs/FEATURE_MAP.md is not declared in formal/${cfgName}.`,
                `Ensure '${propName}' is listed under INVARIANT(S)/PROPERTY in formal/${cfgName} or update docs/FEATURE_MAP.md.`
              );
            }
          }
        }
      }
    }

    const featIdColIdx = table.headers.findIndex((h) => /^Feature\s+ID$/i.test(h));
    const secLinesColIdx = table.headers.findIndex((h) => /^Section\s+Lines$/i.test(h));
    if (featIdColIdx >= 0 && secLinesColIdx >= 0) {
      const actualSections = new Map();
      const headingIndices = [];
      for (let idx = 0; idx < lines.length; idx++) {
        const hm = /^##\s+(FEAT-\d+)\b/.exec(lines[idx]);
        if (hm) {
          headingIndices.push({ featId: hm[1], startLine1: idx + 1, idx0: idx });
        }
      }
      for (let h = 0; h < headingIndices.length; h++) {
        const cur = headingIndices[h];
        const limit0 = h + 1 < headingIndices.length ? headingIndices[h + 1].idx0 : lines.length;
        let endIdx0 = limit0 - 1;
        while (endIdx0 > cur.idx0 && (/^\s*$/.test(lines[endIdx0]) || /^\s*---\s*$/.test(lines[endIdx0]))) {
          endIdx0--;
        }
        actualSections.set(cur.featId, { start: cur.startLine1, end: endIdx0 + 1 });
      }

      for (const row of table.rows) {
        const featId = (row.cells[featIdColIdx] ?? "").replace(/\*/g, "").trim();
        const rangeCell = row.cells[secLinesColIdx] ?? "";
        const rm = /`L(\d+)-L(\d+)`/.exec(rangeCell);
        const actual = actualSections.get(featId);
        if (!actual) {
          addViolation(
            "LP-DOC-001",
            featureMapPath,
            row.line,
            `Quick Feature Index row '${featId}' has no matching '## ${featId}:' section in docs/FEATURE_MAP.md.`,
            `Add section '## ${featId}: ...' or update the Quick Feature Index table in docs/FEATURE_MAP.md.`
          );
        } else if (!rm || Number(rm[1]) !== actual.start || Number(rm[2]) !== actual.end) {
          addViolation(
            "LP-DOC-001",
            featureMapPath,
            row.line,
            `Quick Feature Index line range '${rangeCell}' for ${featId} drifted from actual section lines L${actual.start}-L${actual.end}.`,
            `Update the Section Lines cell for ${featId} in docs/FEATURE_MAP.md to \`L${actual.start}-L${actual.end}\`.`
          );
        }
      }
    }
  }

  // 6) Guardrails modularization budget — keep scripts/guardrails.mjs thin and domain modules <= 80 KB
  const guardrailsEntry = path.join(root, "scripts", "guardrails.mjs");
  const guardrailsModDir = path.join(root, "scripts", "guardrails");
  if (fs.existsSync(guardrailsModDir)) {
    if (fs.existsSync(guardrailsEntry)) {
      const entryLineCount = fs.readFileSync(guardrailsEntry, "utf8").split(/\r?\n/).length;
      if (entryLineCount > 160) {
        addViolation(
          "LP-DOC-001",
          guardrailsEntry,
          1,
          `scripts/guardrails.mjs grew to ${entryLineCount} lines (max 160 for thin CLI barrel).`,
          "Place guardrail logic inside domain modules under scripts/guardrails/*.mjs rather than bloating scripts/guardrails.mjs."
        );
      }
    }
    for (const entry of fs.readdirSync(guardrailsModDir)) {
      if (!entry.endsWith(".mjs")) continue;
      const modPath = path.join(guardrailsModDir, entry);
      const sizeBytes = fs.statSync(modPath).size;
      if (sizeBytes > 81920) {
        addViolation(
          "LP-DOC-001",
          modPath,
          1,
          `Guardrail module 'scripts/guardrails/${entry}' is ${sizeBytes} bytes (max 81920 bytes / 80 KB).`,
          "Split oversized guardrail modules by domain under scripts/guardrails/ to bound agent context reads."
        );
      }
    }
  }

  return violations;
}

// ---------------------------------------------------------------------------
// LP-DOC-002: English-Only Repository Documentation (Except README.ja.md)
// ---------------------------------------------------------------------------
const JAPANESE_TEXT_REGEX =
  /[\u3000-\u303F\u3040-\u309F\u30A0-\u30FF\u31F0-\u31FF\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\uFF01-\uFF9F]/;
const README_JA_SWITCHER_LINK_REGEX = /\[\u65E5\u672C\u8A9E\]\(\s*(?:\.\/)?README\.ja\.md(?:#[^)]*)?\s*\)/g;

export function checkEnglishOnlyDocs(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const remediation =
    "Write all repository Markdown documentation in English; only the root README.ja.md file may contain Japanese text.";
  const mdFiles = walkFiles(root, [".md"], DOC_WALK_EXCLUDE_DIRS).sort();

  for (const file of mdFiles) {
    const rel = path.relative(root, file).replace(/\\/g, "/");
    if (rel === "README.ja.md") continue;

    const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const candidate =
        rel === "README.md"
          ? lines[i].replace(README_JA_SWITCHER_LINK_REGEX, "")
          : lines[i];
      const match = JAPANESE_TEXT_REGEX.exec(candidate);
      if (match) {
        addViolation(
          "LP-DOC-002",
          file,
          i + 1,
          `Non-English (Japanese/CJK) text detected in '${rel}' (matched '${match[0]}'). Repository Markdown docs must be English-only except root README.ja.md.`,
          remediation
        );
      }
    }
  }

  return violations;
}

// ---------------------------------------------------------------------------
// 11. CI & Supply-Chain Baseline (LP-CI-001)
// ---------------------------------------------------------------------------
const ACTION_SHA_PIN_REGEX = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}$/;
const CARGO_LOCKED_SUBCMD_REGEX =
  /\bcargo(?:\s+(?:\+\S+|-[^\s;|&]+))*\s+(build|test|clippy|check|run|bench)\b/;
const NPM_INSTALL_REGEX = /\bnpm(?:\.cmd)?\s+(?:install|i)(?:\s|$)/i;
const RAW_GRADLE_CMD_REGEX = /(?:^|[;&|]\s*|run:\s*)gradle\s+/;

export function checkSupplyChainGuardrails(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);

  // 11a. .gitignore must not ignore Cargo.lock
  const gitignorePath = path.join(root, ".gitignore");
  if (fs.existsSync(gitignorePath)) {
    const lines = fs.readFileSync(gitignorePath, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const cleaned = stripHashCommentsPerLine(lines[i]).trim();
      if (cleaned === "Cargo.lock" || cleaned === "/Cargo.lock") {
        addViolation(
          "LP-CI-001",
          gitignorePath,
          i + 1,
          "Cargo.lock must not be ignored in .gitignore.",
          "Remove Cargo.lock from .gitignore and commit the lockfile for reproducible Rust builds."
        );
      }
    }
  }

  // 11b. GitHub Actions workflows: SHA pinning, --locked cargo, no npm install, no raw gradle
  const workflowsDir = path.join(root, ".github", "workflows");
  if (fs.existsSync(workflowsDir)) {
    const workflowFiles = walkFiles(workflowsDir, [".yml", ".yaml"]);
    for (const file of workflowFiles) {
      const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const cleanedLine = stripHashCommentsPerLine(lines[i]);

        const usesMatch = /^\s*(?:-\s*)?uses:\s*["']?([^\s"']+)["']?\s*$/.exec(cleanedLine);
        if (usesMatch) {
          const ref = usesMatch[1];
          if (ref.startsWith("./")) continue;
          if (ref.startsWith("docker://")) {
            if (!/@sha256:[0-9a-f]{64}$/.test(ref)) {
              addViolation(
                "LP-CI-001",
                file,
                i + 1,
                `Unpinned Docker action '${ref}' in workflow.`,
                "Pin Docker actions to an immutable @sha256:<64-hex> digest."
              );
            }
            continue;
          }
          if (!ACTION_SHA_PIN_REGEX.test(ref)) {
            addViolation(
              "LP-CI-001",
              file,
              i + 1,
              `Unpinned GitHub Action '${ref}' — must be pinned to a 40-character lowercase commit SHA.`,
              "Resolve the action's tag/branch to its dereferenced 40-char commit SHA (e.g. actions/checkout@<40-hex> # v4.4.0)."
            );
          }
        }

        if (CARGO_LOCKED_SUBCMD_REGEX.test(cleanedLine) && !/\B--locked\b/.test(cleanedLine)) {
          addViolation(
            "LP-CI-001",
            file,
            i + 1,
            `Cargo command missing '--locked': ${cleanedLine.trim()}`,
            "Pass '--locked' to cargo build/test/clippy/check/run/bench in CI so Cargo.lock cannot drift."
          );
        }

        if (NPM_INSTALL_REGEX.test(cleanedLine)) {
          addViolation(
            "LP-CI-001",
            file,
            i + 1,
            `Forbidden 'npm install' in workflow: ${cleanedLine.trim()}`,
            "Use 'npm ci' instead of 'npm install' in CI workflows."
          );
        }

        if (RAW_GRADLE_CMD_REGEX.test(cleanedLine.trim())) {
          addViolation(
            "LP-CI-001",
            file,
            i + 1,
            `Raw 'gradle' command in workflow: ${cleanedLine.trim()}`,
            "Invoke the verified Gradle Wrapper ('./android/gradlew') instead of global 'gradle'."
          );
        }
      }

      const collapsedYml = lines.map((l) => stripHashCommentsPerLine(l)).join("\n").replace(/\\\r?\n/g, " ");
      for (const ymlLine of collapsedYml.split(/\r?\n/)) {
        if (/validate-android-traces\.mjs\b/.test(ymlLine)) {
          if (!/--expected-git-rev\b/.test(ymlLine) || !/--expected-build-id\b/.test(ymlLine)) {
            addViolation(
              "LP-CI-001",
              file,
              1,
              "validate-android-traces.mjs invocation in workflow must pass both --expected-git-rev and --expected-build-id.",
              "Pass --expected-git-rev and --expected-build-id to validate-android-traces.mjs."
            );
          }
        }
      }
    }
  }

  // 11c. PowerShell verification & installer scripts
  const scriptsDir = path.join(root, "scripts");
  if (fs.existsSync(scriptsDir)) {
    for (const entry of fs.readdirSync(scriptsDir)) {
      if (!/^verify-.*\.ps1$/i.test(entry) && entry.toLowerCase() !== "install-native-host.ps1") continue;
      const file = path.join(scriptsDir, entry);
      const content = stripPsComments(fs.readFileSync(file, "utf8"));
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const cleanedLine = lines[i].replace(
          /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g,
          '""'
        );
        if (NPM_INSTALL_REGEX.test(cleanedLine)) {
          addViolation(
            "LP-CI-001",
            file,
            i + 1,
            `Forbidden 'npm install' in script: ${cleanedLine.trim()}`,
            "Replace 'npm install' / 'npm.cmd install' with 'npm ci' / 'npm.cmd ci' to enforce package-lock.json."
          );
        }
        if (CARGO_LOCKED_SUBCMD_REGEX.test(cleanedLine) && !/\B--locked\b/.test(cleanedLine)) {
          addViolation(
            "LP-CI-001",
            file,
            i + 1,
            `Cargo command missing '--locked' in script: ${cleanedLine.trim()}`,
            "Pass '--locked' to cargo build/test/clippy/check/run/bench."
          );
        }
      }
      if (/^verify-.*\.ps1$/i.test(entry)) {
        const collapsedPs = content.replace(/`\r?\n/g, " ");
        for (const match of collapsedPs.matchAll(/validate-android-traces\.mjs\b/g)) {
          const lineStart = collapsedPs.lastIndexOf("\n", match.index) + 1;
          const linePrefix = collapsedPs.slice(lineStart, match.index);
          if (/^\s*(?:throw|Write-(?:Host|Output|Error|Warning))\b/i.test(linePrefix)) {
            continue;
          }
          const rest = collapsedPs.slice(match.index);
          const before = collapsedPs.slice(Math.max(0, match.index - 120), match.index);
          const inArgArray = /@\(\s*(?:[^)]*)$/.test(before);
          const endIdx = inArgArray ? rest.indexOf(")") : rest.search(/[;\r\n]/);
          const stmt = endIdx >= 0 ? rest.slice(0, endIdx) : rest;
          if (!/--expected-git-rev\b/.test(stmt) || !/--expected-build-id\b/.test(stmt)) {
            const lineNum = collapsedPs.slice(0, match.index).split(/\r?\n/).length;
            addViolation(
              "LP-CI-001",
              file,
              lineNum,
              "validate-android-traces.mjs invocation in verification script must pass both --expected-git-rev and --expected-build-id.",
              "Pass --expected-git-rev and --expected-build-id to validate-android-traces.mjs."
            );
          }
        }
      }
      // Also inspect array-built CargoArgs and security invariants in install-native-host.ps1 / uninstall-native-host.ps1
      if (entry.toLowerCase() === "install-native-host.ps1") {
        const cargoArgsMatch = /\$CargoArgs\s*=\s*@\(([^)]*)\)/.exec(content);
        if (cargoArgsMatch && !/--locked/.test(cargoArgsMatch[1])) {
          const lineNum = content.slice(0, cargoArgsMatch.index).split(/\r?\n/).length;
          addViolation(
            "LP-CI-001",
            file,
            lineNum,
            "$CargoArgs in install-native-host.ps1 is missing '--locked'.",
            "Include '--locked' in $CargoArgs so local builds honor Cargo.lock."
          );
        }
      }
    }
  }

  // 11d. Rust conformance scenario runner & extension WASM build script must pass --locked to cargo
  const rustRunnerPath = path.join(root, "formal", "conformance", "runners", "rust", "run-scenarios.mjs");
  if (fs.existsSync(rustRunnerPath)) {
    const content = fs.readFileSync(rustRunnerPath, "utf8");
    for (const spawnMatch of content.matchAll(/spawnSync\s*\(\s*cargoBin\s*,\s*\[([\s\S]*?)\]/g)) {
      if (!/--locked/.test(spawnMatch[1])) {
        const lineNum = content.slice(0, spawnMatch.index).split(/\r?\n/).length;
        addViolation(
          "LP-CI-001",
          rustRunnerPath,
          lineNum,
          "Rust conformance runner invokes cargo build without '--locked'.",
          "Pass '--locked' to cargo build in formal/conformance/runners/rust/run-scenarios.mjs."
        );
      }
    }
  }

  const buildWasmPath = path.join(root, "scripts", "build-extension-wasm.mjs");
  if (fs.existsSync(buildWasmPath)) {
    const content = fs.readFileSync(buildWasmPath, "utf8");
    for (const callMatch of content.matchAll(/runCargo\s*\(\s*\[([\s\S]*?)\]/g)) {
      if (!/--locked/.test(callMatch[1])) {
        const lineNum = content.slice(0, callMatch.index).split(/\r?\n/).length;
        addViolation(
          "LP-CI-001",
          buildWasmPath,
          lineNum,
          "build-extension-wasm.mjs invokes cargo without '--locked'.",
          "Pass '--locked' to every cargo invocation in scripts/build-extension-wasm.mjs."
        );
      }
    }
  }

  // 11e. .github/dependabot.yml must configure cargo, npm (/extension), gradle (/android), and github-actions
  const dependabotPath = path.join(root, ".github", "dependabot.yml");
  if (!fs.existsSync(dependabotPath)) {
    addViolation(
      "LP-CI-001",
      dependabotPath,
      1,
      "Missing .github/dependabot.yml for automated dependency and GitHub Actions updates.",
      "Create .github/dependabot.yml with version: 2 covering cargo (/), npm (/extension), gradle (/android), and github-actions (/)."
    );
  } else {
    const depText = stripHashCommentsPerLine(fs.readFileSync(dependabotPath, "utf8"));
    if (!/^\s*version:\s*2\b/m.test(depText)) {
      addViolation(
        "LP-CI-001",
        dependabotPath,
        1,
        ".github/dependabot.yml must declare version: 2.",
        "Set version: 2 at the top of .github/dependabot.yml."
      );
    }
    const updatesIdx = depText.search(/^\s*updates:\s*$/m);
    const updatesBody = updatesIdx >= 0 ? depText.slice(updatesIdx) : "";
    const firstItem = /^([ \t]*)-\s+/m.exec(updatesBody);
    const itemSplitRe = new RegExp(`^${firstItem?.[1] ?? "  "}-\\s+`, "m");
    const itemBlocks = updatesBody.split(itemSplitRe).slice(1);
    const validIntervals = new Set(["daily", "weekly", "monthly", "quarterly", "semiannually", "yearly", "cron"]);
    const parsedEntries = itemBlocks.map((block) => {
      const eco = /^\s*package-ecosystem\s*:\s*["']?([A-Za-z0-9_-]+)["']?/m.exec(block)?.[1] ?? "";
      const dir = /^\s*directory\s*:\s*["']?([^"'\r\n#]+?)["']?\s*$/m.exec(block)?.[1]?.trim() ?? "";
      const interval = /^\s*interval\s*:\s*["']?([A-Za-z0-9_-]+)["']?/m.exec(block)?.[1] ?? "";
      const limitMatch = /^\s*open-pull-requests-limit\s*:\s*(\d+)\b/m.exec(block);
      const prLimitZero = limitMatch !== null && Number(limitMatch[1]) === 0;
      return { eco, dir, interval, prLimitZero };
    });
    const requiredDependabotEntries = [
      ["cargo", "/"],
      ["npm", "/extension"],
      ["gradle", "/android"],
      ["github-actions", "/"],
    ];
    for (const [eco, dir] of requiredDependabotEntries) {
      const matched = parsedEntries.find(
        (e) => e.eco === eco && e.dir === dir && validIntervals.has(e.interval) && !e.prLimitZero
      );
      if (!matched) {
        addViolation(
          "LP-CI-001",
          dependabotPath,
          1,
          `.github/dependabot.yml is missing a valid scheduled '${eco}' entry for directory '${dir}'.`,
          `Configure package-ecosystem: "${eco}", directory: "${dir}", and a valid schedule.interval (with open-pull-requests-limit > 0) in .github/dependabot.yml.`
        );
      }
    }
  }

  // 11f. Single-source affected verification scope (prevent local vs PR CI drift)
  const scopeResolverPath = path.join(root, "scripts", "resolve-verification-scope.mjs");
  const hasScopeResolver = fs.existsSync(scopeResolverPath);
  const ciYmlPath = path.join(root, ".github", "workflows", "ci.yml");
  if (fs.existsSync(ciYmlPath)) {
    const ciClean = stripHashCommentsPerLine(fs.readFileSync(ciYmlPath, "utf8"));
    if (
      (hasScopeResolver || /needs\.guardrails\.outputs\./.test(ciClean)) &&
      !/resolve-verification-scope\.mjs\b/.test(ciClean)
    ) {
      addViolation(
        "LP-CI-001",
        ciYmlPath,
        1,
        ".github/workflows/ci.yml must delegate PR scope detection to scripts/resolve-verification-scope.mjs.",
        "Invoke node scripts/resolve-verification-scope.mjs in the guardrails job instead of duplicating inline path tables."
      );
    }
  }
  const pentestYmlPath = path.join(root, ".github", "workflows", "security-pentest.yml");
  if (fs.existsSync(pentestYmlPath)) {
    const ptClean = stripHashCommentsPerLine(fs.readFileSync(pentestYmlPath, "utf8"));
    if (
      (hasScopeResolver || /needs\.scope\.outputs\./.test(ptClean)) &&
      /jobs:\s*[\s\S]*?\bscope:/m.test(ptClean) &&
      !/resolve-verification-scope\.mjs\b/.test(ptClean)
    ) {
      addViolation(
        "LP-CI-001",
        pentestYmlPath,
        1,
        ".github/workflows/security-pentest.yml must delegate PR scope detection to scripts/resolve-verification-scope.mjs.",
        "Invoke node scripts/resolve-verification-scope.mjs --mode pentest in the scope job."
      );
    }
  }
  const verifyLibPs1Path = path.join(root, "scripts", "verify-all-lib.ps1");
  if (hasScopeResolver && fs.existsSync(verifyLibPs1Path)) {
    const libClean = stripPsComments(fs.readFileSync(verifyLibPs1Path, "utf8"));
    if (!/resolve-verification-scope\.mjs\b/.test(libClean)) {
      addViolation(
        "LP-CI-001",
        verifyLibPs1Path,
        1,
        "scripts/verify-all-lib.ps1 must delegate Convert-ChangedFilesToVerificationScope to scripts/resolve-verification-scope.mjs.",
        "Call scripts/resolve-verification-scope.mjs from Convert-ChangedFilesToVerificationScope so local and CI scope rules stay identical."
      );
    }
  }

  // 11g. outer-loop-fuzz.yml must never fabricate PASS for unexecuted checks
  const outerLoopPath = path.join(root, ".github", "workflows", "outer-loop-fuzz.yml");
  if (fs.existsSync(outerLoopPath)) {
    const outerClean = stripHashCommentsPerLine(fs.readFileSync(outerLoopPath, "utf8")).replace(/\\\r?\n/g, " ");
    for (const line of outerClean.split(/\r?\n/)) {
      if (!/generate-qa-report\.mjs\b/.test(line)) continue;
      if (!/--profile\s+outer-loop\b/.test(line)) {
        addViolation(
          "LP-CI-001",
          outerLoopPath,
          1,
          "outer-loop-fuzz.yml generate-qa-report.mjs invocation must pass '--profile outer-loop'.",
          "Use '--profile outer-loop' so nightly stress runs are explicitly marked as scoped rather than full PASS."
        );
      }
      const unexecutedFlags = [
        "--fmt",
        "--clippy",
        "--ext-typecheck",
        "--ext-build",
        "--ext-tests",
        "--android-tests",
        "--tla-status",
        "--conformance-status",
      ];
      for (const flag of unexecutedFlags) {
        if (new RegExp(`${flag}\\s+PASS\\b`).test(line)) {
          addViolation(
            "LP-CI-001",
            outerLoopPath,
            1,
            `outer-loop-fuzz.yml must not hardcode '${flag} PASS' for an unexecuted check.`,
            `Pass '${flag} NOT_RUN' unless the workflow actually executes that check.`
          );
        }
      }
    }
  }

  return violations;
}
