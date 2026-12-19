import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_ROOT,
  createReporter,
  lineNumberAt,
  maskRustCommentsAndLiterals,
  stripHashCommentsPerLine,
  walkFiles,
} from "./shared.mjs";

export const SPEC_MANIFEST_REL = "formal/SPEC_MANIFEST.json";
export const SPEC_MANIFEST_SCHEMA_VERSION = "1.0.0";
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
const FORMAL_WALK_EXCLUDE_DIRS = new Set(["states", "node_modules", ".git", "target", "build"]);

const FORMAL_ROOT_EXACT_FILES = new Set([
  "models.manifest.json",
  "run-tla-models.mjs",
  "check_generation_models.py",
  "password_generation_policy_check.py",
]);

const RUST_ALLOWLISTED_IGNORE_FILE = "crates/vault/tests/test_vectors.rs";
const RUST_ALLOWLISTED_IGNORE_FN = "regenerate_spec_test_vectors";

const CFG_SECTION_KEYWORDS = new Set([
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

const REGEX_PRECEDING_KEYWORDS = new Set([
  "return", "throw", "case", "typeof", "void", "delete", "in", "of", "yield", "await", "else", "do", "new",
]);

export function compareAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function normalizeLineEndingsBuffer(buf) {
  const src = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const out = Buffer.allocUnsafe(src.length);
  let w = 0;
  for (let r = 0; r < src.length; r++) {
    const b = src[r];
    if (b === 0x0d) {
      if (r + 1 < src.length && src[r + 1] === 0x0a) {
        r++;
      }
      out[w++] = 0x0a;
    } else {
      out[w++] = b;
    }
  }
  return out.subarray(0, w);
}

export function hashBufferNormalized(buf) {
  return crypto.createHash("sha256").update(normalizeLineEndingsBuffer(buf)).digest("hex");
}

export function hashFileNormalized(filePath) {
  return hashBufferNormalized(fs.readFileSync(filePath));
}

function toPosixRel(root, fullPath) {
  return path.relative(root, fullPath).replace(/\\/g, "/");
}

export function discoverProtectedFormalFiles(root = DEFAULT_ROOT) {
  const found = new Set();
  const formalDir = path.join(root, "formal");
  if (!fs.existsSync(formalDir)) return [];

  for (const entry of fs.readdirSync(formalDir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (
      entry.name.endsWith(".tla") ||
      entry.name.endsWith(".cfg") ||
      FORMAL_ROOT_EXACT_FILES.has(entry.name)
    ) {
      found.add(`formal/${entry.name}`);
    }
  }

  const confDir = path.join(formalDir, "conformance");
  if (fs.existsSync(confDir)) {
    for (const entry of fs.readdirSync(confDir, { withFileTypes: true })) {
      if (!entry.isFile()) continue;
      if (entry.name.endsWith(".json") || entry.name.endsWith(".mjs")) {
        found.add(`formal/conformance/${entry.name}`);
      }
    }

    const subSpecs = [
      { sub: "adapters", exts: [".mjs"] },
      { sub: "fixtures", exts: [".json"] },
      { sub: "scenarios", exts: [".json"] },
      { sub: "runners", exts: [".mjs", ".json"] },
    ];
    for (const { sub, exts } of subSpecs) {
      const subDir = path.join(confDir, sub);
      for (const file of walkFiles(subDir, exts, FORMAL_WALK_EXCLUDE_DIRS)) {
        found.add(toPosixRel(root, file));
      }
    }
  }

  return [...found].sort(compareAscii);
}

export function buildSpecManifest(root = DEFAULT_ROOT) {
  const relPaths = discoverProtectedFormalFiles(root);
  const files = {};
  for (const rel of relPaths) {
    const fullPath = path.join(root, ...rel.split("/"));
    files[rel] = hashFileNormalized(fullPath);
  }
  return {
    schemaVersion: SPEC_MANIFEST_SCHEMA_VERSION,
    hashAlgorithm: "sha256",
    lineEndingNormalization: "lf",
    files,
  };
}

function scanTlaCommentsAndCode(source) {
  let code = "";
  const comments = [];
  let i = 0;
  const n = source.length;
  let line = 1;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "\\" && next === "*") {
      const startLine = line;
      let text = "";
      code += "  ";
      i += 2;
      while (i < n && source[i] !== "\n" && source[i] !== "\r") {
        text += source[i];
        code += " ";
        i++;
      }
      comments.push({ line: startLine, endLine: startLine, text });
      continue;
    }
    if (ch === "(" && next === "*") {
      const startLine = line;
      let text = "";
      let depth = 1;
      code += "  ";
      i += 2;
      while (i < n && depth > 0) {
        if (source[i] === "(" && source[i + 1] === "*") {
          depth++;
          text += "(*";
          code += "  ";
          i += 2;
        } else if (source[i] === "*" && source[i + 1] === ")") {
          depth--;
          if (depth > 0) text += "*)";
          code += "  ";
          i += 2;
        } else {
          const c = source[i++];
          text += c;
          if (c === "\n") {
            line++;
            code += "\n";
          } else if (c === "\r") {
            code += "\r";
          } else {
            code += " ";
          }
        }
      }
      comments.push({ line: startLine, endLine: line, text });
      continue;
    }
    if (ch === "\n") line++;
    code += ch;
    i++;
  }
  return { code, comments };
}

function parseConstantAssignments(valueLines) {
  const assignments = [];
  const joined = valueLines.map((v) => v.text).join(" ");
  const firstLine = valueLines[0]?.line ?? 1;
  const assignRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*(=|<-)\s*/g;
  const matches = [...joined.matchAll(assignRe)];
  for (let idx = 0; idx < matches.length; idx++) {
    const m = matches[idx];
    const name = m[1];
    const op = m[2];
    const valStart = m.index + m[0].length;
    const valEnd = idx + 1 < matches.length ? matches[idx + 1].index : joined.length;
    const value = joined.slice(valStart, valEnd).trim().replace(/,+$/, "").trim();
    const lineOffset = joined.slice(0, m.index).split(/\r?\n/).length - 1;
    assignments.push({ name, op, value, line: firstLine + lineOffset });
  }
  return assignments;
}

export function parseCfgSummary(cfgText) {
  const { code, comments } = scanTlaCommentsAndCode(cfgText);
  const lines = code.split(/\r?\n/);

  let specification = null;
  let init = null;
  let next = null;
  const invariants = [];
  const properties = [];
  const constants = {};
  const constraints = [];
  const issues = [];
  const lineSection = new Array(lines.length + 1).fill(null);

  let section = null;
  let constantLines = [];
  const flushConstants = () => {
    if (constantLines.length === 0) return;
    for (const assign of parseConstantAssignments(constantLines)) {
      constants[assign.name] = assign.value;
      if (/^[+-]?\d+$/.test(assign.value) && Number(assign.value) <= 0) {
        issues.push({
          line: assign.line,
          message: `Degenerate numeric constant bound '${assign.name} ${assign.op} ${assign.value}' (must be > 0).`,
        });
      } else if (/^\{\s*\}$/.test(assign.value)) {
        issues.push({
          line: assign.line,
          message: `Empty set constant '${assign.name} ${assign.op} {}' shrinks state space vacuously.`,
        });
      }
    }
    constantLines = [];
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed) {
      lineSection[lineNo] = section;
      continue;
    }

    const tokens = trimmed.split(/\s+/);
    let rest = trimmed;
    if (CFG_SECTION_KEYWORDS.has(tokens[0])) {
      flushConstants();
      section = tokens[0];
      rest = trimmed.slice(tokens[0].length).trim();
    }
    lineSection[lineNo] = section;

    if (!rest) continue;

    if (section === "SPECIFICATION") {
      const ident = /^([A-Za-z_][A-Za-z0-9_]*)/.exec(rest)?.[1] ?? rest;
      specification = ident;
    } else if (section === "INIT") {
      const ident = /^([A-Za-z_][A-Za-z0-9_]*)/.exec(rest)?.[1] ?? rest;
      init = ident;
      if (ident === "FALSE") {
        issues.push({
          line: lineNo,
          message: "TLC INIT FALSE makes the model vacuously empty.",
        });
      }
    } else if (section === "NEXT") {
      const ident = /^([A-Za-z_][A-Za-z0-9_]*)/.exec(rest)?.[1] ?? rest;
      next = ident;
      if (ident === "FALSE") {
        issues.push({
          line: lineNo,
          message: "TLC NEXT FALSE eliminates all state transitions.",
        });
      }
    } else if (section === "INVARIANT" || section === "INVARIANTS") {
      for (const tok of rest.split(/\s+/)) {
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(tok)) continue;
        if (tok === "TRUE") {
          issues.push({
            line: lineNo,
            message: "Trivial invariant 'TRUE' is prohibited in TLC config.",
          });
        }
        invariants.push(tok);
      }
    } else if (section === "PROPERTY" || section === "PROPERTIES") {
      for (const tok of rest.split(/\s+/)) {
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(tok)) continue;
        if (tok === "TRUE") {
          issues.push({
            line: lineNo,
            message: "Trivial property 'TRUE' is prohibited in TLC config.",
          });
        }
        properties.push(tok);
      }
    } else if (section === "CONSTANT" || section === "CONSTANTS") {
      constantLines.push({ line: lineNo, text: rest });
    } else if (
      section === "CONSTRAINT" ||
      section === "CONSTRAINTS" ||
      section === "ACTION_CONSTRAINT" ||
      section === "ACTION_CONSTRAINTS"
    ) {
      constraints.push(rest);
      if (/\bFALSE\b/.test(rest)) {
        issues.push({
          line: lineNo,
          message: `${section} containing FALSE vacuously truncates TLC state exploration.`,
        });
      }
    }
  }
  flushConstants();

  // Commented-out directive / invariant checks
  for (const comment of comments) {
    if (/\b(?:INVARIANTS?|PROPERT(?:Y|IES)|SPECIFICATION)\b/i.test(comment.text)) {
      issues.push({
        line: comment.line,
        message: "Commented-out TLC directive (INVARIANT/PROPERTY/SPECIFICATION) detected.",
      });
      continue;
    }
    const sec = lineSection[comment.line];
    if (
      (sec === "INVARIANT" || sec === "INVARIANTS" || sec === "PROPERTY" || sec === "PROPERTIES") &&
      /\b[A-Za-z_][A-Za-z0-9_]*\b/.test(comment.text)
    ) {
      issues.push({
        line: comment.line,
        message: `Commented-out entry inside ${sec} section detected: '${comment.text.trim()}'.`,
      });
    }
  }

  const hasValidSpec = Boolean(specification) || (Boolean(init) && Boolean(next));
  if (!hasValidSpec) {
    issues.push({
      line: 1,
      message: "TLC config must declare SPECIFICATION <Op> or both INIT <Op> and NEXT <Op>.",
    });
  }
  if (invariants.length + properties.length === 0) {
    issues.push({
      line: 1,
      message: "TLC config must declare at least one active INVARIANT or PROPERTY.",
    });
  }

  return {
    specification,
    init,
    next,
    invariants: [...new Set(invariants)].sort(compareAscii),
    properties: [...new Set(properties)].sort(compareAscii),
    constants,
    constraints,
    issues,
  };
}

export function maskTsCommentsAndLiterals(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  const blank = (c) => (c === "\n" || c === "\r" ? c : " ");
  const templateBraceDepths = [];
  let canStartRegex = true;

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    if (templateBraceDepths.length > 0 && templateBraceDepths[templateBraceDepths.length - 1] === 0) {
      if (ch === "\\" && i + 1 < n) {
        out += blank(source[i++]) + blank(source[i++]);
        continue;
      }
      if (ch === "`") {
        out += "`";
        i++;
        templateBraceDepths.pop();
        canStartRegex = false;
        continue;
      }
      if (ch === "$" && next === "{") {
        out += "${";
        i += 2;
        templateBraceDepths[templateBraceDepths.length - 1] = 1;
        canStartRegex = true;
        continue;
      }
      out += blank(source[i++]);
      continue;
    }

    if (ch === '"' || ch === "'") {
      const quote = ch;
      out += quote;
      i++;
      while (i < n) {
        const c = source[i++];
        if (c === "\\" && i < n) {
          out += " " + blank(source[i++]);
        } else if (c === quote) {
          out += quote;
          break;
        } else {
          out += blank(c);
        }
      }
      canStartRegex = false;
      continue;
    }

    if (ch === "`") {
      out += "`";
      i++;
      templateBraceDepths.push(0);
      continue;
    }

    if (templateBraceDepths.length > 0) {
      if (ch === "{") {
        templateBraceDepths[templateBraceDepths.length - 1]++;
        out += source[i++];
        canStartRegex = true;
        continue;
      }
      if (ch === "}") {
        templateBraceDepths[templateBraceDepths.length - 1]--;
        out += source[i++];
        canStartRegex = templateBraceDepths[templateBraceDepths.length - 1] === 0;
        continue;
      }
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
      out += "  ";
      i += 2;
      while (i < n) {
        if (source[i] === "*" && source[i + 1] === "/") {
          out += "  ";
          i += 2;
          break;
        }
        out += blank(source[i++]);
      }
      continue;
    }

    if (ch === "/" && canStartRegex) {
      out += "/";
      i++;
      let inClass = false;
      while (i < n) {
        const c = source[i++];
        if (c === "\\" && i < n) {
          out += " " + blank(source[i++]);
        } else if (c === "[" && !inClass) {
          inClass = true;
          out += " ";
        } else if (c === "]" && inClass) {
          inClass = false;
          out += " ";
        } else if (c === "/" && !inClass) {
          out += "/";
          break;
        } else if (c === "\n" || c === "\r") {
          out += c;
          break;
        } else {
          out += " ";
        }
      }
      while (i < n && /[a-z]/i.test(source[i])) {
        out += source[i++];
      }
      canStartRegex = false;
      continue;
    }

    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_$]/.test(source[i])) i++;
      const ident = source.slice(start, i);
      out += ident;
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(ident);
      continue;
    }

    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < n && /[0-9A-Za-z_.]/.test(source[i])) i++;
      out += source.slice(start, i);
      canStartRegex = false;
      continue;
    }

    if (/\s/.test(ch)) {
      out += source[i++];
      continue;
    }

    if (ch === ")" || ch === "]") {
      canStartRegex = false;
    } else if ("({};,=:?!&|^~+-*%<>".includes(ch)) {
      canStartRegex = true;
    }
    out += source[i++];
  }
  return out;
}

export function maskKotlinCommentsAndLiterals(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  const blank = (c) => (c === "\n" || c === "\r" ? c : " ");
  const stringStack = [];

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    if (stringStack.length > 0 && stringStack[stringStack.length - 1].braceDepth === 0) {
      const top = stringStack[stringStack.length - 1];
      if (top.raw) {
        if (ch === '"' && next === '"' && source[i + 2] === '"') {
          let run = 3;
          while (source[i + run] === '"') run++;
          out += source.slice(i, i + run);
          i += run;
          stringStack.pop();
          continue;
        }
        if (ch === "$" && next === "{") {
          out += "${";
          i += 2;
          top.braceDepth = 1;
          continue;
        }
        out += blank(source[i++]);
        continue;
      } else {
        if (ch === "\\" && i + 1 < n) {
          out += " " + blank(source[i + 1]);
          i += 2;
          continue;
        }
        if (ch === '"') {
          out += '"';
          i++;
          stringStack.pop();
          continue;
        }
        if (ch === "$" && next === "{") {
          out += "${";
          i += 2;
          top.braceDepth = 1;
          continue;
        }
        out += blank(source[i++]);
        continue;
      }
    }

    if (ch === '"' && next === '"' && source[i + 2] === '"') {
      out += '"""';
      i += 3;
      stringStack.push({ raw: true, braceDepth: 0 });
      continue;
    }
    if (ch === '"') {
      out += '"';
      i++;
      stringStack.push({ raw: false, braceDepth: 0 });
      continue;
    }
    if (ch === "'") {
      out += "'";
      i++;
      while (i < n) {
        const c = source[i++];
        if (c === "\\" && i < n) {
          out += " " + blank(source[i++]);
        } else if (c === "'") {
          out += "'";
          break;
        } else {
          out += blank(c);
        }
      }
      continue;
    }

    if (stringStack.length > 0) {
      if (ch === "{") {
        stringStack[stringStack.length - 1].braceDepth++;
        out += source[i++];
        continue;
      }
      if (ch === "}") {
        stringStack[stringStack.length - 1].braceDepth--;
        out += source[i++];
        continue;
      }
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
          out += blank(source[i++]);
        }
      }
      continue;
    }
    out += source[i++];
  }
  return out;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isValidManifestKey(rel) {
  if (typeof rel !== "string" || !rel.startsWith("formal/")) return false;
  if (rel === SPEC_MANIFEST_REL) return false;
  if (rel.includes("\\") || rel.startsWith("/") || rel.includes("//")) return false;
  const parts = rel.split("/");
  return parts.every((p) => p && p !== "." && p !== "..");
}

function isAllowlistedRustIgnore(rel, rawSource, maskedSource, attrStart, attrEnd) {
  if (rel !== RUST_ALLOWLISTED_IGNORE_FILE) return false;
  const rawAttr = rawSource.slice(attrStart, attrEnd);
  const reasonMatch = /^#\s*\[\s*ignore\s*=\s*"([^"]*)"\s*\]$/.exec(rawAttr);
  if (!reasonMatch || reasonMatch[1].trim().length === 0) return false;

  // Skip whitespace and any intervening attributes before the fn declaration.
  let pos = attrEnd;
  while (pos < maskedSource.length) {
    while (pos < maskedSource.length && /\s/.test(maskedSource[pos])) pos++;
    if (maskedSource[pos] === "#" && maskedSource[pos + 1] === "[") {
      const closeIdx = maskedSource.indexOf("]", pos + 2);
      if (closeIdx < 0) return false;
      pos = closeIdx + 1;
      continue;
    }
    break;
  }
  const rest = maskedSource.slice(pos);
  return new RegExp(`^fn\\s+${RUST_ALLOWLISTED_IGNORE_FN}\\b`).test(rest);
}

function extractYamlBlock(ymlText, keyName, indentFilter = null) {
  const lines = ymlText.split(/\r?\n/);
  let startIdx = -1;
  let keyIndent = 0;
  const escaped = keyName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const headerRe = new RegExp(`^([ \\t]*)${escaped}:\\s*(?:#.*)?$`);
  for (let i = 0; i < lines.length; i++) {
    const match = headerRe.exec(lines[i]);
    if (!match) continue;
    const indent = match[1].length;
    if (indentFilter !== null && indent !== indentFilter) continue;
    startIdx = i;
    keyIndent = indent;
    break;
  }
  if (startIdx < 0) return null;
  let endIdx = lines.length;
  for (let i = startIdx + 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim() || line.trim().startsWith("#")) continue;
    const nextIndent = /^([ \t]*)/.exec(line)?.[1].length ?? 0;
    if (nextIndent <= keyIndent) {
      endIdx = i;
      break;
    }
  }
  return lines.slice(startIdx, endIdx).join("\n");
}

function checkSpecManifest(root, addViolation) {
  const manifestPath = path.join(root, ...SPEC_MANIFEST_REL.split("/"));
  const regenRemediation =
    "If the formal spec/oracle change is intentional and approved for review, regenerate formal/SPEC_MANIFEST.json via `node scripts/update-spec-manifest.mjs` and apply the `allow-spec-change` PR label.";

  if (!fs.existsSync(manifestPath)) {
    addViolation(
      "LP-FORMAL-001",
      manifestPath,
      1,
      `Missing ${SPEC_MANIFEST_REL} SHA-256 specification and oracle manifest.`,
      "Run `node scripts/update-spec-manifest.mjs` to create formal/SPEC_MANIFEST.json."
    );
    return;
  }

  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  } catch (err) {
    addViolation(
      "LP-FORMAL-001",
      manifestPath,
      1,
      `Invalid JSON in ${SPEC_MANIFEST_REL}: ${err.message}`,
      "Fix JSON syntax or regenerate formal/SPEC_MANIFEST.json via `node scripts/update-spec-manifest.mjs`."
    );
    return;
  }

  if (
    !isPlainObject(manifest) ||
    manifest.schemaVersion !== SPEC_MANIFEST_SCHEMA_VERSION ||
    manifest.hashAlgorithm !== "sha256" ||
    manifest.lineEndingNormalization !== "lf" ||
    !isPlainObject(manifest.files) ||
    Object.keys(manifest.files).length === 0
  ) {
    addViolation(
      "LP-FORMAL-001",
      manifestPath,
      1,
      `${SPEC_MANIFEST_REL} must declare schemaVersion '${SPEC_MANIFEST_SCHEMA_VERSION}', hashAlgorithm 'sha256', lineEndingNormalization 'lf', and a non-empty files object.`,
      regenRemediation
    );
    return;
  }

  const discovered = new Set(discoverProtectedFormalFiles(root));
  const manifestKeys = Object.keys(manifest.files);
  const manifestKeySet = new Set(manifestKeys);
  let hasTla = false;
  let hasCfg = false;

  for (const rel of [...manifestKeys].sort(compareAscii)) {
    const expectedDigest = manifest.files[rel];
    if (!isValidManifestKey(rel)) {
      addViolation(
        "LP-FORMAL-001",
        manifestPath,
        1,
        `Invalid manifest key '${rel}' in ${SPEC_MANIFEST_REL} (must be normalized POSIX path under formal/).`,
        regenRemediation
      );
      continue;
    }
    if (rel.endsWith(".tla")) hasTla = true;
    if (rel.endsWith(".cfg")) hasCfg = true;

    if (typeof expectedDigest !== "string" || !SHA256_HEX_REGEX.test(expectedDigest)) {
      addViolation(
        "LP-FORMAL-001",
        manifestPath,
        1,
        `Invalid SHA-256 digest for '${rel}' in ${SPEC_MANIFEST_REL}.`,
        regenRemediation
      );
      continue;
    }

    const fullPath = path.join(root, ...rel.split("/"));
    if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
      addViolation(
        "LP-FORMAL-001",
        fullPath,
        1,
        `Pinned formal/conformance artifact '${rel}' is missing from disk.`,
        regenRemediation
      );
      continue;
    }

    const actualDigest = hashFileNormalized(fullPath);
    if (actualDigest !== expectedDigest) {
      addViolation(
        "LP-FORMAL-001",
        fullPath,
        1,
        `SHA-256 mismatch for '${rel}' (expected ${expectedDigest}, got ${actualDigest}).`,
        regenRemediation
      );
    }

    if (!discovered.has(rel)) {
      addViolation(
        "LP-FORMAL-001",
        manifestPath,
        1,
        `Stale or unrecognized manifest entry '${rel}' in ${SPEC_MANIFEST_REL}.`,
        regenRemediation
      );
    }
  }

  if (!hasTla || !hasCfg) {
    addViolation(
      "LP-FORMAL-001",
      manifestPath,
      1,
      `${SPEC_MANIFEST_REL} must pin at least one formal/*.tla model and one formal/*.cfg configuration.`,
      regenRemediation
    );
  }

  for (const rel of [...discovered].sort(compareAscii)) {
    if (!manifestKeySet.has(rel)) {
      addViolation(
        "LP-FORMAL-001",
        path.join(root, ...rel.split("/")),
        1,
        `Unlisted formal/conformance artifact '${rel}' is not pinned in ${SPEC_MANIFEST_REL}.`,
        regenRemediation
      );
    }
  }
}

function checkCfgAntiVacuity(root, addViolation) {
  const formalDir = path.join(root, "formal");
  if (!fs.existsSync(formalDir)) return;

  const cfgFiles = fs
    .readdirSync(formalDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".cfg"))
    .map((entry) => entry.name)
    .sort(compareAscii);

  for (const name of cfgFiles) {
    const cfgPath = path.join(formalDir, name);
    const summary = parseCfgSummary(fs.readFileSync(cfgPath, "utf8"));
    for (const issue of summary.issues) {
      addViolation(
        "LP-FORMAL-001",
        cfgPath,
        issue.line,
        `TLC config anti-vacuity failure in formal/${name}: ${issue.message}`,
        "Keep SPECIFICATION (or INIT/NEXT), active INVARIANT(S)/PROPERTY entries, and non-degenerate CONSTANTS intact."
      );
    }
  }
}

function checkNoTestSkipBypasses(root, addViolation) {
  // 1) Rust: crates/**/*.rs (do NOT strip #[cfg(test)] sections)
  const rustFiles = walkFiles(path.join(root, "crates"), [".rs"]);
  const rustIgnoreRe =
    /#\s*\[\s*(?:(?:[A-Za-z0-9_:]+\s*::\s*)?ignore\b[^\]]*|cfg_attr\s*\([^\]]*,\s*(?:[A-Za-z0-9_:]+\s*::\s*)?ignore\b[^\]]*)\]/g;

  for (const file of rustFiles) {
    const rel = toPosixRel(root, file);
    const raw = fs.readFileSync(file, "utf8");
    const masked = maskRustCommentsAndLiterals(raw);
    for (const match of masked.matchAll(rustIgnoreRe)) {
      const start = match.index ?? 0;
      const end = start + match[0].length;
      if (isAllowlistedRustIgnore(rel, raw, masked, start, end)) continue;
      addViolation(
        "LP-FORMAL-001",
        file,
        lineNumberAt(masked, start),
        `Unapproved Rust test-skip attribute '${raw.slice(start, end).trim()}' detected.`,
        "Fix or delete the skipped test instead of disabling it with #[ignore] or #[cfg_attr(..., ignore)]."
      );
    }
  }

  // 2) Extension & Node tests
  const jsTestFiles = [
    ...walkFiles(path.join(root, "extension", "tests"), [".ts", ".tsx", ".js", ".mjs", ".cjs"]),
    ...walkFiles(path.join(root, "scripts"), [".test.mjs"]),
    ...walkFiles(path.join(root, "formal"), [".test.mjs"], FORMAL_WALK_EXCLUDE_DIRS),
  ];
  const jsSkipPatterns = [
    {
      regex: /\b(?:test|it|describe|suite)\.(?:skip|only|todo)\b/g,
      message: "Unapproved JS/TS test-skip/focus directive (.skip / .only / .todo) detected.",
    },
    {
      regex: /(?<![A-Za-z0-9_$])(?:skip|todo)\s*:\s*(?:true\b|["'`]|1\b)/g,
      message: "Unapproved JS/TS test option skip/todo directive detected.",
    },
    {
      regex: /(?<![A-Za-z0-9_$])only\s*:\s*true\b/g,
      message: "Unapproved JS/TS test option { only: true } directive detected.",
    },
  ];
  for (const file of jsTestFiles) {
    const raw = fs.readFileSync(file, "utf8");
    const masked = maskTsCommentsAndLiterals(raw);
    for (const { regex, message } of jsSkipPatterns) {
      for (const match of masked.matchAll(regex)) {
        addViolation(
          "LP-FORMAL-001",
          file,
          lineNumberAt(masked, match.index ?? 0),
          message,
          "Run all tests unconditionally instead of skipping, focusing (.only), or marking them todo."
        );
      }
    }
  }

  // 3) Android JVM & instrumented tests
  const androidTestFiles = [
    ...walkFiles(path.join(root, "android", "app", "src", "test"), [".kt", ".java"]),
    ...walkFiles(path.join(root, "android", "app", "src", "androidTest"), [".kt", ".java"]),
  ];
  const androidIgnoreRe = /@(?:[A-Za-z0-9_]+\.)*(?:Ignore|Disabled)\b/g;
  for (const file of androidTestFiles) {
    const raw = fs.readFileSync(file, "utf8");
    const masked = maskKotlinCommentsAndLiterals(raw);
    for (const match of masked.matchAll(androidIgnoreRe)) {
      addViolation(
        "LP-FORMAL-001",
        file,
        lineNumberAt(masked, match.index ?? 0),
        `Unapproved Android test-skip annotation '${match[0]}' detected.`,
        "Fix the test instead of disabling it with @Ignore or @Disabled."
      );
    }
  }
}

function checkCiTwoSurfaceGate(root, addViolation) {
  const ciPath = path.join(root, ".github", "workflows", "ci.yml");
  if (!fs.existsSync(ciPath)) return;

  const ciText = fs.readFileSync(ciPath, "utf8");
  const ciClean = stripHashCommentsPerLine(ciText);

  const onBlock = extractYamlBlock(ciClean, "on", 0);
  const prBlock = onBlock ? extractYamlBlock(onBlock, "pull_request", 2) : null;
  if (!prBlock) {
    addViolation(
      "LP-FORMAL-001",
      ciPath,
      1,
      ".github/workflows/ci.yml must configure on.pull_request with types including 'labeled' and 'unlabeled'.",
      "Add `types: [opened, synchronize, reopened, labeled, unlabeled]` under `on.pull_request` so label changes re-evaluate the TCB gate."
    );
  } else {
    const hasLabeled = /\blabeled\b/.test(prBlock);
    const hasUnlabeled = /\bunlabeled\b/.test(prBlock);
    if (!hasLabeled || !hasUnlabeled) {
      addViolation(
        "LP-FORMAL-001",
        ciPath,
        1,
        ".github/workflows/ci.yml on.pull_request.types must include both 'labeled' and 'unlabeled'.",
        "Add `types: [opened, synchronize, reopened, labeled, unlabeled]` under `on.pull_request` so GitHub Actions does not replay stale label payloads."
      );
    }
  }

  const jobsBlock = extractYamlBlock(ciClean, "jobs", 0);
  const guardrailsJob = jobsBlock ? extractYamlBlock(jobsBlock, "guardrails", 2) : null;
  if (!guardrailsJob) {
    addViolation(
      "LP-FORMAL-001",
      ciPath,
      1,
      ".github/workflows/ci.yml is missing the 'guardrails' job required to enforce the Two-Surface Boundary Gate.",
      "Restore the 'guardrails' job invoking scripts/check-spec-change-gate.mjs."
    );
    return;
  }

  if (!/scripts\/check-spec-change-gate\.mjs\b/.test(guardrailsJob)) {
    addViolation(
      "LP-FORMAL-001",
      ciPath,
      1,
      "guardrails job in .github/workflows/ci.yml must invoke scripts/check-spec-change-gate.mjs.",
      "Add the Two-Surface Spec & TCB Boundary Gate step calling node scripts/check-spec-change-gate.mjs."
    );
  }

  const hasLabelsEnv = /PR_LABELS_JSON\s*:\s*\$\{\{\s*toJSON\s*\(\s*github\.event\.pull_request\.labels\s*\)\s*\}\}/.test(
    guardrailsJob
  );
  if (!hasLabelsEnv) {
    addViolation(
      "LP-FORMAL-001",
      ciPath,
      1,
      "guardrails job must pass PR labels via env `PR_LABELS_JSON: ${{ toJSON(github.event.pull_request.labels) }}`.",
      "Avoid direct shell interpolation of PR labels; pass them through the PR_LABELS_JSON environment variable."
    );
  }

  if (!/github\.event\.pull_request\.base\.sha/.test(guardrailsJob)) {
    addViolation(
      "LP-FORMAL-001",
      ciPath,
      1,
      "guardrails job must pass github.event.pull_request.base.sha to scripts/check-spec-change-gate.mjs.",
      "Pass --base \"${{ github.event.pull_request.base.sha }}\" to scripts/check-spec-change-gate.mjs."
    );
  }

  if (/run:\s*(?:\|\s*)?[\s\S]*?\$\{\{\s*toJSON\s*\(\s*github\.event\.pull_request\.labels/.test(guardrailsJob)) {
    // Make sure labels are only referenced in env:, not inside a run: shell script line
    for (const line of guardrailsJob.split(/\r?\n/)) {
      if (
        /toJSON\s*\(\s*github\.event\.pull_request\.labels/.test(line) &&
        !/^\s*PR_LABELS_JSON\s*:/.test(line)
      ) {
        addViolation(
          "LP-FORMAL-001",
          ciPath,
          1,
          "github.event.pull_request.labels must not be interpolated directly in shell commands; use PR_LABELS_JSON env var.",
          "Bind PR labels strictly to `env: PR_LABELS_JSON` and pass `--labels-env PR_LABELS_JSON`."
        );
      }
    }
  }
}

export function checkFormalIntegrity(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  checkSpecManifest(root, addViolation);
  checkCfgAntiVacuity(root, addViolation);
  checkNoTestSkipBypasses(root, addViolation);
  checkCiTwoSurfaceGate(root, addViolation);
  return violations;
}
