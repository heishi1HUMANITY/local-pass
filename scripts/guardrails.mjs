#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateHygiene } from "../formal/conformance/hygiene.mjs";
import { validateSchema } from "../formal/conformance/schema.mjs";
import { getAdapter } from "../formal/conformance/adapters/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = path.resolve(__dirname, "..");
const EXT_SRC_EXTS = [".ts", ".tsx", ".js", ".mjs", ".cjs", ".mts", ".cts"];
const ANDROID_SRC_EXTS = [".kt", ".java"];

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

function walkFiles(dir, exts, excludeDirs = new Set(["target", "node_modules", "dist", ".test-dist", ".wasm-pkg", ".gradle", "build"])) {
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

function maskRustCommentsAndLiterals(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  const blankChar = (c) => (c === "\n" || c === "\r" ? c : " ");
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    // Raw string literals: r#*"..."#*, br#*"..."#*, cr#*"..."#* (only when not preceded by ident char or ').
    const prevCh = i > 0 ? source[i - 1] : "";
    const isIdentBefore = /[A-Za-z0-9_']/.test(prevCh);
    let rawPrefixLen = 0;
    if (!isIdentBefore) {
      if (ch === "r") rawPrefixLen = 1;
      else if ((ch === "b" || ch === "c") && next === "r") rawPrefixLen = 2;
    }
    if (rawPrefixLen > 0) {
      let j = i + rawPrefixLen;
      let hashes = 0;
      while (j < n && source[j] === "#") {
        hashes++;
        j++;
      }
      if (source[j] === '"') {
        out += " ".repeat(j - i + 1);
        i = j + 1;
        while (i < n) {
          if (source[i] === '"') {
            let k = 0;
            while (k < hashes && source[i + 1 + k] === "#") {
              k++;
            }
            if (k === hashes) {
              out += " ".repeat(1 + hashes);
              i += 1 + hashes;
              break;
            }
          }
          out += blankChar(source[i++]);
        }
        continue;
      }
    }

    // Normal / byte / C string literals.
    if (ch === '"' || ((ch === "b" || ch === "c") && next === '"')) {
      const startLen = ch === '"' ? 1 : 2;
      out += " ".repeat(startLen);
      i += startLen;
      while (i < n) {
        const c = source[i++];
        out += blankChar(c);
        if (c === "\\" && i < n) {
          out += blankChar(source[i++]);
        } else if (c === '"') {
          break;
        }
      }
      continue;
    }

    // Char / byte-char literals, then lifetimes (must not swallow 'r"..." as raw string).
    if (ch === "'" || (ch === "b" && next === "'")) {
      const quoteStart = ch === "'" ? i : i + 1;
      const slice = source.slice(quoteStart);
      const charMatch = /^'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\r\n])'/.exec(slice);
      if (charMatch) {
        const totalLen = (quoteStart - i) + charMatch[0].length;
        out += " ".repeat(totalLen);
        i += totalLen;
        continue;
      }
      if (ch === "'") {
        const lifetimeMatch = /^'(?:r#)?[A-Za-z_][A-Za-z0-9_]*/.exec(slice);
        if (lifetimeMatch) {
          out += lifetimeMatch[0];
          i += lifetimeMatch[0].length;
          continue;
        }
      }
      out += source[i++];
      continue;
    }

    // Line comments.
    if (ch === "/" && next === "/") {
      out += "  ";
      i += 2;
      while (i < n && source[i] !== "\n" && source[i] !== "\r") {
        out += " ";
        i++;
      }
      continue;
    }

    // Nested block comments.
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
          out += blankChar(source[i++]);
        }
      }
      continue;
    }

    out += source[i++];
  }
  return out;
}

function stripRustTestSection(content) {
  const masked = maskRustCommentsAndLiterals(content);
  const chars = content.split("");
  const modRegex =
    /#\[\s*cfg\s*\(\s*test\s*\)\s*\](?:\s*#\[[^\]]*\])*\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?[A-Za-z_][A-Za-z0-9_]*\s*\{/g;
  let match;
  while ((match = modRegex.exec(masked)) !== null) {
    const openBrace = match.index + match[0].length - 1;
    let depth = 1;
    let i = openBrace + 1;
    while (i < masked.length && depth > 0) {
      if (masked[i] === "{") depth++;
      else if (masked[i] === "}") depth--;
      i++;
    }
    if (depth !== 0) continue;
    const closeBrace = i - 1;
    for (let k = match.index; k <= closeBrace; k++) {
      if (chars[k] !== "\n" && chars[k] !== "\r") chars[k] = " ";
    }
    modRegex.lastIndex = closeBrace + 1;
  }
  return chars.join("");
}

export function stripRustComments(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    // Raw string literals: r#*"..."#*, br#*"..."#*, cr#*"..."#* (only when not preceded by ident char or ').
    const prevCh = i > 0 ? source[i - 1] : "";
    const isIdentBefore = /[A-Za-z0-9_']/.test(prevCh);
    let rawPrefixLen = 0;
    if (!isIdentBefore) {
      if (ch === "r") rawPrefixLen = 1;
      else if ((ch === "b" || ch === "c") && next === "r") rawPrefixLen = 2;
    }
    if (rawPrefixLen > 0) {
      let j = i + rawPrefixLen;
      let hashes = 0;
      while (j < n && source[j] === "#") {
        hashes++;
        j++;
      }
      if (source[j] === '"') {
        out += source.slice(i, j + 1);
        i = j + 1;
        while (i < n) {
          if (source[i] === '"') {
            let k = 0;
            while (k < hashes && source[i + 1 + k] === "#") {
              k++;
            }
            if (k === hashes) {
              out += source.slice(i, i + 1 + hashes);
              i += 1 + hashes;
              break;
            }
          }
          out += source[i++];
        }
        continue;
      }
    }

    // Normal / byte / C string literals.
    if (ch === '"' || ((ch === "b" || ch === "c") && next === '"')) {
      const startLen = ch === '"' ? 1 : 2;
      out += source.slice(i, i + startLen);
      i += startLen;
      while (i < n) {
        const c = source[i++];
        out += c;
        if (c === "\\" && i < n) {
          out += source[i++];
        } else if (c === '"') {
          break;
        }
      }
      continue;
    }

    // Char / byte-char literals, then lifetimes (must not swallow 'r"..." as raw string).
    if (ch === "'" || (ch === "b" && next === "'")) {
      const quoteStart = ch === "'" ? i : i + 1;
      const slice = source.slice(quoteStart);
      const charMatch = /^'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\r\n])'/.exec(slice);
      if (charMatch) {
        const totalLen = (quoteStart - i) + charMatch[0].length;
        out += source.slice(i, i + totalLen);
        i += totalLen;
        continue;
      }
      if (ch === "'") {
        const lifetimeMatch = /^'(?:r#)?[A-Za-z_][A-Za-z0-9_]*/.exec(slice);
        if (lifetimeMatch) {
          out += lifetimeMatch[0];
          i += lifetimeMatch[0].length;
          continue;
        }
      }
      out += source[i++];
      continue;
    }

    // Line comments.
    if (ch === "/" && next === "/") {
      out += "  ";
      i += 2;
      while (i < n && source[i] !== "\n" && source[i] !== "\r") {
        out += " ";
        i++;
      }
      continue;
    }

    // Nested block comments.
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

const REGEX_PRECEDING_KEYWORDS = new Set([
  "return", "throw", "case", "typeof", "void", "delete", "in", "of", "yield", "await", "else", "do", "new",
]);

function stripTsComments(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  // Stack tracks nested template literals: each entry is the `${...}` brace depth.
  const templateBraceDepths = [];
  let canStartRegex = true;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    // Inside a template literal's literal text segment (not inside `${...}`).
    if (templateBraceDepths.length > 0 && templateBraceDepths[templateBraceDepths.length - 1] === 0) {
      if (ch === "\\" && i + 1 < n) {
        out += source[i++] + source[i++];
        continue;
      }
      if (ch === "`") {
        out += source[i++];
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
      out += source[i++];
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
      canStartRegex = false;
      continue;
    }

    if (ch === "`") {
      out += source[i++];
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
        out += source[i] === "\n" || source[i] === "\r" ? source[i] : " ";
        i++;
      }
      continue;
    }

    // RegExp literal /pattern/flags when `/` is in expression-start position.
    if (ch === "/" && canStartRegex) {
      out += source[i++];
      let inClass = false;
      while (i < n) {
        const c = source[i++];
        out += c;
        if (c === "\\" && i < n) {
          out += source[i++];
        } else if (c === "[" && !inClass) {
          inClass = true;
        } else if (c === "]" && inClass) {
          inClass = false;
        } else if (c === "/" && !inClass) {
          break;
        } else if (c === "\n" || c === "\r") {
          break;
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

function stripKotlinComments(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  // Stack of { raw: boolean, braceDepth: number } for Kotlin string templates.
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
        out += source[i++];
        continue;
      } else {
        if (ch === "\\" && i + 1 < n) {
          out += source[i++] + source[i++];
          continue;
        }
        if (ch === '"') {
          out += source[i++];
          stringStack.pop();
          continue;
        }
        if (ch === "$" && next === "{") {
          out += "${";
          i += 2;
          top.braceDepth = 1;
          continue;
        }
        out += source[i++];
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
      out += source[i++];
      stringStack.push({ raw: false, braceDepth: 0 });
      continue;
    }
    if (ch === "'") {
      out += source[i++];
      while (i < n) {
        const c = source[i++];
        out += c;
        if (c === "\\" && i < n) {
          out += source[i++];
        } else if (c === "'") {
          break;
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

function scanMultiLine(addViolation, filePath, content, patterns, ruleId, remediation) {
  for (const { regex, message } of patterns) {
    const globalRegex = regex.global
      ? new RegExp(regex.source, regex.flags)
      : new RegExp(regex.source, `${regex.flags}g`);
    for (const match of content.matchAll(globalRegex)) {
      addViolation(ruleId, filePath, lineNumberAt(content, match.index ?? 0), message, remediation);
    }
  }
}

const CRATE_DIR_MAP = {
  "localpass-core": "localpass-core",
  "localpass-transport": "localpass-transport",
  "localpass-vault": "vault",
  "localpass-core-ffi": "mobile-ffi",
  "localpass-wasm": "extension-wasm",
  "localpass-pc-helper": "pc-helper",
  "localpass-phone-sim": "phone-sim",
};

function normalizeTomlSectionHeader(rawHeader) {
  const segments = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < rawHeader.length; i++) {
    const ch = rawHeader[i];
    if (ch === "\\" && inDouble && i + 1 < rawHeader.length) {
      current += rawHeader[i] + rawHeader[i + 1];
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
      continue;
    }
    if (ch === "." && !inSingle && !inDouble) {
      const cleaned = current.trim().replace(/^["']|["']$/g, "");
      if (cleaned) segments.push(cleaned);
      current = "";
      continue;
    }
    current += ch;
  }
  const tail = current.trim().replace(/^["']|["']$/g, "");
  if (tail) segments.push(tail);
  return segments;
}

function isCargoProductionDepHeader(segments) {
  if (segments.length === 0) return false;
  const first = segments[0];
  if (first === "dev-dependencies") return false;
  if (first === "dependencies" || first === "build-dependencies" || first === "features") {
    return true;
  }
  if (first === "target") {
    const depIdx = segments.indexOf("dev-dependencies");
    if (depIdx >= 0) return false;
    return true;
  }
  return false;
}

export function extractCargoProductionDepSections(tomlText) {
  const lines = stripHashCommentsPerLine(tomlText).split(/\r?\n/);
  const out = [];
  let hasSeenHeader = false;
  let currentSegments = null;
  let topLevelBraceDepth = 0;
  let inTopLevelDep = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("[[")) {
      hasSeenHeader = true;
      currentSegments = ["array-table"];
      inTopLevelDep = false;
      continue;
    }
    if (trimmed.startsWith("[") && /^\[.*\]$/.test(trimmed)) {
      hasSeenHeader = true;
      currentSegments = normalizeTomlSectionHeader(trimmed.slice(1, -1));
      inTopLevelDep = false;
      if (isCargoProductionDepHeader(currentSegments)) {
        out.push(line);
      }
      continue;
    }

    if (!hasSeenHeader) {
      if (!inTopLevelDep && /^(?:["']?(?:build-)?dependencies["']?|target\b|features\b)(?:\s*\.[A-Za-z0-9_."'-]+|\s*=)/.test(trimmed)) {
        inTopLevelDep = true;
        topLevelBraceDepth = 0;
      }
      if (inTopLevelDep) {
        out.push(line);
        for (const ch of trimmed) {
          if (ch === "{") topLevelBraceDepth++;
          else if (ch === "}" && topLevelBraceDepth > 0) topLevelBraceDepth--;
        }
        if (topLevelBraceDepth === 0) {
          inTopLevelDep = false;
        }
      }
      continue;
    }

    if (isCargoProductionDepHeader(currentSegments)) {
      out.push(line);
    }
  }
  return out.join("\n");
}

function unescapeTomlBasicString(raw) {
  return raw
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\U([0-9a-fA-F]{8})/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\");
}

function extractTomlPaths(sectionText) {
  const paths = [];
  const pathRe = /\bpath\s*=\s*(?:"""([\s\S]*?)"""|'''([\s\S]*?)'''|"((?:[^"\\]|\\.)*)"|'([^']*)')/g;
  for (const m of sectionText.matchAll(pathRe)) {
    if (m[1] !== undefined) paths.push(unescapeTomlBasicString(m[1]));
    else if (m[2] !== undefined) paths.push(m[2]);
    else if (m[3] !== undefined) paths.push(unescapeTomlBasicString(m[3]));
    else if (m[4] !== undefined) paths.push(m[4]);
  }
  return paths;
}

function canonicalFsPath(targetPath) {
  const resolved = path.resolve(targetPath);
  const real = fs.existsSync(resolved) ? fs.realpathSync.native(resolved) : resolved;
  return process.platform === "win32" ? real.toLowerCase() : real;
}

// ---------------------------------------------------------------------------
// LP-ARCH-001: Rust Crate Boundary Enforcement
// ---------------------------------------------------------------------------
export function checkRustCrateBoundaries(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);

  const workspaceAliases = new Map();
  const rootCargoToml = path.join(root, "Cargo.toml");
  if (fs.existsSync(rootCargoToml)) {
    const wsLines = stripHashCommentsPerLine(fs.readFileSync(rootCargoToml, "utf8")).split(/\r?\n/);
    let inWsDeps = false;
    for (const line of wsLines) {
      const trimmed = line.trim();
      if (trimmed.startsWith("[")) {
        inWsDeps = /^\[workspace\.dependencies\]$/i.test(trimmed.replace(/\s+/g, ""));
        continue;
      }
      if (!inWsDeps || !trimmed) continue;
      const eqIdx = trimmed.indexOf("=");
      if (eqIdx <= 0) continue;
      const alias = trimmed.slice(0, eqIdx).trim().replace(/^["']|["']$/g, "");
      const rhs = trimmed.slice(eqIdx + 1);
      const pkgMatch = /\bpackage\s*=\s*["']([^"']+)["']/.exec(rhs);
      if (pkgMatch && alias) {
        workspaceAliases.set(alias, pkgMatch[1]);
      }
      for (const rawPath of extractTomlPaths(rhs)) {
        const resolved = canonicalFsPath(path.resolve(root, rawPath));
        for (const [crateName, dirName] of Object.entries(CRATE_DIR_MAP)) {
          if (resolved === canonicalFsPath(path.join(root, "crates", dirName))) {
            workspaceAliases.set(alias, crateName);
          }
        }
      }
    }
  }

  const hasForbiddenCrateDep = (tomlPath, prodSection, forbidden) => {
    const nameRegex = new RegExp(`\\b${forbidden.replace(/-/g, "[-_]")}\\b`);
    if (nameRegex.test(prodSection)) return true;
    for (const [alias, target] of workspaceAliases.entries()) {
      if (target === forbidden && new RegExp(`\\b${alias.replace(/-/g, "[-_]")}\\b`).test(prodSection)) {
        return true;
      }
    }
    const crateDir = CRATE_DIR_MAP[forbidden];
    if (!crateDir) return false;
    const expectedAbs = canonicalFsPath(path.join(root, "crates", crateDir));
    for (const rawPath of extractTomlPaths(prodSection)) {
      const resolved = canonicalFsPath(path.resolve(path.dirname(tomlPath), rawPath));
      if (resolved === expectedAbs) return true;
    }
    return false;
  };

  const pcHelperToml = path.join(root, "crates", "pc-helper", "Cargo.toml");
  if (fs.existsSync(pcHelperToml)) {
    const prodSection = extractCargoProductionDepSections(fs.readFileSync(pcHelperToml, "utf8"));
    if (hasForbiddenCrateDep(pcHelperToml, prodSection, "localpass-vault")) {
      addViolation(
        "LP-ARCH-001",
        pcHelperToml,
        1,
        "pc-helper must never depend on localpass-vault (PC is stateless and stores zero vault data).",
        "Remove localpass-vault from crates/pc-helper/Cargo.toml and pass only FillRequest/FillResponse via Noise_KK."
      );
    }
  }

  const checkForbiddenDeps = (tomlPath, crateLabel, forbiddenDeps, remediation) => {
    if (!fs.existsSync(tomlPath)) return;
    const prodSection = extractCargoProductionDepSections(fs.readFileSync(tomlPath, "utf8"));
    for (const forbidden of forbiddenDeps) {
      if (hasForbiddenCrateDep(tomlPath, prodSection, forbidden)) {
        addViolation(
          "LP-ARCH-001",
          tomlPath,
          1,
          `${crateLabel} cannot depend on ${forbidden}.`,
          remediation
        );
      }
    }
  };

  checkForbiddenDeps(
    path.join(root, "crates", "localpass-core", "Cargo.toml"),
    "localpass-core",
    ["localpass-transport", "localpass-vault", "localpass-core-ffi", "localpass-wasm", "localpass-pc-helper", "localpass-phone-sim", "tokio", "mdns-sd"],
    "Keep crates/localpass-core pure sync and WASM-compatible without async runtime or downstream dependencies."
  );

  checkForbiddenDeps(
    path.join(root, "crates", "localpass-transport", "Cargo.toml"),
    "localpass-transport",
    ["localpass-vault", "localpass-core-ffi", "localpass-wasm", "localpass-pc-helper", "localpass-phone-sim"],
    "Move shared types into crates/localpass-core and remove downstream dependencies from crates/localpass-transport/Cargo.toml."
  );

  checkForbiddenDeps(
    path.join(root, "crates", "vault", "Cargo.toml"),
    "localpass-vault",
    ["localpass-transport", "localpass-core-ffi", "localpass-wasm", "localpass-pc-helper", "localpass-phone-sim", "tokio", "mdns-sd"],
    "Keep crates/vault pure sync and dependent only on localpass-core."
  );

  checkForbiddenDeps(
    path.join(root, "crates", "mobile-ffi", "Cargo.toml"),
    "localpass-core-ffi",
    ["localpass-transport", "localpass-wasm", "localpass-pc-helper", "localpass-phone-sim", "tokio", "mdns-sd"],
    "Keep crates/mobile-ffi dependent only on localpass-core and localpass-vault without async transport dependencies."
  );

  checkForbiddenDeps(
    path.join(root, "crates", "pc-helper", "Cargo.toml"),
    "localpass-pc-helper",
    ["localpass-core-ffi", "localpass-wasm", "localpass-phone-sim"],
    "pc-helper must not depend on localpass-core-ffi, localpass-wasm, or localpass-phone-sim."
  );

  checkForbiddenDeps(
    path.join(root, "crates", "extension-wasm", "Cargo.toml"),
    "localpass-wasm",
    ["localpass-transport", "localpass-vault", "localpass-core-ffi", "localpass-pc-helper", "localpass-phone-sim", "tokio", "mdns-sd"],
    "Keep crates/extension-wasm dependent only on localpass-core without async or downstream dependencies."
  );

  // Enforce shared NoiseSession/EndpointResolver usage and typed domain errors in pc-helper & phone-sim.
  for (const crateName of ["pc-helper", "phone-sim"]) {
    const srcDir = path.join(root, "crates", crateName, "src");
    for (const file of walkFiles(srcDir, [".rs"])) {
      const rel = path.relative(root, file).replace(/\\/g, "/");
      const prod = stripRustTestSection(stripRustComments(fs.readFileSync(file, "utf8")));
      scanLines(
        addViolation,
        file,
        prod,
        [
          {
            regex: /\bNoiseHandshake\b/,
            message: `${crateName} production code must use localpass_transport NoiseSession/EndpointResolver helpers instead of direct NoiseHandshake.`,
          },
        ],
        "LP-ARCH-001",
        "Route Noise_IK/Noise_KK handshakes through crates/localpass-transport/src/session.rs and resolver.rs."
      );
      const isEntrypoint =
        rel.endsWith("/main.rs") || rel.endsWith("/bin/export_ts_types.rs");
      if (!isEntrypoint) {
        scanLines(
          addViolation,
          file,
          prod,
          [
            {
              regex: /\banyhow\b/,
              message: `${crateName} library modules must use typed domain errors (HelperError/PhoneError) instead of anyhow.`,
            },
          ],
          "LP-ARCH-001",
          "Return typed HelperError or PhoneError variants from library modules."
        );
      }
    }
  }

  const transportSrcDir = path.join(root, "crates", "localpass-transport", "src");
  for (const file of walkFiles(transportSrcDir, [".rs"])) {
    const prod = stripRustTestSection(stripRustComments(fs.readFileSync(file, "utf8")));
    scanLines(
      addViolation,
      file,
      prod,
      [
        {
          regex: /\banyhow\b/,
          message: "localpass-transport library modules must use TransportError/ProtocolError instead of anyhow.",
        },
      ],
      "LP-ARCH-001",
      "Return TransportError or ProtocolError from crates/localpass-transport."
    );
  }

  const cliFieldRegex =
    /\b([A-Za-z0-9_]+)\s*:\s*(?:(?:::\s*)?[A-Za-z0-9_]+(?:\s*::\s*[A-Za-z0-9_]+)*\s*<\s*)*(?:::\s*)?(?:[A-Za-z0-9_]+\s*::\s*)*(?:(?:Os)?String\b(?!\s*::)|Box\s*<\s*str\s*>)/g;
  const secretFieldNameRegex =
    /(?:secret|password|totp|passphrase|recovery_?key|token|qr_json|private_?key|dek)/i;
  for (const crateName of ["phone-sim", "pc-helper"]) {
    const cliMain = path.join(root, "crates", crateName, "src", "main.rs");
    if (!fs.existsSync(cliMain)) continue;
    const prod = stripRustTestSection(stripRustComments(fs.readFileSync(cliMain, "utf8")));
    for (const match of prod.matchAll(cliFieldRegex)) {
      if (!secretFieldNameRegex.test(match[1])) continue;
      const prefix = prod.slice(Math.max(0, match.index - 32), match.index);
      if (/\blet(?:\s+mut)?\s+$/.test(prefix)) continue;
      addViolation(
        "LP-ARCH-001",
        cliMain,
        lineNumberAt(prod, match.index),
        `${crateName} CLI must not accept string-valued secret/password/totp/passphrase/recovery_key arguments in argv.`,
        "Read CLI secrets from stdin or interactive prompt (using bool flags like --with-totp / --with-passphrase)."
      );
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
    const allowed = new Set(["nativeMessaging", "activeTab", "tabs", "storage", "scripting"]);
    for (const perm of manifest.permissions ?? []) {
      if (!allowed.has(perm)) {
        addViolation(
          "LP-SEC-001",
          manifestPath,
          1,
          `Forbidden extension permission '${perm}' requested in manifest.json.`,
          "Restrict permissions strictly to ['nativeMessaging', 'activeTab', 'tabs', 'storage', 'scripting'] (no clipboard or unlimitedStorage)."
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
    const hosts = manifest.host_permissions;
    const expectedHosts = ["http://localhost/*", "http://127.0.0.1/*"];
    if (!Array.isArray(hosts) || hosts.length !== 2 || expectedHosts.some((host) => !hosts.includes(host))) {
      addViolation("LP-SEC-001", manifestPath, 1, "Host permissions must contain exactly the two loopback patterns.", "Restrict host_permissions to localhost and 127.0.0.1.");
    }
    if (Object.hasOwn(manifest, "optional_host_permissions")) {
      addViolation("LP-SEC-001", manifestPath, 1, "optional_host_permissions is prohibited.", "Remove optional_host_permissions.");
    }
    if (Object.hasOwn(manifest, "externally_connectable")) {
      addViolation("LP-SEC-001", manifestPath, 1, "externally_connectable is prohibited.", "Remove externally_connectable from manifest.json.");
    }
    if (Object.hasOwn(manifest, "sandbox") || Object.hasOwn(manifest.content_security_policy ?? {}, "sandbox")) {
      addViolation("LP-SEC-001", manifestPath, 1, "sandbox pages and sandbox CSP are prohibited.", "Remove sandbox from manifest.json.");
    }
    if (!Array.isArray(manifest.content_scripts) || manifest.content_scripts.length === 0 ||
        manifest.content_scripts.some((entry) => !entry || typeof entry !== "object" ||
          !Array.isArray(entry.matches) || entry.matches.length !== 1 ||
          entry.matches[0] !== "https://*/*" ||
          (entry.world !== undefined && entry.world !== "ISOLATED") ||
          entry.match_about_blank === true ||
          entry.match_origin_as_fallback === true ||
          (Array.isArray(entry.include_globs) && entry.include_globs.length > 0))) {
      addViolation("LP-SEC-001", manifestPath, 1, "Static content scripts must be HTTPS-only and isolated.", "Use only https://*/* in every static content script.");
    }
    const cspPages = manifest.content_security_policy?.extension_pages ?? "";
    if (!cspPages.includes("script-src 'self' 'wasm-unsafe-eval'") || !cspPages.includes("object-src 'self'")) {
      addViolation(
        "LP-SEC-001",
        manifestPath,
        1,
        "manifest.json must declare content_security_policy.extension_pages with script-src 'self' 'wasm-unsafe-eval' and object-src 'self'.",
        "Set content_security_policy.extension_pages to \"script-src 'self' 'wasm-unsafe-eval'; object-src 'self'\"."
      );
    }
    if (/'unsafe-eval'|'unsafe-inline'|https?:|\*/i.test(cspPages)) {
      addViolation(
        "LP-SEC-001",
        manifestPath,
        1,
        "Unsafe directive or remote origin in manifest.json content_security_policy.extension_pages.",
        "Remove 'unsafe-eval', 'unsafe-inline', http:/https:, and wildcards from extension_pages CSP."
      );
    }
    const warJson = JSON.stringify(manifest.web_accessible_resources ?? []);
    if (/\.wasm\b/i.test(warJson)) {
      addViolation(
        "LP-SEC-001",
        manifestPath,
        1,
        "manifest.json must not expose .wasm files via web_accessible_resources.",
        "Keep WASM binaries internal to extension pages and service worker only."
      );
    }
  }

  const extFiles = walkFiles(path.join(root, "extension", "src"), EXT_SRC_EXTS);
  const localhostDefinitionPath = path.join(root, "extension", "src", "background-localhost.ts");
  if (fs.existsSync(localhostDefinitionPath)) {
    const definition = stripTsComments(fs.readFileSync(localhostDefinitionPath, "utf8"));
    const declaration = /\bLOCALHOST_REGISTRATION\s*:\s*chrome\.scripting\.RegisteredContentScript\s*=\s*\{([^}]*)\}/s.exec(definition)?.[1] ?? "";
    const persistence = [...declaration.matchAll(/\bpersistAcrossSessions\s*:\s*([^,}]+)/g)];
    const matchProperties = [...declaration.matchAll(/\bmatches\s*:/g)];
    const matches = /\bmatches\s*:\s*\[([^\]]*)\]/s.exec(declaration)?.[1] ?? "";
    const worlds = [...declaration.matchAll(/\bworld\s*:\s*([^,}]+)/g)];
    const hostTokens = [...matches.matchAll(/["']([^"']+)["']/g)].map((item) => item[1]);
    const residue = matches.replace(/["'][^"']+["']/g, "").replace(/[\s,]/g, "");
    if (persistence.length !== 1 || persistence[0]?.[1]?.trim() !== "false" || /\.\.\./.test(declaration) ||
        matchProperties.length !== 1 || hostTokens.length !== 2 || !hostTokens.includes("http://localhost/*") ||
        !hostTokens.includes("http://127.0.0.1/*") || residue || worlds.length > 1 ||
        (worlds.length === 1 && !/^["']ISOLATED["']$/.test(worlds[0]?.[1]?.trim() ?? ""))) {
      addViolation("LP-SEC-001", localhostDefinitionPath, 1, "Invalid localhost registration declaration.", "Use isolated loopback-only registration with persistAcrossSessions: false.");
    }
  }
  const nativeMessagingPattern = {
    regex: /\b(?:sendNativeMessage|connectNative)\b/g,
    message: "Only the extension background worker may communicate with the native host.",
  };
  const secPatterns = [
    {
      regex: /\bnavigator\s*\??\.\s*clipboard\b|\bnavigator\s*(?:\?\.\s*)?\[\s*["'`]clipboard["'`]\s*\]|\{[^}]*\bclipboard\b[^}]*\}\s*=\s*(?:(?:globalThis|self|window)\s*\??\.\s*)?navigator\b|\bReflect\s*\.\s*get\s*\([^)]*["'`]clipboard["'`]|\bClipboardItem\b/g,
      message: "Clipboard access is prohibited; inject credentials directly into DOM inputs.",
    },
    { regex: /\bexecCommand\b/g, message: "document.execCommand is prohibited; use native HTMLInputElement value setter." },
    { regex: /\blocalStorage\b/g, message: "localStorage is prohibited in extension code." },
    { regex: /\bsessionStorage\b/g, message: "sessionStorage is prohibited in extension code." },
    { regex: /\bindexedDB\b/g, message: "indexedDB is prohibited in extension code." },
    {
      regex: /(?:\?\.\s*|\.\s*)(?:innerHTML|outerHTML)\b|\[\s*["'`]innerHTML["'`]\s*\]|\[\s*["'`]outerHTML["'`]\s*\]|\bReflect\s*\.\s*set\s*\([^)]*["'`](?:innerHTML|outerHTML)["'`]|\b(?:insertAdjacentHTML|setHTMLUnsafe|parseHTMLUnsafe)\b/g,
      message: "HTML injection (innerHTML/outerHTML/insertAdjacentHTML/setHTMLUnsafe/parseHTMLUnsafe) is prohibited; construct DOM nodes via createElement/textContent.",
    },
    {
      regex: /(?<![.\w$])eval\s*\(|\(\s*0\s*,\s*eval\s*\)|\[\s*["'`]eval["'`]\s*\]|\bReflect\s*\.\s*get\s*\([^)]*["'`]eval["'`]/g,
      message: "eval() is prohibited in MV3 extension code.",
    },
    {
      regex: /\bnew\s+Function\b|(?<![.\w$])Function\s*\(|\[\s*["'`]Function["'`]\s*\]|\bReflect\s*\.\s*get\s*\([^)]*["'`]Function["'`]/g,
      message: "Dynamic code evaluation via Function is prohibited.",
    },
  ];
  const importTargetPattern = (targetPattern) =>
    new RegExp(`(?:from\\s+|(?:^|[;}\\n])\\s*import\\s+|\\bimport\\s*\\(\\s*\\(*\\s*)["'\`][^"'\`]*${targetPattern}`, "g");
  const storageBanAllPatterns = [
    { regex: /\bstorage\s*\??\.\s*(?:local|sync|managed|onChanged)\b/g, message: "Persistent/sync chrome.storage areas (local/sync/managed/onChanged) are prohibited." },
    { regex: /\bbrowser\s*\??\.\s*storage\b/g, message: "browser.storage is prohibited in extension code." },
    { regex: /\[\s*["'`]storage["'`]\s*\]/g, message: "Bracket access to chrome['storage'] is prohibited." },
    { regex: /\bstorage\s*\[/g, message: "Bracket access on storage object is prohibited." },
    { regex: /\bsession\s*\[/g, message: "Bracket access on session storage object is prohibited." },
    { regex: /\{[^}]*\bstorage\b[^}]*\}\s*=\s*(?:(?:globalThis|self|window)\s*\??\.\s*)?chrome\b/g, message: "Destructuring chrome.storage is prohibited." },
    { regex: /\bReflect\s*\.\s*get\s*\([^)]*["'`]storage["'`]/g, message: "Reflect.get(..., 'storage') is prohibited." },
    { regex: /\bsetAccessLevel\b/g, message: "chrome.storage.session.setAccessLevel is prohibited; keep TRUSTED_CONTEXTS isolation." },
    { regex: /\bnavigator\s*\??\.\s*storage\b/g, message: "navigator.storage (OPFS) is prohibited in extension code." },
  ];
  const storageBanNonSaveRegex = /\bchrome\s*\??\.\s*storage\b/g;
  const storageSaveSessionOnlyRegex = /\bchrome\s*\??\.\s*storage(?!\s*\??\.\s*session\b)/g;

  for (const file of extFiles) {
    const text = fs.readFileSync(file, "utf8");
    const cleaned = stripTsComments(text);
    const rel = path.relative(root, file).replace(/\\/g, "/");

    if (rel !== "extension/src/content/dom-safe.ts" &&
        ((/^extension\/src\/content(?:[/.\-]|$)/.test(rel) && /(?:\?\.|\.)\s*elements\b/.test(cleaned)) ||
         /\b(?:isInputVisible|isElementVisible)\s*\(|\bfunction\s+shown\s*\(/.test(cleaned))) {
      addViolation("LP-SEC-001", file, 1, "Unsafe form access or duplicate visibility helper.", "Use the shared DOM safety module.");
    }
    if (/\b(?:executeScript|updateContentScripts|insertCSS|removeCSS)\b|\bscripting\s*(?:\?\.)?\s*\[/.test(cleaned)) {
      addViolation("LP-SEC-001", file, 1, "Forbidden scripting API access.", "Use the approved localhost registration only.");
    }
    const registrations = cleaned.match(/\bregisterContentScripts\b/g) ?? [];
    const allowedCalls = cleaned.match(/\.registerContentScripts\s*\(\s*\[\s*LOCALHOST_REGISTRATION\s*\]\s*\)/g) ?? [];
    if (registrations.length !== allowedCalls.length) {
      addViolation("LP-SEC-001", file, 1, "Dynamic registrations must use the approved declaration.", "Register only LOCALHOST_REGISTRATION.");
    }
    if (registrations.length) {
      const definitionPath = path.join(root, "extension", "src", "background-localhost.ts");
      const definition = fs.existsSync(definitionPath) ? stripTsComments(fs.readFileSync(definitionPath, "utf8")) : "";
      const declaration = /\bLOCALHOST_REGISTRATION\s*:\s*chrome\.scripting\.RegisteredContentScript\s*=\s*\{([^}]*)\}/s.exec(definition)?.[1] ?? "";
      const persistence = [...declaration.matchAll(/\bpersistAcrossSessions\s*:\s*([^,}]+)/g)];
      if (persistence.length !== 1 || persistence[0]?.[1]?.trim() !== "false" || /\.\.\./.test(declaration)) {
        addViolation("LP-SEC-001", file, 1, "Dynamic registration must explicitly disable session persistence.", "Set persistAcrossSessions: false in LOCALHOST_REGISTRATION.");
      }
    }

    scanMultiLine(
      addViolation,
      file,
      cleaned,
      secPatterns,
      "LP-SEC-001",
      "Use direct DOM native value setter, chrome.runtime messaging, and createElement/textContent."
    );

    for (const rule of storageBanAllPatterns) {
      for (const m of cleaned.matchAll(rule.regex)) {
        addViolation(
          "LP-SEC-001",
          file,
          lineNumberAt(cleaned, m.index ?? 0),
          rule.message,
          "Only extension/src/background-save.ts may access chrome.storage.session for non-secret receipt metadata."
        );
      }
    }
    if (rel === "extension/src/background-save.ts") {
      for (const m of cleaned.matchAll(storageSaveSessionOnlyRegex)) {
        addViolation(
          "LP-SEC-001",
          file,
          lineNumberAt(cleaned, m.index ?? 0),
          "background-save.ts may only access chrome.storage.session (never alias chrome.storage or access other areas).",
          "Use chrome.storage?.session or chrome.storage.session directly."
        );
      }
    } else {
      for (const m of cleaned.matchAll(storageBanNonSaveRegex)) {
        addViolation(
          "LP-SEC-001",
          file,
          lineNumberAt(cleaned, m.index ?? 0),
          "chrome.storage is prohibited outside extension/src/background-save.ts.",
          "Keep chrome.storage.session scoped strictly to background-save.ts non-secret receipt metadata."
        );
      }
    }

    if (/^extension\/src\/content(?:[/.\-]|$)/.test(rel)) {
      scanMultiLine(
        addViolation,
        file,
        cleaned,
        [
          { regex: importTargetPattern("(?:background|popup)"), message: "Content scripts must not import background or popup modules." },
          { regex: importTargetPattern("(?:localpass[-_]wasm|wasm-runtime|wasm-loader|shared\\/origin|shared\\/password-generator)"), message: "Content scripts must not import WASM or core origin/password-generator modules; delegate core decisions to Background." },
          nativeMessagingPattern,
          {
            regex: /\bchrome\s*\??\.\s*tabs\b|\bchrome\s*(?:\?\.\s*)?\[\s*["'`]tabs["'`]\s*\]|\{[^}]*\btabs\b[^}]*\}\s*=\s*(?:(?:globalThis|self|window)\s*\??\.\s*)?chrome\b|\bReflect\s*\.\s*get\s*\([^)]*["'`]tabs["'`]/g,
            message: "Content scripts must not access chrome.tabs; derive tab origin in background.",
          },
        ],
        "LP-ARCH-002",
        "Route requests through background.ts via chrome.runtime.sendMessage."
      );
    }

    if (/^extension\/src\/background(?:[/.\-]|$)/.test(rel)) {
      scanMultiLine(
        addViolation,
        file,
        cleaned,
        [
          { regex: importTargetPattern("(?:content|popup)"), message: "Background worker must not import content or popup modules." },
          { regex: /(?<!\.)\bdocument\s*(?:\??\.|\[)/g, message: "Service worker must not reference DOM document." },
          { regex: /(?<!\.)\bwindow\s*(?:\??\.|\[)/g, message: "Service worker must not reference window." },
        ],
        "LP-ARCH-002",
        "Keep DOM logic in content.ts and use globalThis/chrome APIs in background."
      );
    }

    if (/^extension\/src\/popup(?:[/.\-]|$)/.test(rel)) {
      scanMultiLine(
        addViolation,
        file,
        cleaned,
        [
          { regex: importTargetPattern("(?:content|background)"), message: "Popup scripts must not import content or background modules." },
          nativeMessagingPattern,
        ],
        "LP-ARCH-002",
        "Send structured BackgroundRequest messages to background.ts."
      );
    } else if (!/^extension\/src\/(?:content|background)(?:[/.\-]|$)/.test(rel)) {
      scanMultiLine(
        addViolation,
        file,
        cleaned,
        [
          { regex: importTargetPattern("(?:content|background|popup)"), message: "Shared extension modules must not import content, background, or popup context modules." },
          nativeMessagingPattern,
        ],
        "LP-ARCH-002",
        "Keep shared extension modules context-agnostic and route Native Messaging exclusively through background."
      );
    }
  }
  return violations;
}

// ---------------------------------------------------------------------------
// LP-SEC-003: Extension Sender Verification
// ---------------------------------------------------------------------------
const POPUP_CONTEXT_EXPR_RE =
  /sender\.id\s*===\s*chrome\.runtime\.id\s*&&\s*(?:sender\.tab\s*===\s*undefined|!sender\.tab)\s*&&\s*sender\.url\s*===\s*chrome\.runtime\.getURL\(\s*["']popup\.html["']\s*\)(?=\s*(?:;|,|\)|\}|$))/;

function maskTsStringLiteralsKeeping(source, keepSet) {
  let out = "";
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    if (ch === '"' || ch === "'" || ch === "`") {
      const quote = ch;
      const start = i;
      i++;
      let inner = "";
      let hasNewline = false;
      while (i < n) {
        const c = source[i++];
        if (c === "\n" || c === "\r") hasNewline = true;
        if (c === "\\" && i < n) {
          inner += c + source[i++];
        } else if (c === quote) {
          break;
        } else {
          inner += c;
        }
      }
      if (quote !== "`" && !hasNewline && keepSet.has(inner)) {
        out += source.slice(start, i);
      } else {
        out += quote + inner.replace(/[^\r\n]/g, " ") + quote;
      }
      continue;
    }
    out += source[i++];
  }
  return out;
}

const SENDER_AUTH_KEEP_LITERALS = new Set(["popup.html", "LOCALPASS_SET_PREFERENCES", "FORBIDDEN_SENDER"]);

export function checkExtensionSenderAuth(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const backgroundAdapterPath = path.join(root, "extension", "src", "background.ts");
  const backgroundControllerPath = path.join(root, "extension", "src", "background-core.ts");
  const backgroundSavePath = path.join(root, "extension", "src", "background-save.ts");

  if (!fs.existsSync(backgroundAdapterPath)) {
    addViolation("LP-SEC-003", backgroundAdapterPath, 1, "Missing extension background adapter.",
      "Keep extension/src/background.ts with verified popup context checks.");
  } else {
    const backgroundAdapter = maskTsStringLiteralsKeeping(
      stripTsComments(fs.readFileSync(backgroundAdapterPath, "utf8")),
      SENDER_AUTH_KEEP_LITERALS
    );
    const popupVarMatch = new RegExp(`\\bconst\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*${POPUP_CONTEXT_EXPR_RE.source}`).exec(backgroundAdapter);
    const popupIdent = popupVarMatch?.[1];
    const hasPopupContextBinding =
      new RegExp(`\\bisPopupContext\\s*:\\s*${POPUP_CONTEXT_EXPR_RE.source}`).test(backgroundAdapter) ||
      (popupIdent && new RegExp(`\\bisPopupContext\\s*:\\s*${popupIdent}\\b(?=\\s*(?:,|\\}|$))`).test(backgroundAdapter));
    const hasSetPrefsGate =
      new RegExp(`LOCALPASS_SET_PREFERENCES["']\\s*&&\\s*(?:${popupIdent ? `${popupIdent}\\b|` : ""}${POPUP_CONTEXT_EXPR_RE.source})(?=\\s*\\))`).test(backgroundAdapter);
    if (!POPUP_CONTEXT_EXPR_RE.test(backgroundAdapter) || !hasPopupContextBinding || !hasSetPrefsGate) {
      addViolation("LP-SEC-003", backgroundAdapterPath, 1, "Missing verified popup context.",
        "Verify the extension ID, absence of a tab, and exact popup URL with && for both isPopupContext and LOCALPASS_SET_PREFERENCES.");
    }
  }
  if (!fs.existsSync(backgroundControllerPath)) {
    addViolation("LP-SEC-003", backgroundControllerPath, 1, "Missing extension background controller.",
      "Keep extension/src/background-core.ts with sender authorization checks.");
  } else {
    const backgroundController = maskTsStringLiteralsKeeping(
      stripTsComments(fs.readFileSync(backgroundControllerPath, "utf8")),
      SENDER_AUTH_KEEP_LITERALS
    );
    if (!/sender\.isPopupContext\s*!==\s*true/.test(backgroundController) ||
        !/sender\.tab\?\.id\s*==\s*null/.test(backgroundController) ||
        !/\bFORBIDDEN_SENDER\b/.test(backgroundController)) {
      addViolation("LP-SEC-003", backgroundControllerPath, 1, "Missing sender authorization.",
        "Authorize the sender before dispatching extension commands.");
    }
  }
  if (!fs.existsSync(backgroundSavePath)) {
    addViolation("LP-SEC-003", backgroundSavePath, 1, "Missing extension save broker.",
      "Keep extension/src/background-save.ts with verified popup context checks.");
  } else {
    const backgroundSave = maskTsStringLiteralsKeeping(
      stripTsComments(fs.readFileSync(backgroundSavePath, "utf8")),
      SENDER_AUTH_KEEP_LITERALS
    );
    const savePopupVar = new RegExp(`\\bconst\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*${POPUP_CONTEXT_EXPR_RE.source}`).exec(backgroundSave);
    const savePopupIdent = savePopupVar?.[1];
    if (!savePopupIdent || !new RegExp(`\\bif\\s*\\(\\s*!${savePopupIdent}\\s*\\)\\s*return\\b`).test(backgroundSave)) {
      addViolation("LP-SEC-003", backgroundSavePath, 1, "Missing verified popup sender gate in SaveBroker.",
        "Enforce verified popup sender check (id, !sender.tab, popup.html URL) before privileged save commands.");
    }
  }
  return violations;
}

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

function collectKnownGuardrailRuleIds(root) {
  const candidate = path.join(root, "scripts", "guardrails.mjs");
  const sourcePath = fs.existsSync(candidate) ? candidate : fileURLToPath(import.meta.url);
  const source = fs.readFileSync(sourcePath, "utf8");
  const ruleIds = new Set();
  for (const line of source.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("//") || trimmed.startsWith("*")) continue;
    for (const match of line.matchAll(/["'](LP-[A-Z]+-\d+)["']/g)) {
      ruleIds.add(match[1]);
    }
  }
  return ruleIds;
}

function stripHashCommentsPerLine(text) {
  return text
    .split(/\r?\n/)
    .map((line) => {
      let inSingle = false;
      let inDouble = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === "\\" && inDouble && i + 1 < line.length) {
          i++;
          continue;
        }
        if (ch === "'" && !inDouble) inSingle = !inSingle;
        else if (ch === '"' && !inSingle) inDouble = !inDouble;
        else if (ch === "#" && !inSingle && !inDouble) return line.slice(0, i);
      }
      return line;
    })
    .join("\n");
}

function stripPsComments(src) {
  return src
    .replace(/<#[\s\S]*?#>/g, (m) => m.replace(/[^\r\n]/g, " "))
    .split(/\r?\n/)
    .map((l) => stripHashCommentsPerLine(l))
    .join("\n");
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
    "Keep formal/*.tla (with matching .cfg) synchronized across scripts/verify-all.ps1, .github/workflows/ci.yml, docs/FEATURE_MAP.md, and docs/verification/tla-coverage-report.md.";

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

  // 1) scripts/verify-all.ps1
  const verifyAllPath = path.join(root, "scripts", "verify-all.ps1");
  if (!fs.existsSync(verifyAllPath)) {
    addViolation("LP-DOC-001", verifyAllPath, 1, "Missing scripts/verify-all.ps1.", syncRemediation);
  } else {
    const { foundBlock, models } = extractVerifyAllModels(fs.readFileSync(verifyAllPath, "utf8"));
    if (!foundBlock) {
      addViolation(
        "LP-DOC-001",
        verifyAllPath,
        1,
        "Unable to locate $models = @(...) list in scripts/verify-all.ps1.",
        syncRemediation
      );
    } else {
      compareModelSets(addViolation, verifyAllPath, "scripts/verify-all.ps1", models, formalModels, syncRemediation);
    }
  }

  // 2) .github/workflows/ci.yml
  const ciPath = path.join(root, ".github", "workflows", "ci.yml");
  if (!fs.existsSync(ciPath)) {
    addViolation("LP-DOC-001", ciPath, 1, "Missing .github/workflows/ci.yml.", syncRemediation);
  } else {
    const { foundJob, models } = extractCiTlaModels(fs.readFileSync(ciPath, "utf8"));
    if (!foundJob) {
      addViolation(
        "LP-DOC-001",
        ciPath,
        1,
        "Unable to locate formal-tla job in .github/workflows/ci.yml.",
        syncRemediation
      );
    } else {
      compareModelSets(addViolation, ciPath, ".github/workflows/ci.yml (formal-tla)", models, formalModels, syncRemediation);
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
        const hasAdaptersIndex = fs.existsSync(path.join(root, "formal", "conformance", "adapters", "index.mjs"));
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
          if (hasAdaptersIndex && getAdapter(entry.model) === null) {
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

  return violations;
}

export function checkInstallerGuardrails(root = DEFAULT_ROOT, violations = []) {
  const addViolation = createReporter(root, violations);
  const stripPsComments = (src) =>
    src
      .replace(/<#[\s\S]*?#>/g, (m) => m.replace(/[^\r\n]/g, " "))
      .split(/\r?\n/)
      .map((l) => stripHashCommentsPerLine(l))
      .join("\n");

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

export function runGuardrails(root = DEFAULT_ROOT) {
  const violations = [];
  checkRustCrateBoundaries(root, violations);
  checkExtensionGuardrails(root, violations);
  checkExtensionSenderAuth(root, violations);
  checkAndroidInvariants(root, violations);
  checkCsprngAndTestRngGuardrails(root, violations);
  checkAntiSlopRules(root, violations);
  checkSpecSync(root, violations);
  checkConformanceHygiene(root, violations);
  checkDocAndModelIntegrity(root, violations);
  checkEnglishOnlyDocs(root, violations);
  checkSupplyChainGuardrails(root, violations);
  checkInstallerGuardrails(root, violations);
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
  console.log("[guardrails] OK — all architecture, security, anti-slop, spec-sync, and doc-integrity invariants passed.");
}
