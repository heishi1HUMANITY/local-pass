import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_ROOT = path.resolve(__dirname, "../..");
export const EXT_SRC_EXTS = [".ts", ".tsx", ".js", ".mjs", ".cjs", ".mts", ".cts"];
export const ANDROID_SRC_EXTS = [".kt", ".java"];

export function createReporter(root, violations) {
  return (ruleId, filePath, line, message, remediation) => {
    const rel = path.relative(root, filePath).replace(/\\/g, "/");
    violations.push({ ruleId, rel, line, message, remediation });
  };
}

export function walkFiles(dir, exts, excludeDirs = new Set(["target", "node_modules", "dist", ".test-dist", ".wasm-pkg", ".gradle", "build"])) {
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

export function maskRustCommentsAndLiterals(source) {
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

export function stripRustTestSection(content) {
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

export function stripTsComments(source) {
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

export function stripKotlinComments(source) {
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

export function stripKotlinImports(source) {
  return source.replace(/^[ \t]*import[ \t]+[^\r\n]*/gm, (line) => " ".repeat(line.length));
}

export function stripXmlComments(xml) {
  return xml.replace(/<!--[\s\S]*?-->/g, (match) => match.replace(/[^\r\n]/g, " "));
}

export function lineNumberAt(text, index) {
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

export function isMainActivityName(name) {
  return name === ".MainActivity" || name === "MainActivity" || name === "com.localpass.app.MainActivity";
}

export function scanLines(addViolation, filePath, content, patterns, ruleId, remediation) {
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

export function scanMultiLine(addViolation, filePath, content, patterns, ruleId, remediation) {
  for (const { regex, message } of patterns) {
    const globalRegex = regex.global
      ? new RegExp(regex.source, regex.flags)
      : new RegExp(regex.source, `${regex.flags}g`);
    for (const match of content.matchAll(globalRegex)) {
      addViolation(ruleId, filePath, lineNumberAt(content, match.index ?? 0), message, remediation);
    }
  }
}

export const CRATE_DIR_MAP = {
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

export function unescapeTomlBasicString(raw) {
  return raw
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\U([0-9a-fA-F]{8})/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\");
}

export function extractTomlPaths(sectionText) {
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

export function canonicalFsPath(targetPath) {
  const resolved = path.resolve(targetPath);
  const real = fs.existsSync(resolved) ? fs.realpathSync.native(resolved) : resolved;
  return process.platform === "win32" ? real.toLowerCase() : real;
}

export function stripHashCommentsPerLine(text) {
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

export function stripPsComments(src) {
  return src
    .replace(/<#[\s\S]*?#>/g, (m) => m.replace(/[^\r\n]/g, " "))
    .split(/\r?\n/)
    .map((l) => stripHashCommentsPerLine(l))
    .join("\n");
}
