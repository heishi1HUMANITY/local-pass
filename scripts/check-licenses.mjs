#!/usr/bin/env node
/**
 * LocalPass Supply-Chain License Checker (zero dependencies)
 *
 * Verifies that every dependency in extension/package-lock.json (and optionally
 * an Android Gradle / Cash App Licensee JSON license report) uses an
 * MIT-compatible license and contains no copyleft (GPL/AGPL/LGPL/SSPL/EUPL/BUSL)
 * licenses.
 *
 * Usage:
 *   node scripts/check-licenses.mjs
 *   node scripts/check-licenses.mjs --lockfile extension/package-lock.json
 *   node scripts/check-licenses.mjs --android-licenses android/app/build/reports/licensee/androidRelease/artifacts.json
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

export const ALLOWED_LICENSES = new Set([
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "0BSD",
  "Unlicense",
  "CC0-1.0",
  "BlueOak-1.0.0",
  "Zlib",
  "BSL-1.0",
  "Unicode-3.0",
  "Unicode-DFS-2016",
]);

export const DENIED_LICENSE_PATTERNS = [
  /\bA?GPL\b/i,
  /\bLGPL\b/i,
  /\bSSPL\b/i,
  /\bEUPL\b/i,
  /\bCPL\b/i,
  /\bCC-BY-SA\b/i,
  /\bBUSL\b/i,
];

const LICENSE_ALIASES = new Map([
  ["the apache software license, version 2.0", "Apache-2.0"],
  ["apache license, version 2.0", "Apache-2.0"],
  ["apache-2.0", "Apache-2.0"],
  ["the mit license", "MIT"],
  ["mit license", "MIT"],
  ["mit", "MIT"],
  ["bsd 3-clause license", "BSD-3-Clause"],
  ["the 3-clause bsd license", "BSD-3-Clause"],
  ["bsd 2-clause license", "BSD-2-Clause"],
  ["isc license", "ISC"],
  ["unicode/icu license", "Unicode-DFS-2016"],
]);

function normalizeLicenseId(raw) {
  const trimmed = raw.trim();
  const alias = LICENSE_ALIASES.get(trimmed.toLowerCase());
  return alias ?? trimmed;
}

function isSingleLicenseAllowed(rawId) {
  const normalized = normalizeLicenseId(rawId);
  if (!normalized || DENIED_LICENSE_PATTERNS.some((re) => re.test(normalized))) {
    return false;
  }
  return ALLOWED_LICENSES.has(normalized);
}

function tokenizeSpdx(expr) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "(" || ch === ")") {
      tokens.push({ type: ch, value: ch });
      i++;
      continue;
    }
    let start = i;
    while (i < expr.length && !/[\s()]/.test(expr[i])) {
      i++;
    }
    const word = expr.slice(start, i);
    if (word === "AND" || word === "OR" || word === "WITH") {
      tokens.push({ type: word, value: word });
    } else {
      tokens.push({ type: "ID", value: word });
    }
  }
  return tokens;
}

/**
 * Evaluates an SPDX license expression (supporting parentheses, WITH, AND, OR
 * with standard SPDX operator precedence: WITH > AND > OR) as well as
 * human-readable single-license aliases.
 */
export function isLicenseAllowed(expr) {
  if (typeof expr !== "string" || expr.trim() === "") {
    return false;
  }
  const trimmed = expr.trim();

  // Handle full-string human-readable aliases (e.g. "The Apache Software License, Version 2.0")
  if (LICENSE_ALIASES.has(trimmed.toLowerCase())) {
    return isSingleLicenseAllowed(trimmed);
  }

  const tokens = tokenizeSpdx(trimmed);
  if (tokens.length === 0) {
    return false;
  }

  let pos = 0;
  let syntaxError = false;

  function peek() {
    return tokens[pos];
  }

  function consume() {
    return tokens[pos++];
  }

  function parseOr() {
    let left = parseAnd();
    while (peek()?.type === "OR") {
      consume();
      const right = parseAnd();
      left = left || right;
    }
    return left;
  }

  function parseAnd() {
    let left = parsePrimary();
    while (peek()?.type === "AND") {
      consume();
      const right = parsePrimary();
      left = left && right;
    }
    return left;
  }

  function parsePrimary() {
    const tok = peek();
    if (!tok) {
      syntaxError = true;
      return false;
    }
    if (tok.type === "(") {
      consume();
      const val = parseOr();
      if (peek()?.type !== ")") {
        syntaxError = true;
        return false;
      }
      consume();
      return val;
    }
    if (tok.type === "ID") {
      const base = consume().value;
      if (peek()?.type === "WITH") {
        consume();
        const exc = peek();
        if (!exc || exc.type !== "ID") {
          syntaxError = true;
          return false;
        }
        const excValue = consume().value;
        if (DENIED_LICENSE_PATTERNS.some((re) => re.test(excValue))) {
          return false;
        }
        return isSingleLicenseAllowed(base);
      }
      return isSingleLicenseAllowed(base);
    }
    syntaxError = true;
    return false;
  }

  const result = parseOr();
  if (syntaxError || pos !== tokens.length) {
    return false;
  }
  return result;
}

export function checkNpmLockfile(lockfilePath) {
  if (!fs.existsSync(lockfilePath)) {
    throw new Error(`Lockfile not found: ${lockfilePath}`);
  }
  const lock = JSON.parse(fs.readFileSync(lockfilePath, "utf8"));
  if (!lock.packages || typeof lock.packages !== "object") {
    throw new Error(`Unsupported lockfile format (missing "packages" map): ${lockfilePath}`);
  }

  const counts = {};
  const violations = [];
  let checked = 0;

  for (const [pkgPath, meta] of Object.entries(lock.packages)) {
    if (pkgPath === "") continue;
    checked++;
    const license = meta?.license ?? "";
    const label = license || "<MISSING>";
    counts[label] = (counts[label] ?? 0) + 1;

    if (!isLicenseAllowed(license)) {
      violations.push({
        source: path.relative(REPO_ROOT, lockfilePath).replace(/\\/g, "/"),
        package: pkgPath,
        version: meta?.version ?? "unknown",
        license: label,
      });
    }
  }

  return { checked, counts, violations };
}

function extractAndroidLicenses(dep) {
  // Cash App Licensee JSON report format (spdxLicenses / unknownLicenses)
  if (Array.isArray(dep.spdxLicenses) || Array.isArray(dep.unknownLicenses)) {
    const spdx = (dep.spdxLicenses ?? [])
      .map((l) => l?.identifier || l?.name)
      .filter(Boolean);
    if (spdx.length > 0) return spdx;
    return (dep.unknownLicenses ?? [])
      .map((l) => l?.name || l?.url)
      .filter(Boolean);
  }

  if (Array.isArray(dep.moduleLicenses)) {
    return dep.moduleLicenses
      .map((l) => l?.moduleLicense || l?.spdxId || l?.identifier || l?.name)
      .filter(Boolean);
  }
  if (Array.isArray(dep.licenses)) {
    return dep.licenses
      .map((l) => (typeof l === "string" ? l : l?.spdxId || l?.identifier || l?.name))
      .filter(Boolean);
  }
  return dep.license ? [dep.license] : [];
}

export function checkAndroidLicenseReport(reportPath) {
  if (!fs.existsSync(reportPath)) {
    throw new Error(`Android license report not found: ${reportPath}`);
  }
  const raw = JSON.parse(fs.readFileSync(reportPath, "utf8"));
  const entries = Array.isArray(raw) ? raw : raw.dependencies ?? [];
  const counts = {};
  const violations = [];
  let checked = 0;

  for (const dep of entries) {
    checked++;
    const coordinate =
      dep.groupId && dep.artifactId ? `${dep.groupId}:${dep.artifactId}` : null;
    const name =
      coordinate || dep.moduleName || dep.uniqueId || dep.artifact || dep.project || "unknown";
    const version = dep.version || dep.moduleVersion || "unknown";
    const licenses = extractAndroidLicenses(dep);

    if (licenses.length === 0) {
      counts["<MISSING>"] = (counts["<MISSING>"] ?? 0) + 1;
      violations.push({
        source: path.relative(REPO_ROOT, reportPath).replace(/\\/g, "/"),
        package: name,
        version,
        license: "<MISSING>",
      });
      continue;
    }

    const allowed = licenses.some((lic) => isLicenseAllowed(lic));
    const joined = licenses.join(" OR ");
    counts[joined] = (counts[joined] ?? 0) + 1;
    if (!allowed) {
      violations.push({
        source: path.relative(REPO_ROOT, reportPath).replace(/\\/g, "/"),
        package: name,
        version,
        license: joined,
      });
    }
  }

  return { checked, counts, violations };
}

function parseArgs(argv) {
  const opts = {
    lockfile: path.join(REPO_ROOT, "extension", "package-lock.json"),
    androidLicenses: null,
  };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--lockfile" && argv[i + 1]) {
      opts.lockfile = path.resolve(argv[++i]);
    } else if (argv[i] === "--android-licenses" && argv[i + 1]) {
      opts.androidLicenses = path.resolve(argv[++i]);
    }
  }
  return opts;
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
  const opts = parseArgs(process.argv.slice(2));
  const npmResult = checkNpmLockfile(opts.lockfile);
  const allViolations = [...npmResult.violations];

  console.log(
    `[check-licenses] npm (${path.relative(REPO_ROOT, opts.lockfile)}): ` +
      `${npmResult.checked} packages checked — ${JSON.stringify(npmResult.counts)}`
  );

  if (opts.androidLicenses) {
    const androidResult = checkAndroidLicenseReport(opts.androidLicenses);
    allViolations.push(...androidResult.violations);
    console.log(
      `[check-licenses] android (${path.relative(REPO_ROOT, opts.androidLicenses)}): ` +
        `${androidResult.checked} dependencies checked — ${JSON.stringify(androidResult.counts)}`
    );
  }

  if (allViolations.length > 0) {
    console.error(`\n[check-licenses] FAILED with ${allViolations.length} disallowed/missing license(s):`);
    for (const v of allViolations) {
      console.error(`  - [${v.source}] ${v.package}@${v.version}: ${v.license}`);
    }
    process.exit(1);
  }

  console.log("[check-licenses] OK — all checked dependencies satisfy the MIT-compatible allowlist.");
}
