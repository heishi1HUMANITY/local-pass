#!/usr/bin/env node
/**
 * LocalPass Supply-Chain License Checker (zero dependencies)
 *
 * Verifies that every dependency in extension/package-lock.json (and optionally
 * an Android Gradle JSON license report) uses an MIT-compatible license and
 * contains no copyleft (GPL/AGPL/LGPL/SSPL/EUPL/BUSL) licenses.
 *
 * Usage:
 *   node scripts/check-licenses.mjs
 *   node scripts/check-licenses.mjs --lockfile extension/package-lock.json
 *   node scripts/check-licenses.mjs --android-licenses android/app/build/reports/licenses.json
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
  const trimmed = raw.trim().replace(/^\((.+)\)$/, "$1").trim();
  const alias = LICENSE_ALIASES.get(trimmed.toLowerCase());
  return alias ?? trimmed;
}

export function isLicenseAllowed(expr) {
  if (typeof expr !== "string" || expr.trim() === "") {
    return false;
  }
  const cleaned = expr.trim().replace(/^\((.+)\)$/, "$1").trim();

  if (/\s+OR\s+/.test(cleaned) && !/\s+AND\s+/.test(cleaned)) {
    return cleaned.split(/\s+OR\s+/).some((part) => isLicenseAllowed(part));
  }

  if (/\s+AND\s+/.test(cleaned) && !/\s+OR\s+/.test(cleaned)) {
    return cleaned.split(/\s+AND\s+/).every((part) => isLicenseAllowed(part));
  }

  const normalized = normalizeLicenseId(cleaned);
  if (DENIED_LICENSE_PATTERNS.some((re) => re.test(normalized))) {
    return false;
  }
  return ALLOWED_LICENSES.has(normalized);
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
    const name = dep.moduleName || dep.uniqueId || dep.artifact || dep.project || "unknown";
    const version = dep.moduleVersion || dep.version || "unknown";
    const licenses = Array.isArray(dep.moduleLicenses)
      ? dep.moduleLicenses.map((l) => l.moduleLicense || l.spdxId || l.name).filter(Boolean)
      : Array.isArray(dep.licenses)
        ? dep.licenses.map((l) => (typeof l === "string" ? l : l.spdxId || l.name)).filter(Boolean)
        : dep.license
          ? [dep.license]
          : [];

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
