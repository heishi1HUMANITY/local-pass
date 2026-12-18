#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

export function makeFullScope(changedFiles = [], fullFallback = false) {
  return {
    changedFiles,
    guardrails: true,
    supplyChain: true,
    rust: true,
    extension: true,
    android: true,
    formal: true,
    conformance: true,
    fullFallback,
    pentest: {
      protocol: true,
      extension: true,
      android: true,
      pcIpc: true,
    },
  };
}

/**
 * Canonical single-source change-to-verification scope resolver shared between
 * local PowerShell (`scripts/verify-all.ps1 -Profile affected`) and GitHub Actions
 * pull_request workflows (`.github/workflows/ci.yml` and `security-pentest.yml`).
 *
 * @param {string[]} rawFiles
 */
export function resolveVerificationScope(rawFiles = []) {
  const normalizedFiles = [];
  for (const raw of rawFiles) {
    if (typeof raw !== "string") continue;
    const rel = raw.trim().replace(/\\/g, "/").replace(/^\/+/, "");
    if (!rel || rel === "docs/verification/latest-report.md") continue;
    normalizedFiles.push(rel);
  }

  let supplyChain = false;
  let rust = false;
  let extension = false;
  let android = false;
  let formal = false;
  let conformance = false;

  const pentest = {
    protocol: false,
    extension: false,
    android: false,
    pcIpc: false,
  };

  const enableAllCi = () => {
    supplyChain = true;
    rust = true;
    extension = true;
    android = true;
    formal = true;
    conformance = true;
  };

  const enableAllPentest = () => {
    pentest.protocol = true;
    pentest.extension = true;
    pentest.android = true;
    pentest.pcIpc = true;
  };

  for (const rel of normalizedFiles) {
    if (
      rel.startsWith("spec/") ||
      rel === ".github/workflows/ci.yml" ||
      rel === "scripts/verify-all.ps1" ||
      rel === "scripts/verify-all-lib.ps1" ||
      rel === "scripts/generate-qa-report.mjs" ||
      rel === "scripts/resolve-verification-scope.mjs"
    ) {
      enableAllCi();
      enableAllPentest();
      continue;
    }

    if (rel === ".github/workflows/security-pentest.yml") {
      enableAllPentest();
      continue;
    }

    // Supply-chain, manifest, and lockfile changes
    if (rel === "Cargo.toml" || rel === "Cargo.lock") {
      supplyChain = true;
      rust = true;
      extension = true;
      android = true;
      conformance = true;
      enableAllPentest();
      continue;
    }

    if (
      rel === "deny.toml" ||
      rel === ".github/dependabot.yml" ||
      rel === "scripts/check-licenses.mjs" ||
      rel === "scripts/check-licenses.test.mjs"
    ) {
      supplyChain = true;
    }

    if (/^crates\/.+\/Cargo\.toml$/.test(rel)) {
      supplyChain = true;
      rust = true;
    }

    if (rel === "extension/package.json" || rel === "extension/package-lock.json") {
      supplyChain = true;
      extension = true;
      pentest.extension = true;
    }

    if (
      rel === "android/build.gradle.kts" ||
      rel === "android/settings.gradle.kts" ||
      rel === "android/gradle.properties" ||
      /^android\/.+\/build\.gradle\.kts$/.test(rel) ||
      rel.startsWith("android/gradle/")
    ) {
      supplyChain = true;
      android = true;
      conformance = true;
      pentest.android = true;
    }

    // Workspace crates & cross-runtime dependencies
    if (rel.startsWith("crates/localpass-core/")) {
      rust = true;
      extension = true;
      android = true;
      conformance = true;
      enableAllPentest();
    } else if (rel.startsWith("crates/vault/")) {
      rust = true;
      android = true;
      conformance = true;
      pentest.protocol = true;
      pentest.android = true;
    } else if (rel.startsWith("crates/mobile-ffi/")) {
      rust = true;
      android = true;
      conformance = true;
      pentest.android = true;
    } else if (rel.startsWith("crates/localpass-transport/")) {
      rust = true;
      conformance = true;
      pentest.protocol = true;
      pentest.pcIpc = true;
    } else if (rel.startsWith("crates/pc-helper/")) {
      rust = true;
      extension = true;
      pentest.pcIpc = true;
    } else if (rel.startsWith("crates/phone-sim/")) {
      rust = true;
      pentest.protocol = true;
    } else if (rel.startsWith("crates/extension-wasm/")) {
      rust = true;
      extension = true;
      pentest.extension = true;
    } else if (rel.startsWith("crates/e2e-tests/")) {
      rust = true;
      conformance = true;
      pentest.protocol = true;
    } else if (rel.startsWith("crates/")) {
      rust = true;
    }

    // Browser extension & WASM build script
    if (rel.startsWith("extension/") || rel === "scripts/build-extension-wasm.mjs") {
      extension = true;
      pentest.extension = true;
    }

    // Android application & FFI build scripts
    if (
      rel.startsWith("android/") ||
      rel === "scripts/build-android-ffi.ps1" ||
      rel === "scripts/build-android-ffi.sh"
    ) {
      android = true;
      conformance = true;
      pentest.android = true;
    }

    // Native Messaging host installer scripts
    if (
      rel === "scripts/install-native-host.ps1" ||
      rel === "scripts/uninstall-native-host.ps1" ||
      rel === "scripts/pentest-installer.test.mjs"
    ) {
      pentest.pcIpc = true;
    }

    // Formal TLA+ specs, manifest, runner, & bidirectional conformance harness
    if (/^formal\/[^/]+\.(?:tla|cfg|py|json|mjs)$/.test(rel)) {
      formal = true;
      conformance = true;
    }

    if (rel.startsWith("formal/conformance/")) {
      conformance = true;
      if (rel.startsWith("formal/conformance/runners/rust/")) {
        rust = true;
      }
      if (rel.startsWith("formal/conformance/runners/android/")) {
        android = true;
      }
      if (rel.startsWith("formal/conformance/runners/extension/")) {
        extension = true;
      }
    }
  }

  // Invariant: Android unit tests emit conformance traces that are TLC-checked by conformance
  if (android) {
    conformance = true;
  }

  return {
    changedFiles: normalizedFiles,
    guardrails: true,
    supplyChain,
    rust,
    extension,
    android,
    formal,
    conformance,
    fullFallback: false,
    pentest,
  };
}

function diffGitRange(baseSha, headSha, cwd = REPO_ROOT) {
  if (!baseSha || !headSha) return null;
  const res = spawnSync("git", ["diff", "--name-only", `${baseSha}...${headSha}`], {
    cwd,
    encoding: "utf8",
  });
  if (res.status !== 0) return null;
  return res.stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

export function formatGithubOutputLines(scope, mode = "ci") {
  if (mode === "pentest") {
    return [
      `protocol=${scope.pentest.protocol}`,
      `extension=${scope.pentest.extension}`,
      `android=${scope.pentest.android}`,
      `pc_ipc=${scope.pentest.pcIpc}`,
    ];
  }
  return [
    `supply_chain=${scope.supplyChain}`,
    `rust=${scope.rust}`,
    `extension=${scope.extension}`,
    `android=${scope.android}`,
    `formal=${scope.formal}`,
    `conformance=${scope.conformance}`,
  ];
}

function parseCliArgs(argv) {
  const opts = {
    mode: "ci",
    event: "pull_request",
    base: "",
    head: "",
    filesJson: null,
    filesFile: null,
    githubOutput: null,
    repoRoot: REPO_ROOT,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    switch (arg) {
      case "--mode":
        opts.mode = next;
        i++;
        break;
      case "--event":
        opts.event = next;
        i++;
        break;
      case "--base":
        opts.base = next ?? "";
        i++;
        break;
      case "--head":
        opts.head = next ?? "";
        i++;
        break;
      case "--files-json":
        opts.filesJson = next;
        i++;
        break;
      case "--files-file":
        opts.filesFile = next;
        i++;
        break;
      case "--github-output":
        opts.githubOutput = next;
        i++;
        break;
      case "--repo-root":
        opts.repoRoot = path.resolve(next);
        i++;
        break;
      default:
        throw new Error(`Unknown CLI flag: ${arg}`);
    }
  }

  if (opts.mode !== "ci" && opts.mode !== "pentest") {
    throw new Error(`Invalid --mode "${opts.mode}"; expected "ci" or "pentest"`);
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
  const opts = parseCliArgs(process.argv.slice(2));
  let scope;

  if (opts.filesJson !== null) {
    scope = resolveVerificationScope(JSON.parse(opts.filesJson));
  } else if (opts.filesFile !== null) {
    scope = resolveVerificationScope(JSON.parse(fs.readFileSync(opts.filesFile, "utf8")));
  } else if (opts.event !== "pull_request") {
    scope = makeFullScope([], true);
  } else {
    const diffed = diffGitRange(opts.base, opts.head, opts.repoRoot);
    scope = diffed === null ? makeFullScope([], true) : resolveVerificationScope(diffed);
  }

  if (opts.githubOutput) {
    const lines = formatGithubOutputLines(scope, opts.mode).join("\n") + "\n";
    fs.appendFileSync(opts.githubOutput, lines, "utf8");
  } else {
    console.log(JSON.stringify(scope));
  }
}
