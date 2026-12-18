import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  CRATE_DIR_MAP,
  DEFAULT_ROOT,
  EXT_SRC_EXTS,
  canonicalFsPath,
  createReporter,
  extractCargoProductionDepSections,
  extractTomlPaths,
  lineNumberAt,
  scanLines,
  scanMultiLine,
  stripHashCommentsPerLine,
  stripRustComments,
  stripRustTestSection,
  stripTsComments,
  walkFiles,
} from "./shared.mjs";

// ---------------------------------------------------------------------------
// LP-ARCH-001: Rust Crate Boundary Enforcement (Manifest + Resolved Cargo Graph)
// ---------------------------------------------------------------------------
const CARGO_BOUNDARY_RULES = [
  {
    pkg: "localpass-pc-helper",
    dir: "pc-helper",
    forbidden: ["localpass-vault", "localpass-core-ffi", "localpass-wasm", "localpass-phone-sim"],
    remediation:
      "pc-helper is stateless and must never depend (directly or transitively) on localpass-vault, localpass-core-ffi, localpass-wasm, or localpass-phone-sim.",
  },
  {
    pkg: "localpass-core",
    dir: "localpass-core",
    forbidden: [
      "localpass-transport",
      "localpass-vault",
      "localpass-core-ffi",
      "localpass-wasm",
      "localpass-pc-helper",
      "localpass-phone-sim",
      "tokio",
      "mdns-sd",
    ],
    remediation:
      "Keep crates/localpass-core pure sync and WASM-compatible without async runtime or downstream dependencies.",
  },
  {
    pkg: "localpass-transport",
    dir: "localpass-transport",
    forbidden: [
      "localpass-vault",
      "localpass-core-ffi",
      "localpass-wasm",
      "localpass-pc-helper",
      "localpass-phone-sim",
    ],
    remediation:
      "Move shared types into crates/localpass-core and remove downstream dependencies from crates/localpass-transport/Cargo.toml.",
  },
  {
    pkg: "localpass-vault",
    dir: "vault",
    forbidden: [
      "localpass-transport",
      "localpass-core-ffi",
      "localpass-wasm",
      "localpass-pc-helper",
      "localpass-phone-sim",
      "tokio",
      "mdns-sd",
    ],
    remediation: "Keep crates/vault pure sync and dependent only on localpass-core.",
  },
  {
    pkg: "localpass-core-ffi",
    dir: "mobile-ffi",
    forbidden: [
      "localpass-transport",
      "localpass-wasm",
      "localpass-pc-helper",
      "localpass-phone-sim",
      "tokio",
      "mdns-sd",
    ],
    remediation:
      "Keep crates/mobile-ffi dependent only on localpass-core and localpass-vault without async transport dependencies.",
  },
  {
    pkg: "localpass-wasm",
    dir: "extension-wasm",
    forbidden: [
      "localpass-transport",
      "localpass-vault",
      "localpass-core-ffi",
      "localpass-pc-helper",
      "localpass-phone-sim",
      "tokio",
      "mdns-sd",
    ],
    remediation:
      "Keep crates/extension-wasm dependent only on localpass-core without async or downstream dependencies.",
  },
];

function resolveCargoBinary() {
  if (process.env.CARGO && fs.existsSync(process.env.CARGO)) {
    return process.env.CARGO;
  }
  if (process.platform === "win32" && process.env.USERPROFILE) {
    const candidate = path.join(process.env.USERPROFILE, ".cargo", "bin", "cargo.exe");
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return "cargo";
}

function findShortestDependencyChain(startId, forbiddenSet, prodDepsById, pkgById) {
  const visited = new Set([startId]);
  const parent = new Map();
  const queue = [startId];
  const hits = new Map();

  while (queue.length > 0) {
    const current = queue.shift();
    for (const nextId of prodDepsById.get(current) ?? []) {
      if (visited.has(nextId)) continue;
      visited.add(nextId);
      parent.set(nextId, current);
      const nextPkg = pkgById.get(nextId);
      if (nextPkg && forbiddenSet.has(nextPkg.name) && !hits.has(nextPkg.name)) {
        const chain = [];
        let cursor = nextId;
        while (cursor !== undefined) {
          chain.push(pkgById.get(cursor)?.name ?? cursor);
          cursor = parent.get(cursor);
        }
        hits.set(nextPkg.name, chain.reverse());
      }
      queue.push(nextId);
    }
  }
  return hits;
}

function checkCargoResolvedGraph(root, rootCargoToml, addViolation) {
  const cargoLockPath = path.join(root, "Cargo.lock");
  if (!fs.existsSync(rootCargoToml) || !fs.existsSync(cargoLockPath)) {
    return;
  }

  const cargoBin = resolveCargoBinary();
  const res = spawnSync(
    cargoBin,
    ["metadata", "--locked", "--format-version", "1", "--manifest-path", rootCargoToml],
    {
      cwd: root,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    }
  );
  if (res.status !== 0 || !res.stdout) {
    const detail = (res.stderr || res.error?.message || `exit ${res.status}`).trim().split(/\r?\n/)[0];
    addViolation(
      "LP-ARCH-001",
      rootCargoToml,
      1,
      `Failed to resolve Cargo dependency graph via 'cargo metadata --locked': ${detail}`,
      "Ensure Cargo.toml and Cargo.lock are synchronized and cargo metadata --locked succeeds."
    );
    return;
  }

  let metadata;
  try {
    metadata = JSON.parse(res.stdout);
  } catch (err) {
    addViolation(
      "LP-ARCH-001",
      rootCargoToml,
      1,
      `Invalid JSON from 'cargo metadata --locked': ${err.message}`,
      "Verify cargo metadata --locked produces valid JSON."
    );
    return;
  }

  const pkgById = new Map();
  for (const pkg of metadata.packages ?? []) {
    pkgById.set(pkg.id, pkg);
  }
  const prodDepsById = new Map();
  for (const node of metadata.resolve?.nodes ?? []) {
    const nextIds = new Set();
    for (const dep of node.deps ?? []) {
      const kinds = Array.isArray(dep.dep_kinds) ? dep.dep_kinds : [];
      const isProductionEdge = kinds.length === 0 || kinds.some((k) => k?.kind !== "dev");
      if (isProductionEdge && dep.pkg) {
        nextIds.add(dep.pkg);
      }
    }
    prodDepsById.set(node.id, nextIds);
  }

  const workspaceMemberIds = new Set(metadata.workspace_members ?? []);
  const workspaceByName = new Map();
  for (const id of workspaceMemberIds) {
    const pkg = pkgById.get(id);
    if (pkg?.name) {
      workspaceByName.set(pkg.name, pkg);
    }
  }

  for (const rule of CARGO_BOUNDARY_RULES) {
    const startPkg = workspaceByName.get(rule.pkg);
    if (!startPkg) continue;
    const forbiddenSet = new Set(rule.forbidden);
    const hits = findShortestDependencyChain(startPkg.id, forbiddenSet, prodDepsById, pkgById);
    const manifestFile = startPkg.manifest_path || path.join(root, "crates", rule.dir, "Cargo.toml");
    for (const [forbiddenName, chain] of hits.entries()) {
      addViolation(
        "LP-ARCH-001",
        manifestFile,
        1,
        `Resolved Cargo dependency graph violation: ${rule.pkg} reaches forbidden crate '${forbiddenName}' via ${chain.join(" -> ")}.`,
        rule.remediation
      );
    }
  }
}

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

  for (const rule of CARGO_BOUNDARY_RULES) {
    const tomlPath = path.join(root, "crates", rule.dir, "Cargo.toml");
    if (!fs.existsSync(tomlPath)) continue;
    const prodSection = extractCargoProductionDepSections(fs.readFileSync(tomlPath, "utf8"));
    for (const forbidden of rule.forbidden) {
      if (hasForbiddenCrateDep(tomlPath, prodSection, forbidden)) {
        const msg =
          rule.pkg === "localpass-pc-helper" && forbidden === "localpass-vault"
            ? "pc-helper must never depend on localpass-vault (PC is stateless and stores zero vault data)."
            : `${rule.pkg} cannot depend on ${forbidden}.`;
        addViolation("LP-ARCH-001", tomlPath, 1, msg, rule.remediation);
      }
    }
  }

  checkCargoResolvedGraph(root, rootCargoToml, addViolation);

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
      const sessionSetCalls = findSessionStorageSetCalls(cleaned);
      if (sessionSetCalls.length > 0) {
        if (sessionSetCalls.length > 1) {
          addViolation(
            "LP-SEC-001",
            file,
            lineNumberAt(cleaned, sessionSetCalls[1].index),
            `background-save.ts has ${sessionSetCalls.length} chrome.storage.session .set() call sites; centralize all receipt writes through a single persistReceipt() serializer choke point.`,
            "Route all chrome.storage.session writes through one persistReceipt() helper using serializePersistedReceipt()."
          );
        }
        const hasSerializeDecl = /\bexport\s+function\s+serializePersistedReceipt\s*\(/.test(cleaned);
        const hasSerializeCall = /\bserializePersistedReceipt\s*\(/.test(
          cleaned.replace(/\bexport\s+function\s+serializePersistedReceipt\s*\(/g, "")
        );
        const hasKeySetCall = /\bassertExactReceiptKeySet\s*\(/.test(
          cleaned.replace(/\bfunction\s+assertExactReceiptKeySet\s*\(/g, "")
        );
        if (!hasSerializeDecl || !hasSerializeCall || !hasKeySetCall) {
          addViolation(
            "LP-SEC-001",
            file,
            1,
            "background-save.ts session storage writes must pass through serializePersistedReceipt() with runtime 3-field key-set assertions.",
            "Centralize receipt persistence in serializePersistedReceipt() enforcing exact { phoneId, operationId, status } keys."
          );
        }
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

  checkExtensionImportGraph(root, extFiles, addViolation);
  return violations;
}

function splitTopLevelArgs(argSource) {
  const args = [];
  let current = "";
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let i = 0;
  while (i < argSource.length) {
    const ch = argSource[i];
    if (ch === '"' || ch === "'" || ch === "`") {
      const quote = ch;
      current += argSource[i++];
      while (i < argSource.length) {
        const c = argSource[i++];
        current += c;
        if (c === "\\" && i < argSource.length) {
          current += argSource[i++];
        } else if (c === quote) {
          break;
        }
      }
      continue;
    }
    if (ch === "(") parenDepth++;
    else if (ch === ")") parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === "{") braceDepth++;
    else if (ch === "}") braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === "[") bracketDepth++;
    else if (ch === "]") bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === "," && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      if (current.trim().length > 0) args.push(current.trim());
      current = "";
      i++;
      continue;
    }
    current += ch;
    i++;
  }
  if (current.trim().length > 0) args.push(current.trim());
  return args;
}

function extractBalancedParenArgs(source, openParenIdx) {
  let depth = 1;
  let i = openParenIdx + 1;
  while (i < source.length && depth > 0) {
    const ch = source[i];
    if (ch === '"' || ch === "'" || ch === "`") {
      const quote = ch;
      i++;
      while (i < source.length) {
        const c = source[i++];
        if (c === "\\" && i < source.length) i++;
        else if (c === quote) break;
      }
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    i++;
  }
  return source.slice(openParenIdx + 1, Math.max(openParenIdx + 1, i - 1));
}

function findSessionStorageSetCalls(cleaned) {
  const calls = [];
  const storageReceiverRe =
    /(?:\bchrome\s*\??\.\s*storage\s*\??\.\s*session|\bgetSessionStorage\s*\(\s*\)|\bsessionStorage|\bsessionArea)\s*$/;
  for (const m of cleaned.matchAll(/(?:\?\.\s*|\.\s*)set\s*\(/g)) {
    const matchIdx = m.index ?? 0;
    const openParenIdx = matchIdx + m[0].length - 1;
    const prefix = cleaned.slice(Math.max(0, matchIdx - 120), matchIdx);
    const argSource = extractBalancedParenArgs(cleaned, openParenIdx);
    const args = splitTopLevelArgs(argSource);
    const isStorageReceiver = storageReceiverRe.test(prefix);
    const isStorageShape =
      args.length === 1 || (args.length === 2 && /^\s*\{/.test(args[0] ?? ""));
    if (isStorageReceiver || isStorageShape) {
      calls.push({ index: matchIdx });
    }
  }
  return calls;
}

const TS_RESOLVE_EXTS = [".ts", ".tsx", ".mts", ".cts", ".d.ts", ".js", ".mjs", ".cjs"];
const TS_EXT_REMAP = new Map([
  [".js", [".ts", ".tsx", ".d.ts", ".js"]],
  [".jsx", [".tsx", ".ts", ".jsx"]],
  [".mjs", [".mts", ".d.mts", ".mjs"]],
  [".cjs", [".cts", ".d.cts", ".cjs"]],
]);

function loadExtensionTsConfig(canonicalRoot) {
  const extDir = path.join(canonicalRoot, "extension");
  const tsconfigPath = path.join(extDir, "tsconfig.json");
  if (!fs.existsSync(tsconfigPath)) {
    return { baseUrl: null, paths: null };
  }
  try {
    const raw = stripTsComments(fs.readFileSync(tsconfigPath, "utf8")).replace(/,\s*([}\]])/g, "$1");
    const parsed = JSON.parse(raw);
    const compiler = parsed?.compilerOptions ?? {};
    const baseUrl = typeof compiler.baseUrl === "string" ? path.resolve(extDir, compiler.baseUrl) : null;
    const pathsMap = compiler.paths && typeof compiler.paths === "object" ? compiler.paths : null;
    return { baseUrl, paths: pathsMap };
  } catch {
    return { baseUrl: null, paths: null };
  }
}

function extractTsModuleSpecifiers(cleanedSource) {
  const specs = [];
  const patterns = [
    /(?:^|[;}\n])\s*(?:import|export)\b[^;'"`]*?\bfrom\s*["']([^"']+)["']/gm,
    /(?:^|[;}\n])\s*import\s*["']([^"']+)["']/gm,
    /\bimport\s*\(\s*["'`]([^"'`${]+)["'`]\s*\)/gm,
    /(?<![.\w$])require\s*\(\s*["']([^"']+)["']\s*\)/gm,
  ];
  for (const re of patterns) {
    for (const match of cleanedSource.matchAll(re)) {
      const spec = match[1]?.trim();
      if (spec) {
        specs.push({ spec, line: lineNumberAt(cleanedSource, match.index ?? 0) });
      }
    }
  }
  return specs;
}

function resolveCandidateFile(baseCandidate) {
  const ext = path.extname(baseCandidate).toLowerCase();
  const remapped = TS_EXT_REMAP.get(ext);
  if (remapped) {
    const stem = baseCandidate.slice(0, -ext.length);
    for (const tryExt of remapped) {
      const candidate = stem + tryExt;
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return canonicalFsPath(candidate);
      }
    }
  }
  if (fs.existsSync(baseCandidate) && fs.statSync(baseCandidate).isFile()) {
    return canonicalFsPath(baseCandidate);
  }
  for (const tryExt of TS_RESOLVE_EXTS) {
    const candidate = baseCandidate + tryExt;
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return canonicalFsPath(candidate);
    }
  }
  if (fs.existsSync(baseCandidate) && fs.statSync(baseCandidate).isDirectory()) {
    for (const tryExt of TS_RESOLVE_EXTS) {
      const candidate = path.join(baseCandidate, `index${tryExt}`);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return canonicalFsPath(candidate);
      }
    }
  }
  return null;
}

function resolveTsModuleSpecifier(canonicalFromFile, specifier, canonicalRoot, tsConfig) {
  const extDir = path.join(canonicalRoot, "extension");
  if (specifier.startsWith(".") || specifier.startsWith("/")) {
    const base = specifier.startsWith("/")
      ? path.join(extDir, specifier)
      : path.resolve(path.dirname(canonicalFromFile), specifier);
    const resolved = resolveCandidateFile(base);
    if (resolved) {
      return path.relative(canonicalRoot, resolved).replace(/\\/g, "/");
    }
    const normalizedBase = process.platform === "win32" ? base.toLowerCase() : base;
    return path.relative(canonicalRoot, normalizedBase).replace(/\\/g, "/");
  }

  if (tsConfig.paths) {
    const baseRoot = tsConfig.baseUrl ?? extDir;
    for (const [pattern, targets] of Object.entries(tsConfig.paths)) {
      if (!Array.isArray(targets)) continue;
      const starIdx = pattern.indexOf("*");
      let matchedStem = null;
      if (starIdx === -1) {
        if (specifier === pattern) matchedStem = "";
      } else {
        const prefix = pattern.slice(0, starIdx);
        const suffix = pattern.slice(starIdx + 1);
        if (specifier.startsWith(prefix) && specifier.endsWith(suffix)) {
          matchedStem = specifier.slice(prefix.length, specifier.length - suffix.length);
        }
      }
      if (matchedStem === null) continue;
      for (const target of targets) {
        if (typeof target !== "string") continue;
        const mapped = target.includes("*") ? target.replace("*", matchedStem) : target;
        const resolved = resolveCandidateFile(path.resolve(baseRoot, mapped));
        if (resolved) {
          return path.relative(canonicalRoot, resolved).replace(/\\/g, "/");
        }
      }
    }
  }

  if (tsConfig.baseUrl) {
    const resolved = resolveCandidateFile(path.resolve(tsConfig.baseUrl, specifier));
    if (resolved) {
      return path.relative(canonicalRoot, resolved).replace(/\\/g, "/");
    }
  }

  return `external:${specifier}`;
}

function classifyExtensionContext(relPath) {
  if (/^extension\/src\/content(?:[/.-]|$)/i.test(relPath)) return "content";
  if (/^extension\/src\/background(?:[/.-]|$)/i.test(relPath)) return "background";
  if (/^extension\/src\/popup(?:[/.-]|$)/i.test(relPath)) return "popup";
  if (/^extension\/src\//i.test(relPath)) return "shared";
  return "other";
}

function isWasmOrCoreOnlyModule(nodeId) {
  return /(?:localpass[-_]wasm|\.wasm-pkg(?:\/|$)|(?:^|\/)wasm-runtime(?:\.|$)|(?:^|\/)wasm-loader(?:\.|$)|^extension\/src\/shared\/origin(?:\.|$)|^extension\/src\/shared\/password-generator(?:\.|$))/i.test(
    nodeId
  );
}

function checkExtensionImportGraph(root, extFiles, addViolation) {
  if (extFiles.length === 0) return;
  const canonicalRoot = canonicalFsPath(root);
  const tsConfig = loadExtensionTsConfig(canonicalRoot);
  const edges = new Map();
  const usesNativeMessaging = new Set();
  const absByRel = new Map();

  for (const file of extFiles) {
    const canonicalFile = canonicalFsPath(file);
    const rel = path.relative(canonicalRoot, canonicalFile).replace(/\\/g, "/");
    absByRel.set(rel, file);
    const cleaned = stripTsComments(fs.readFileSync(file, "utf8"));
    if (/\b(?:sendNativeMessage|connectNative)\b/.test(cleaned)) {
      usesNativeMessaging.add(rel);
    }
    const deps = [];
    const seen = new Set();
    for (const { spec, line } of extractTsModuleSpecifiers(cleaned)) {
      const target = resolveTsModuleSpecifier(canonicalFile, spec, canonicalRoot, tsConfig);
      if (!seen.has(target)) {
        seen.add(target);
        deps.push({ target, line });
      }
    }
    edges.set(rel, deps);
  }

  for (const [startRel, startAbs] of absByRel.entries()) {
    const startCtx = classifyExtensionContext(startRel);
    const visited = new Set([startRel]);
    const parent = new Map();
    const firstHopLine = new Map();
    const queue = [startRel];

    while (queue.length > 0) {
      const current = queue.shift();
      for (const { target, line } of edges.get(current) ?? []) {
        if (visited.has(target)) continue;
        visited.add(target);
        parent.set(target, current);
        firstHopLine.set(target, current === startRel ? line : firstHopLine.get(current) ?? 1);
        queue.push(target);
      }
    }

    const buildChain = (target) => {
      const chain = [];
      let cursor = target;
      while (cursor !== undefined) {
        chain.push(cursor);
        cursor = parent.get(cursor);
      }
      return chain.reverse().join(" -> ");
    };

    for (const target of visited) {
      if (target === startRel) continue;
      const targetCtx = classifyExtensionContext(target);
      const line = firstHopLine.get(target) ?? 1;
      const chain = buildChain(target);

      if (startCtx === "content") {
        if (targetCtx === "background" || targetCtx === "popup") {
          addViolation(
            "LP-ARCH-002",
            startAbs,
            line,
            `Resolved TypeScript import graph violation: content module reaches ${targetCtx} module via ${chain}.`,
            "Keep content scripts isolated from background and popup modules across the entire import graph."
          );
        }
        if (isWasmOrCoreOnlyModule(target)) {
          addViolation(
            "LP-ARCH-002",
            startAbs,
            line,
            `Resolved TypeScript import graph violation: content module reaches WASM/core-only module via ${chain}.`,
            "Keep content scripts isolated from WASM, origin, and password-generator modules; delegate to Background."
          );
        }
        if (usesNativeMessaging.has(target)) {
          addViolation(
            "LP-ARCH-002",
            startAbs,
            line,
            `Resolved TypeScript import graph violation: content module reaches Native Messaging via ${chain}.`,
            "Route Native Messaging exclusively through extension/src/background* modules."
          );
        }
      } else if (startCtx === "background") {
        if (targetCtx === "content" || targetCtx === "popup") {
          addViolation(
            "LP-ARCH-002",
            startAbs,
            line,
            `Resolved TypeScript import graph violation: background module reaches ${targetCtx} module via ${chain}.`,
            "Keep background worker isolated from content and popup modules across the entire import graph."
          );
        }
      } else if (startCtx === "popup") {
        if (targetCtx === "content" || targetCtx === "background") {
          addViolation(
            "LP-ARCH-002",
            startAbs,
            line,
            `Resolved TypeScript import graph violation: popup module reaches ${targetCtx} module via ${chain}.`,
            "Keep popup isolated from content and background modules across the entire import graph."
          );
        }
        if (usesNativeMessaging.has(target)) {
          addViolation(
            "LP-ARCH-002",
            startAbs,
            line,
            `Resolved TypeScript import graph violation: popup module reaches Native Messaging via ${chain}.`,
            "Send structured BackgroundRequest messages to background.ts instead of reaching Native Messaging."
          );
        }
      } else if (startCtx === "shared") {
        if (targetCtx === "content" || targetCtx === "background" || targetCtx === "popup") {
          addViolation(
            "LP-ARCH-002",
            startAbs,
            line,
            `Resolved TypeScript import graph violation: shared module reaches ${targetCtx} module via ${chain}.`,
            "Keep shared modules strictly context-agnostic across the entire import graph."
          );
        }
        if (usesNativeMessaging.has(target)) {
          addViolation(
            "LP-ARCH-002",
            startAbs,
            line,
            `Resolved TypeScript import graph violation: shared module reaches Native Messaging via ${chain}.`,
            "Keep shared modules free of direct or transitive Native Messaging dependencies."
          );
        }
      }
    }
  }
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
  const backgroundSenderPath = path.join(root, "extension", "src", "background-sender.ts");
  const backgroundAdapterPath = path.join(root, "extension", "src", "background.ts");
  const backgroundControllerPath = path.join(root, "extension", "src", "background-core.ts");
  const backgroundSavePath = path.join(root, "extension", "src", "background-save.ts");
  const hasSenderModule = fs.existsSync(backgroundSenderPath);

  if (hasSenderModule) {
    const senderMod = maskTsStringLiteralsKeeping(
      stripTsComments(fs.readFileSync(backgroundSenderPath, "utf8")),
      SENDER_AUTH_KEEP_LITERALS
    );
    if (
      !POPUP_CONTEXT_EXPR_RE.test(senderMod) ||
      !/\bexport\s+function\s+verifyPopupChromeSender\b/.test(senderMod) ||
      !/\bexport\s+function\s+verifyTopFrameContentChromeSender\b/.test(senderMod) ||
      !/\bexport\s+function\s+dispatchWithVerifiedSender\b/.test(senderMod) ||
      !/sender\.isPopupContext\s*!==\s*true/.test(senderMod) ||
      !/sender\.tab\?\.id\s*==\s*null/.test(senderMod)
    ) {
      addViolation(
        "LP-SEC-003",
        backgroundSenderPath,
        1,
        "background-sender.ts must enforce exact popup/content sender checks (extension ID, tab absence, popup.html URL) and export verified-sender wrappers.",
        "Keep verifyPopupChromeSender, verifyTopFrameContentChromeSender, and dispatchWithVerifiedSender intact in extension/src/background-sender.ts."
      );
    }
  }

  if (!fs.existsSync(backgroundAdapterPath)) {
    addViolation("LP-SEC-003", backgroundAdapterPath, 1, "Missing extension background adapter.",
      "Keep extension/src/background.ts with verified popup context checks.");
  } else {
    const backgroundAdapter = maskTsStringLiteralsKeeping(
      stripTsComments(fs.readFileSync(backgroundAdapterPath, "utf8")),
      SENDER_AUTH_KEEP_LITERALS
    );
    if (hasSenderModule) {
      const popupVarMatch = /\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*verifyPopupChromeSender\(\s*sender\s*\)/.exec(
        backgroundAdapter
      );
      const popupIdent = popupVarMatch?.[1];
      const hasSetPrefsGate =
        Boolean(popupIdent) &&
        new RegExp(
          `LOCALPASS_SET_PREFERENCES["']\\s*&&\\s*${popupIdent}(?:\\s*!==\\s*null)?(?=\\s*\\))`
        ).test(backgroundAdapter);
      const hasSenderInfoAdapter = /\btoMessageSenderInfo\(\s*sender\s*\)/.test(backgroundAdapter);
      const hasContentSenderGate = /\bverifyContentChromeSender\(\s*sender\s*\)/.test(backgroundAdapter);
      if (!popupIdent || !hasSetPrefsGate || !hasSenderInfoAdapter || !hasContentSenderGate) {
        addViolation("LP-SEC-003", backgroundAdapterPath, 1, "Missing verified popup/content sender wrapper.",
          "Gate LOCALPASS_SET_PREFERENCES with verifyPopupChromeSender(sender), gate LOCALPASS_ADMIT_LOCALHOST with verifyContentChromeSender(sender), and pass toMessageSenderInfo(sender) to BackgroundController.");
      }
    } else {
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
  }
  if (!fs.existsSync(backgroundControllerPath)) {
    addViolation("LP-SEC-003", backgroundControllerPath, 1, "Missing extension background controller.",
      "Keep extension/src/background-core.ts with sender authorization checks.");
  } else {
    const backgroundController = maskTsStringLiteralsKeeping(
      stripTsComments(fs.readFileSync(backgroundControllerPath, "utf8")),
      SENDER_AUTH_KEEP_LITERALS
    );
    if (hasSenderModule) {
      if (
        !/\bdispatchWithVerifiedSender\s*(?:<[\s\S]*?>)?\s*\(/.test(backgroundController) ||
        !/\bBACKGROUND_COMMAND_POLICY\b/.test(backgroundController) ||
        !/\bFORBIDDEN_SENDER\b/.test(backgroundController)
      ) {
        addViolation("LP-SEC-003", backgroundControllerPath, 1, "Missing verified-sender dispatch wrapper.",
          "Route BackgroundController.handleMessage through dispatchWithVerifiedSender and BACKGROUND_COMMAND_POLICY.");
      }
    } else if (!/sender\.isPopupContext\s*!==\s*true/.test(backgroundController) ||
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
    if (hasSenderModule) {
      const savePopupVar = /\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*verifyPopupChromeSender\(\s*sender\s*\)/.exec(
        backgroundSave
      );
      const savePopupIdent = savePopupVar?.[1];
      if (
        !savePopupIdent ||
        !new RegExp(`\\bif\\s*\\(\\s*!${savePopupIdent}\\s*\\)\\s*return\\b`).test(backgroundSave) ||
        !/\bSAVE_COMMAND_POLICY\b/.test(backgroundSave)
      ) {
        addViolation("LP-SEC-003", backgroundSavePath, 1, "Missing verified popup sender gate in SaveBroker.",
          "Enforce verifyPopupChromeSender(sender) and SAVE_COMMAND_POLICY before privileged save commands.");
      }
    } else {
      const savePopupVar = new RegExp(`\\bconst\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*${POPUP_CONTEXT_EXPR_RE.source}`).exec(backgroundSave);
      const savePopupIdent = savePopupVar?.[1];
      if (!savePopupIdent || !new RegExp(`\\bif\\s*\\(\\s*!${savePopupIdent}\\s*\\)\\s*return\\b`).test(backgroundSave)) {
        addViolation("LP-SEC-003", backgroundSavePath, 1, "Missing verified popup sender gate in SaveBroker.",
          "Enforce verified popup sender check (id, !sender.tab, popup.html URL) before privileged save commands.");
      }
    }
  }
  return violations;
}

