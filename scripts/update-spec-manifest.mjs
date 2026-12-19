#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  SPEC_MANIFEST_REL,
  buildSpecManifest,
  compareAscii,
} from "./guardrails/formal.mjs";
import { DEFAULT_ROOT } from "./guardrails/shared.mjs";

function parseCliArgs(argv) {
  const opts = {
    root: DEFAULT_ROOT,
    check: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "--root":
        opts.root = path.resolve(argv[++i]);
        break;
      case "--check":
        opts.check = true;
        break;
      default:
        throw new Error(`Unknown flag: ${arg}`);
    }
  }
  return opts;
}

export function diffManifestFiles(existingManifest, generatedManifest) {
  const oldFiles = existingManifest?.files && typeof existingManifest.files === "object"
    ? existingManifest.files
    : {};
  const newFiles = generatedManifest.files;
  const allKeys = [...new Set([...Object.keys(oldFiles), ...Object.keys(newFiles)])].sort(compareAscii);
  const added = [];
  const removed = [];
  const changed = [];
  for (const key of allKeys) {
    const inOld = Object.prototype.hasOwnProperty.call(oldFiles, key);
    const inNew = Object.prototype.hasOwnProperty.call(newFiles, key);
    if (!inOld && inNew) added.push(key);
    else if (inOld && !inNew) removed.push(key);
    else if (oldFiles[key] !== newFiles[key]) changed.push(key);
  }
  return { added, removed, changed };
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  const entry = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32" ? entry.toLowerCase() === self.toLowerCase() : entry === self;
})();

if (isMain) {
  const opts = parseCliArgs(process.argv.slice(2));
  const manifestPath = path.join(opts.root, ...SPEC_MANIFEST_REL.split("/"));
  const generated = buildSpecManifest(opts.root);
  const serialized = `${JSON.stringify(generated, null, 2)}\n`;

  if (opts.check) {
    if (!fs.existsSync(manifestPath)) {
      console.error(`[spec-manifest] MISSING ${SPEC_MANIFEST_REL}`);
      process.exit(1);
    }
    const currentRaw = fs.readFileSync(manifestPath, "utf8");
    if (currentRaw === serialized) {
      console.log(
        `[spec-manifest] OK — ${SPEC_MANIFEST_REL} matches ${Object.keys(generated.files).length} protected artifact(s).`
      );
      process.exit(0);
    }
    let parsedCurrent = null;
    try {
      parsedCurrent = JSON.parse(currentRaw);
    } catch {
      console.error(`[spec-manifest] INVALID JSON in ${SPEC_MANIFEST_REL}`);
      process.exit(1);
    }
    const { added, removed, changed } = diffManifestFiles(parsedCurrent, generated);
    console.error(`[spec-manifest] DRIFT detected in ${SPEC_MANIFEST_REL}:`);
    for (const f of added) console.error(`  + added:   ${f}`);
    for (const f of removed) console.error(`  - removed: ${f}`);
    for (const f of changed) console.error(`  ~ changed: ${f}`);
    if (added.length === 0 && removed.length === 0 && changed.length === 0) {
      console.error("  ~ formatting/metadata mismatch (regenerate with node scripts/update-spec-manifest.mjs)");
    }
    process.exit(1);
  }

  fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
  fs.writeFileSync(manifestPath, serialized, "utf8");
  console.log(
    `[spec-manifest] Wrote ${SPEC_MANIFEST_REL} (${Object.keys(generated.files).length} protected artifact(s), LF-normalized SHA-256).`
  );
}
