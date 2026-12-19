#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  compareAscii,
  hashBufferNormalized,
  parseCfgSummary,
} from "./guardrails/formal.mjs";
import { DEFAULT_ROOT } from "./guardrails/shared.mjs";

export const ALLOW_SPEC_CHANGE_LABEL = "allow-spec-change";

function normalizeRelPath(raw) {
  return String(raw ?? "").trim().replace(/\\/g, "/").replace(/^\/+/, "");
}

export function isProtectedTcbPath(rawRel) {
  const rel = normalizeRelPath(rawRel);
  if (!rel) return false;
  return (
    rel === "formal/SPEC_MANIFEST.json" ||
    rel.startsWith("formal/") ||
    rel === "scripts/guardrails.mjs" ||
    rel === "scripts/guardrails.test.mjs" ||
    rel.startsWith("scripts/guardrails/") ||
    rel === "scripts/update-spec-manifest.mjs" ||
    rel === "scripts/check-spec-change-gate.mjs" ||
    rel === ".github/workflows/ci.yml"
  );
}

export function extractLabelNames(rawJson) {
  if (rawJson === undefined || rawJson === null) return new Set();
  const trimmed = String(rawJson).trim();
  if (!trimmed) return new Set();
  const parsed = JSON.parse(trimmed);
  if (!Array.isArray(parsed)) {
    throw new Error("PR labels JSON must be an array.");
  }
  const names = new Set();
  for (const item of parsed) {
    if (typeof item === "string" && item.trim()) {
      names.add(item.trim());
    } else if (item && typeof item === "object" && typeof item.name === "string" && item.name.trim()) {
      names.add(item.name.trim());
    }
  }
  return names;
}

export function computeCfgDelta(oldCfgText, newCfgText) {
  const oldSummary = oldCfgText !== null ? parseCfgSummary(oldCfgText) : null;
  const newSummary = newCfgText !== null ? parseCfgSummary(newCfgText) : null;

  const oldInvs = new Set(oldSummary?.invariants ?? []);
  const newInvs = new Set(newSummary?.invariants ?? []);
  const oldProps = new Set(oldSummary?.properties ?? []);
  const newProps = new Set(newSummary?.properties ?? []);
  const oldConsts = oldSummary?.constants ?? {};
  const newConsts = newSummary?.constants ?? {};

  const allConstKeys = [...new Set([...Object.keys(oldConsts), ...Object.keys(newConsts)])].sort(compareAscii);
  const constantsAdded = [];
  const constantsRemoved = [];
  const constantsModified = [];
  for (const key of allConstKeys) {
    const inOld = Object.prototype.hasOwnProperty.call(oldConsts, key);
    const inNew = Object.prototype.hasOwnProperty.call(newConsts, key);
    if (!inOld && inNew) {
      constantsAdded.push({ name: key, newValue: newConsts[key] });
    } else if (inOld && !inNew) {
      constantsRemoved.push({ name: key, oldValue: oldConsts[key] });
    } else if (oldConsts[key] !== newConsts[key]) {
      constantsModified.push({ name: key, oldValue: oldConsts[key], newValue: newConsts[key] });
    }
  }

  return {
    invariantsAdded: [...newInvs].filter((x) => !oldInvs.has(x)).sort(compareAscii),
    invariantsRemoved: [...oldInvs].filter((x) => !newInvs.has(x)).sort(compareAscii),
    propertiesAdded: [...newProps].filter((x) => !oldProps.has(x)).sort(compareAscii),
    propertiesRemoved: [...oldProps].filter((x) => !newProps.has(x)).sort(compareAscii),
    constantsAdded,
    constantsRemoved,
    constantsModified,
  };
}

function hasCfgDelta(delta) {
  return (
    delta.invariantsAdded.length > 0 ||
    delta.invariantsRemoved.length > 0 ||
    delta.propertiesAdded.length > 0 ||
    delta.propertiesRemoved.length > 0 ||
    delta.constantsAdded.length > 0 ||
    delta.constantsRemoved.length > 0 ||
    delta.constantsModified.length > 0
  );
}

function runGit(args, cwd) {
  return spawnSync("git", args, { cwd, encoding: "utf8" });
}

function readGitBlob(rev, relPath, cwd) {
  const res = spawnSync("git", ["show", `${rev}:${relPath}`], {
    cwd,
    encoding: null,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (res.status !== 0) return null;
  return res.stdout;
}

function parseNameStatusZ(stdout) {
  const tokens = stdout.split("\0");
  const entries = [];
  let i = 0;
  while (i < tokens.length) {
    const status = tokens[i++];
    if (!status) continue;
    const code = status[0];
    if (code === "R" || code === "C") {
      const oldPath = normalizeRelPath(tokens[i++]);
      const newPath = normalizeRelPath(tokens[i++]);
      entries.push({ status, code, oldPath, newPath });
    } else {
      const filePath = normalizeRelPath(tokens[i++]);
      entries.push({ status, code, oldPath: filePath, newPath: filePath });
    }
  }
  return entries;
}

function formatSummaryMarkdown({ approved, protectedChanges }) {
  const lines = [
    "## Two-Surface Spec & TCB Boundary Gate (`LP-FORMAL-001`)",
    "",
    approved
      ? `Status: **APPROVED** (PR carries label \`${ALLOW_SPEC_CHANGE_LABEL}\`).`
      : `Status: **BLOCKED** (missing required PR label \`${ALLOW_SPEC_CHANGE_LABEL}\`).`,
    "",
    `Protected specification / oracle / TCB file(s) changed: **${protectedChanges.length}**`,
    "",
    "| Status | File | `old_sha256` -> `new_sha256` (LF-normalized) |",
    "| :--- | :--- | :--- |",
  ];

  for (const ch of protectedChanges) {
    const pathCell = ch.oldPath !== ch.newPath ? `\`${ch.oldPath}\` -> \`${ch.newPath}\`` : `\`${ch.newPath}\``;
    lines.push(`| \`${ch.status}\` | ${pathCell} | \`${ch.oldSha}\` -> \`${ch.newSha}\` |`);
  }

  const cfgChanges = protectedChanges.filter((c) => c.cfgDelta && hasCfgDelta(c.cfgDelta));
  if (cfgChanges.length > 0) {
    lines.push("", "### TLC `.cfg` Invariant / Constant Deltas", "");
    for (const ch of cfgChanges) {
      const d = ch.cfgDelta;
      lines.push(`- **\`${ch.newPath}\`**`);
      for (const x of d.invariantsAdded) lines.push(`  - + INVARIANT \`${x}\``);
      for (const x of d.invariantsRemoved) lines.push(`  - - INVARIANT \`${x}\``);
      for (const x of d.propertiesAdded) lines.push(`  - + PROPERTY \`${x}\``);
      for (const x of d.propertiesRemoved) lines.push(`  - - PROPERTY \`${x}\``);
      for (const x of d.constantsAdded) lines.push(`  - + CONSTANT \`${x.name} = ${x.newValue}\``);
      for (const x of d.constantsRemoved) lines.push(`  - - CONSTANT \`${x.name} = ${x.oldValue}\``);
      for (const x of d.constantsModified) {
        lines.push(`  - ~ CONSTANT \`${x.name}\`: \`${x.oldValue}\` -> \`${x.newValue}\``);
      }
    }
  }

  lines.push("");
  return lines.join("\n");
}

function appendStepSummary(stepSummaryPath, markdown) {
  if (!stepSummaryPath) return;
  fs.mkdirSync(path.dirname(stepSummaryPath), { recursive: true });
  fs.appendFileSync(stepSummaryPath, `${markdown}\n`, "utf8");
}

export function evaluateSpecChangeGate({
  event = "pull_request",
  base = "",
  head = "",
  labels = new Set(),
  repoRoot = DEFAULT_ROOT,
  stepSummaryPath = null,
}) {
  if (event !== "pull_request") {
    return {
      ok: true,
      skipped: true,
      reason: `Event '${event}' is not pull_request; gate applies to PRs only.`,
      protectedChanges: [],
      summaryMarkdown: "",
    };
  }

  if (!base || !head) {
    return {
      ok: false,
      skipped: false,
      error: "Both --base and --head commit SHAs are required for pull_request evaluation (fail-closed).",
      protectedChanges: [],
      summaryMarkdown: "",
    };
  }

  const mergeBaseRes = runGit(["merge-base", base, head], repoRoot);
  if (mergeBaseRes.status !== 0) {
    return {
      ok: false,
      skipped: false,
      error: `Failed to resolve git merge-base for ${base} and ${head}: ${(mergeBaseRes.stderr || mergeBaseRes.stdout).trim()}`,
      protectedChanges: [],
      summaryMarkdown: "",
    };
  }
  const mergeBase = mergeBaseRes.stdout.trim();
  if (!mergeBase) {
    return {
      ok: false,
      skipped: false,
      error: `git merge-base returned empty SHA for ${base} and ${head}.`,
      protectedChanges: [],
      summaryMarkdown: "",
    };
  }

  const diffRes = runGit(["diff", "--name-status", "-z", mergeBase, head], repoRoot);
  if (diffRes.status !== 0) {
    return {
      ok: false,
      skipped: false,
      error: `Failed to run git diff --name-status -z ${mergeBase} ${head}: ${(diffRes.stderr || diffRes.stdout).trim()}`,
      protectedChanges: [],
      summaryMarkdown: "",
    };
  }

  const entries = parseNameStatusZ(diffRes.stdout);
  const protectedEntries = entries.filter(
    (entry) => isProtectedTcbPath(entry.oldPath) || isProtectedTcbPath(entry.newPath)
  );

  if (protectedEntries.length === 0) {
    return {
      ok: true,
      skipped: false,
      reason: "No protected formal specification, conformance oracle, or guardrail TCB files changed.",
      protectedChanges: [],
      summaryMarkdown: "",
    };
  }

  const protectedChanges = protectedEntries.map((entry) => {
    const oldBuf = entry.code === "A" ? null : readGitBlob(mergeBase, entry.oldPath, repoRoot);
    const newBuf = entry.code === "D" ? null : readGitBlob(head, entry.newPath, repoRoot);
    const oldSha = oldBuf !== null ? hashBufferNormalized(oldBuf) : "(added)";
    const newSha = newBuf !== null ? hashBufferNormalized(newBuf) : "(deleted)";
    const isCfg = /^formal\/[^/]+\.cfg$/.test(entry.oldPath) || /^formal\/[^/]+\.cfg$/.test(entry.newPath);
    const cfgDelta = isCfg
      ? computeCfgDelta(oldBuf !== null ? oldBuf.toString("utf8") : null, newBuf !== null ? newBuf.toString("utf8") : null)
      : null;
    return {
      status: entry.status,
      oldPath: entry.oldPath,
      newPath: entry.newPath,
      oldSha,
      newSha,
      cfgDelta,
    };
  });

  const approved = labels.has(ALLOW_SPEC_CHANGE_LABEL);
  const summaryMarkdown = formatSummaryMarkdown({ approved, protectedChanges });
  appendStepSummary(stepSummaryPath, summaryMarkdown);

  if (!approved) {
    return {
      ok: false,
      skipped: false,
      error:
        `Protected formal/TCB file(s) changed without required PR label '${ALLOW_SPEC_CHANGE_LABEL}': ` +
        protectedChanges.map((c) => (c.oldPath !== c.newPath ? `${c.oldPath} -> ${c.newPath}` : c.newPath)).join(", "),
      protectedChanges,
      summaryMarkdown,
    };
  }

  return {
    ok: true,
    skipped: false,
    reason: `Approved via PR label '${ALLOW_SPEC_CHANGE_LABEL}'.`,
    protectedChanges,
    summaryMarkdown,
  };
}

function parseCliArgs(argv) {
  const opts = {
    event: "pull_request",
    base: "",
    head: "",
    labelsEnv: null,
    labelsJson: null,
    stepSummary: process.env.GITHUB_STEP_SUMMARY || null,
    repoRoot: DEFAULT_ROOT,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "--event":
        opts.event = argv[++i] ?? "";
        break;
      case "--base":
        opts.base = argv[++i] ?? "";
        break;
      case "--head":
        opts.head = argv[++i] ?? "";
        break;
      case "--labels-env":
        opts.labelsEnv = argv[++i] ?? "";
        break;
      case "--labels-json":
        opts.labelsJson = argv[++i] ?? "";
        break;
      case "--step-summary":
        opts.stepSummary = argv[++i] || null;
        break;
      case "--repo-root":
        opts.repoRoot = path.resolve(argv[++i]);
        break;
      default:
        throw new Error(`Unknown CLI flag: ${arg}`);
    }
  }
  return opts;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  const entry = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32" ? entry.toLowerCase() === self.toLowerCase() : entry === self;
})();

if (isMain) {
  let opts;
  let labels;
  try {
    opts = parseCliArgs(process.argv.slice(2));
    const rawLabels =
      opts.labelsJson !== null
        ? opts.labelsJson
        : opts.labelsEnv
          ? process.env[opts.labelsEnv] ?? ""
          : "";
    labels = extractLabelNames(rawLabels);
  } catch (err) {
    console.error(`[spec-change-gate] FAIL — ${err.message}`);
    process.exit(1);
  }

  const result = evaluateSpecChangeGate({
    event: opts.event,
    base: opts.base,
    head: opts.head,
    labels,
    repoRoot: opts.repoRoot,
    stepSummaryPath: opts.stepSummary,
  });

  if (!result.ok) {
    console.error(`[spec-change-gate] FAIL — ${result.error}`);
    process.exit(1);
  }
  if (result.skipped) {
    console.log(`[spec-change-gate] SKIPPED — ${result.reason}`);
  } else {
    console.log(
      `[spec-change-gate] OK — ${result.reason} (${result.protectedChanges.length} protected file(s) changed)`
    );
  }
}
