#!/usr/bin/env node
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { resolveJavaPath, resolveTlcJarPath } from "./conformance/tlc-runner.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const FORMAL_DIR = __dirname;
export const DEFAULT_MANIFEST_PATH = path.join(FORMAL_DIR, "models.manifest.json");

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parseTlcVersion(outputText) {
  const m1 = /(TLC2\s+Version\s+[^\r\n|]+)/.exec(outputText);
  if (m1) return m1[1].trim();
  const m2 = /(Version\s+\d+\.\d+[^\r\n|]*)/.exec(outputText);
  if (m2) return `TLC ${m2[1].trim()}`;
  return null;
}

export function loadModelsManifest(manifestPath = DEFAULT_MANIFEST_PATH) {
  const raw = fs.readFileSync(manifestPath, "utf8");
  const parsed = JSON.parse(raw);
  if (!parsed || parsed.schemaVersion !== "1.0.0" || !Array.isArray(parsed.models) || parsed.models.length === 0) {
    throw new Error(`Invalid TLA+ models manifest at ${manifestPath}`);
  }
  return parsed;
}

export function expandManifestChecks(manifest, { mode = "all", modelFilter = null } = {}) {
  const checks = [];
  for (const entry of manifest.models) {
    if (modelFilter && entry.name !== modelFilter) continue;
    const deps = Array.isArray(entry.deps) ? entry.deps : [];
    const routes = Array.isArray(entry.routes) && entry.routes.length > 0 ? entry.routes : [null];

    if (mode === "all" || mode === "nominal") {
      for (const route of routes) {
        const label = route ? `${entry.name}[route=${route}]` : entry.name;
        checks.push({
          kind: "nominal",
          model: entry.name,
          deadlock: Boolean(entry.deadlock),
          deps,
          route,
          fault: null,
          witness: null,
          expect: "PASS",
          label,
        });
      }
    }

    if (mode === "all" || mode === "witnesses") {
      for (const w of entry.witnesses ?? []) {
        const route = w.route ?? null;
        const label = route
          ? `${entry.name}[route=${route},witness=${w.invariant}]`
          : `${entry.name}[witness=${w.invariant}]`;
        checks.push({
          kind: "witness",
          model: entry.name,
          deadlock: Boolean(entry.deadlock),
          deps,
          route,
          fault: null,
          witness: w.invariant,
          expect: w.invariant,
          label,
        });
      }
    }

    if (mode === "all" || mode === "faults") {
      for (const f of entry.faults ?? []) {
        const route = f.route ?? null;
        const label = route
          ? `${entry.name}[route=${route},fault=${f.fault}]`
          : `${entry.name}[fault=${f.fault}]`;
        checks.push({
          kind: "fault",
          model: entry.name,
          deadlock: Boolean(entry.deadlock),
          deps,
          route,
          fault: f.fault,
          witness: null,
          expect: f.expect,
          label,
        });
      }
    }
  }
  return checks;
}

export function buildCheckCfg(baseCfgText, check) {
  let cfg = baseCfgText;
  if (check.fault) {
    const faultRe = /(\bCONSTANT\s+Fault\s*=\s*)"none"/;
    if (!faultRe.test(cfg)) {
      throw new Error(`Config for ${check.model} does not contain CONSTANT Fault = "none" for fault "${check.fault}"`);
    }
    cfg = cfg.replace(faultRe, `$1"${check.fault}"`);
  }
  if (check.route) {
    const routeRe = /(\bCONSTANT\s+Route\s*=\s*)"[^"]*"/;
    if (!routeRe.test(cfg)) {
      throw new Error(`Config for ${check.model} does not contain CONSTANT Route = "..." for route "${check.route}"`);
    }
    cfg = cfg.replace(routeRe, `$1"${check.route}"`);
  }
  if (check.witness) {
    const invRe = /\bINVARIANTS\b/;
    if (!invRe.test(cfg)) {
      throw new Error(`Config for ${check.model} does not contain INVARIANTS for witness "${check.witness}"`);
    }
    cfg = cfg.replace(invRe, `INVARIANTS ${check.witness}`);
  }
  return cfg;
}

export function evaluateTlcOutcome(check, exitCode, outputText) {
  if (check.expect === "PASS") {
    return exitCode === 0 && /Model checking completed\.\s*No error has been found\./.test(outputText);
  }
  const violationRe = new RegExp(`(?:Invariant|Action property|property)\\s+${escapeRegex(check.expect)}\\s+is violated`);
  return (exitCode === 12 || exitCode === 13) && violationRe.test(outputText);
}

function runSingleCheck({ check, index, formalDir, workRoot, javaExe, tlcJar }) {
  return new Promise((resolve) => {
    const safeName = `${String(index).padStart(3, "0")}-${check.label.replace(/[^A-Za-z0-9._-]+/g, "_")}`;
    const checkDir = path.join(workRoot, safeName);
    const metaDir = path.join(checkDir, "meta");
    fs.mkdirSync(metaDir, { recursive: true });

    const modelTla = `${check.model}.tla`;
    const modelCfg = `${check.model}.cfg`;
    fs.copyFileSync(path.join(formalDir, modelTla), path.join(checkDir, modelTla));
    for (const dep of check.deps) {
      fs.copyFileSync(path.join(formalDir, dep), path.join(checkDir, dep));
    }

    const baseCfg = fs.readFileSync(path.join(formalDir, modelCfg), "utf8");
    const cfgText = buildCheckCfg(baseCfg, check);
    fs.writeFileSync(path.join(checkDir, "run.cfg"), cfgText, "utf8");

    const heap = check.kind === "nominal" ? "-Xmx512m" : "-Xmx384m";
    const args = [
      heap,
      "-XX:+UseParallelGC",
      "-XX:TieredStopAtLevel=1",
      `-Djava.io.tmpdir=${checkDir}`,
      "-cp",
      tlcJar,
      "tlc2.TLC",
      "-nowarning",
      "-workers",
      "1",
      "-metadir",
      metaDir,
    ];
    if (check.deadlock) {
      args.push("-deadlock");
    }
    args.push("-config", "run.cfg", modelTla);

    const startMs = Date.now();
    const proc = spawn(javaExe, args, {
      cwd: checkDir,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const chunks = [];
    proc.stdout.on("data", (d) => chunks.push(d));
    proc.stderr.on("data", (d) => chunks.push(d));

    proc.on("error", (err) => {
      resolve({
        ...check,
        ok: false,
        exitCode: -1,
        durationMs: Date.now() - startMs,
        tlcVersion: null,
        detail: err.message,
        output: err.message,
      });
    });

    proc.on("close", (code) => {
      const output = Buffer.concat(chunks).toString("utf8");
      const exitCode = code ?? -1;
      const ok = evaluateTlcOutcome(check, exitCode, output);
      const tlcVersion = parseTlcVersion(output);
      const detailLines = output
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => /states generated,|Error:|No error has been found/.test(l))
        .slice(0, 3);
      resolve({
        ...check,
        ok,
        exitCode,
        durationMs: Date.now() - startMs,
        tlcVersion,
        detail: detailLines.join(" | "),
        output,
      });
    });
  });
}

export async function runManifestChecks({
  manifestPath = DEFAULT_MANIFEST_PATH,
  formalDir = path.dirname(manifestPath),
  tlcJar = resolveTlcJarPath(),
  javaExe = resolveJavaPath(),
  mode = "all",
  modelFilter = null,
  workers = Number(process.env.LOCALPASS_TLC_WORKERS) || Math.min(8, Math.max(2, os.cpus().length)),
  verbose = false,
} = {}) {
  const manifest = loadModelsManifest(manifestPath);
  const checks = expandManifestChecks(manifest, { mode, modelFilter });
  if (checks.length === 0) {
    throw new Error(`No checks matched (mode=${mode}, model=${modelFilter ?? "*"})`);
  }

  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), "localpass-tla-manifest-"));
  const results = new Array(checks.length);
  let cursor = 0;

  try {
    const workerCount = Math.max(1, Math.min(workers, checks.length));
    const workerLoop = async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= checks.length) break;
        const res = await runSingleCheck({
          check: checks[idx],
          index: idx,
          formalDir,
          workRoot,
          javaExe,
          tlcJar,
        });
        results[idx] = res;
        if (verbose && !process.argv.includes("--json")) {
          const status = res.ok ? "OK" : "FAIL";
          console.log(`  [${status}] ${res.label} (${res.durationMs}ms) ${res.detail}`);
        }
      }
    };
    await Promise.all(Array.from({ length: workerCount }, () => workerLoop()));
  } finally {
    fs.rmSync(workRoot, { recursive: true, force: true });
  }

  const tlcVersion = results.find((r) => r.tlcVersion)?.tlcVersion ?? "version not reported";
  const countByKind = (kind) => {
    const subset = results.filter((r) => r.kind === kind);
    return {
      passed: subset.filter((r) => r.ok).length,
      total: subset.length,
    };
  };
  const failures = results.filter((r) => !r.ok);

  return {
    ok: failures.length === 0,
    modelCount: modelFilter ? 1 : manifest.models.length,
    tlcVersion,
    nominal: countByKind("nominal"),
    witnesses: countByKind("witness"),
    faults: countByKind("fault"),
    totalPassed: results.filter((r) => r.ok).length,
    totalChecks: results.length,
    failures: failures.map((f) => ({
      label: f.label,
      kind: f.kind,
      model: f.model,
      expect: f.expect,
      exitCode: f.exitCode,
      detail: f.detail,
      output: f.output,
    })),
  };
}

function parseCliArgs(argv) {
  const opts = {
    manifestPath: DEFAULT_MANIFEST_PATH,
    tlcJar: null,
    mode: "all",
    modelFilter: null,
    workers: null,
    json: false,
    verbose: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "--manifest":
        opts.manifestPath = path.resolve(argv[++i]);
        break;
      case "--tlc-jar":
        opts.tlcJar = path.resolve(argv[++i]);
        break;
      case "--mode":
        opts.mode = argv[++i];
        break;
      case "--model":
        opts.modelFilter = argv[++i];
        break;
      case "--workers":
        opts.workers = Number(argv[++i]);
        break;
      case "--json":
        opts.json = true;
        break;
      case "--verbose":
        opts.verbose = true;
        break;
      default:
        throw new Error(`Unknown flag: ${arg}`);
    }
  }
  if (!["all", "nominal", "witnesses", "faults"].includes(opts.mode)) {
    throw new Error(`Invalid --mode "${opts.mode}"; expected all, nominal, witnesses, or faults`);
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
  const opts = parseCliArgs(process.argv.slice(2));
  const summary = await runManifestChecks({
    manifestPath: opts.manifestPath,
    tlcJar: opts.tlcJar ?? resolveTlcJarPath(),
    mode: opts.mode,
    modelFilter: opts.modelFilter,
    workers: opts.workers ?? undefined,
    verbose: opts.verbose,
  });

  if (opts.json) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    for (const failure of summary.failures) {
      console.error(`[FAIL] ${failure.label} (expected=${failure.expect}, rc=${failure.exitCode})`);
      console.error(failure.output);
    }
    console.log(
      `[tla-manifest] ${summary.totalPassed}/${summary.totalChecks} checks passed ` +
        `(${summary.nominal.passed}/${summary.nominal.total} nominal across ${summary.modelCount} models, ` +
        `${summary.witnesses.passed}/${summary.witnesses.total} witnesses, ` +
        `${summary.faults.passed}/${summary.faults.total} Fault mutations; ${summary.tlcVersion})`
    );
  }
  process.exit(summary.ok ? 0 : 1);
}
