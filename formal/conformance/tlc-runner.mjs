import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const FORMAL_DIR = path.resolve(__dirname, "..");

const DEFAULT_JAVA = process.env.USERPROFILE
  ? path.join(process.env.USERPROFILE, "tools", "jdk17", "bin", "java.exe")
  : null;
const DEFAULT_TLA_JAR = process.env.USERPROFILE
  ? path.join(process.env.USERPROFILE, "tools", "tla2tools-1.7.4.jar")
  : null;

function findExecutableOnPath(binaryName) {
  const pathEnv = process.env.PATH ?? "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, binaryName);
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

/**
 * Resolve Java executable path (JDK 17+ preferred).
 */
export function resolveJavaPath() {
  const javaBin = process.platform === "win32" ? "java.exe" : "java";
  if (process.env.JAVA_HOME) {
    const candidate = path.join(process.env.JAVA_HOME, "bin", javaBin);
    if (fs.existsSync(candidate)) return candidate;
  }
  const onPath = findExecutableOnPath(javaBin);
  if (onPath) return onPath;
  if (DEFAULT_JAVA && fs.existsSync(DEFAULT_JAVA)) return DEFAULT_JAVA;
  return "java";
}

/**
 * Resolve pinned tla2tools-1.7.4.jar path.
 */
export function resolveTlcJarPath() {
  if (process.env.TLA2TOOLS_JAR && fs.existsSync(process.env.TLA2TOOLS_JAR)) {
    return process.env.TLA2TOOLS_JAR;
  }
  const repoJar = path.resolve(FORMAL_DIR, "..", "tla2tools.jar");
  if (fs.existsSync(repoJar)) return repoJar;
  const repoPinnedJar = path.resolve(FORMAL_DIR, "..", "tla2tools-1.7.4.jar");
  if (fs.existsSync(repoPinnedJar)) return repoPinnedJar;
  if (DEFAULT_TLA_JAR && fs.existsSync(DEFAULT_TLA_JAR)) return DEFAULT_TLA_JAR;
  throw new Error(
    "Cannot locate tla2tools-1.7.4.jar. Set TLA2TOOLS_JAR or place tla2tools.jar in the repo root."
  );
}

/**
 * Parse TLC stdout/stderr into structured diagnostics.
 */
export function parseTlcOutput(stdout, stderr) {
  const combined = `${stdout}\n${stderr}`;
  const stats = {
    statesGenerated: null,
    distinctStates: null,
    depth: null,
  };

  const statesMatch = /(\d+)\s+states generated,\s+(\d+)\s+distinct states found/.exec(combined);
  if (statesMatch) {
    stats.statesGenerated = Number(statesMatch[1]);
    stats.distinctStates = Number(statesMatch[2]);
  }
  const depthMatch = /The depth of the complete state graph search is (\d+)/.exec(combined);
  if (depthMatch) {
    stats.depth = Number(depthMatch[1]);
  }

  const isDeadlock = /Error:\s*Deadlock reached\./.test(combined);
  const invMatch = /Error:\s*Invariant\s+(\S+)\s+is violated\./.exec(combined);
  const propMatch = /Error:\s*Temporal properties were violated\./.test(combined);
  const parseErr = /Fatal errors while parsing TLA\+ spec|Semantic errors:|Parsing or semantic analysis failed/.test(
    combined
  );
  const ok = /Model checking completed\.\s*No error has been found\./.test(combined);

  // Extract last traceIdx value from counterexample trace if present
  const traceIdxMatches = [...combined.matchAll(/\/\\\s*traceIdx\s*=\s*(\d+)|^traceIdx\s*=\s*(\d+)/gm)];
  let lastTraceIdx = null;
  if (traceIdxMatches.length > 0) {
    const last = traceIdxMatches[traceIdxMatches.length - 1];
    lastTraceIdx = Number(last[1] ?? last[2]);
  }

  // Extract error snippet
  const lines = combined.split(/\r?\n/);
  const errLineIdx = lines.findIndex((l) => /^Error:/.test(l.trim()));
  const diagnosticLines =
    errLineIdx >= 0
      ? lines.slice(errLineIdx, Math.min(lines.length, errLineIdx + 40)).join("\n")
      : combined.slice(-800);

  return {
    ok,
    isDeadlock,
    violatedInvariant: invMatch ? invMatch[1] : null,
    propertyViolated: propMatch,
    parseError: parseErr,
    lastTraceIdx,
    stats,
    diagnostic: diagnosticLines.trim(),
  };
}

/**
 * Run TLC on a TLA+ module + config in an isolated temporary directory.
 * @param {object} opts
 * @param {string} opts.moduleName
 * @param {string} opts.tlaContent
 * @param {string} opts.cfgContent
 * @param {string} [opts.formalDir]
 * @param {boolean} [opts.allowDeadlock]
 * @param {number} [opts.timeoutMs]
 */
export function runTlcModule({
  moduleName,
  tlaContent,
  cfgContent,
  formalDir = FORMAL_DIR,
  allowDeadlock = false,
  timeoutMs = 30000,
}) {
  const javaPath = resolveJavaPath();
  const jarPath = resolveTlcJarPath();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lp-tlc-"));
  const metaDir = path.join(tmpDir, "meta");
  fs.mkdirSync(metaDir, { recursive: true });

  const tlaPath = path.join(tmpDir, `${moduleName}.tla`);
  const cfgPath = path.join(tmpDir, `${moduleName}.cfg`);
  fs.writeFileSync(tlaPath, tlaContent, "utf8");
  fs.writeFileSync(cfgPath, cfgContent, "utf8");

  const args = [
    `-Djava.io.tmpdir=${tmpDir}`,
    `-DTLA-Library=${formalDir}`,
    "-cp",
    jarPath,
    "tlc2.TLC",
    "-nowarning",
    "-workers",
    "1",
    "-metadir",
    metaDir,
    ...(allowDeadlock ? ["-deadlock"] : []),
    "-config",
    cfgPath,
    tlaPath,
  ];

  const start = Date.now();
  try {
    const res = spawnSync(javaPath, args, {
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
    });
    const durationMs = Date.now() - start;
    if (res.error) {
      return {
        ok: false,
        exitCode: -1,
        durationMs,
        stdout: res.stdout ?? "",
        stderr: res.stderr ?? "",
        parsed: {
          ok: false,
          isDeadlock: false,
          violatedInvariant: null,
          propertyViolated: false,
          parseError: true,
          lastTraceIdx: null,
          stats: { statesGenerated: null, distinctStates: null, depth: null },
          diagnostic: `Failed to execute Java/TLC: ${res.error.message}`,
        },
      };
    }
    const parsed = parseTlcOutput(res.stdout ?? "", res.stderr ?? "");
    return {
      ok: parsed.ok && res.status === 0,
      exitCode: res.status ?? -1,
      durationMs,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
      parsed,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Run TLC on an existing formal/<Model>.tla/.cfg file (e.g., to dump or verify states).
 */
export function runExistingModel({
  modelName,
  formalDir = FORMAL_DIR,
  allowDeadlock = false,
  extraArgs = [],
  timeoutMs = 30000,
}) {
  const javaPath = resolveJavaPath();
  const jarPath = resolveTlcJarPath();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lp-tlc-model-"));
  const metaDir = path.join(tmpDir, "meta");
  fs.mkdirSync(metaDir, { recursive: true });

  const tlaPath = path.join(formalDir, `${modelName}.tla`);
  const cfgPath = path.join(formalDir, `${modelName}.cfg`);

  const args = [
    `-Djava.io.tmpdir=${tmpDir}`,
    `-DTLA-Library=${formalDir}`,
    "-cp",
    jarPath,
    "tlc2.TLC",
    "-nowarning",
    "-workers",
    "1",
    "-metadir",
    metaDir,
    ...(allowDeadlock ? ["-deadlock"] : []),
    "-config",
    cfgPath,
    ...extraArgs,
    tlaPath,
  ];

  const start = Date.now();
  try {
    const res = spawnSync(javaPath, args, {
      cwd: formalDir,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
    });
    const durationMs = Date.now() - start;
    const parsed = parseTlcOutput(res.stdout ?? "", res.stderr ?? "");
    return {
      ok: parsed.ok && res.status === 0,
      exitCode: res.status ?? -1,
      durationMs,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
      parsed,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
