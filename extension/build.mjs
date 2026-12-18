import * as esbuild from "esbuild";
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.join(rootDir, "dist");
const distTestDir = path.join(rootDir, ".test-dist");
const wasmPkgDir = path.join(rootDir, ".wasm-pkg");
const wasmBinarySrc = path.join(wasmPkgDir, "localpass_wasm_bg.wasm");
const isTestMode = process.argv.includes("--test");

function assertBundleIsolation(bundleName, metafile, forbiddenPatterns) {
  const inputs = Object.keys(metafile?.inputs ?? {}).map((p) => p.replace(/\\/g, "/"));
  for (const input of inputs) {
    for (const { pattern, reason } of forbiddenPatterns) {
      if (pattern.test(input)) {
        throw new Error(
          `[LP-ARCH-002] Bundle '${bundleName}' transitively includes forbidden module '${input}': ${reason}`
        );
      }
    }
  }
}

async function buildExtension() {
  if (!existsSync(wasmBinarySrc)) {
    throw new Error(
      `Missing WASM package at ${wasmBinarySrc}. Run "node scripts/build-extension-wasm.mjs" first.`
    );
  }
  rmSync(distDir, { recursive: true, force: true });
  mkdirSync(distDir, { recursive: true });
  mkdirSync(path.join(distDir, "icons"), { recursive: true });
  mkdirSync(path.join(distDir, "wasm"), { recursive: true });

  const [bgRes, contentRes, popupRes] = await Promise.all([
    esbuild.build({
      entryPoints: [path.join(rootDir, "src", "background.ts")],
      outfile: path.join(distDir, "background.js"),
      bundle: true,
      metafile: true,
      format: "esm",
      platform: "browser",
      target: "chrome120",
      sourcemap: process.argv.includes("--dev") || process.argv.includes("--test"),
    }),
    esbuild.build({
      entryPoints: [path.join(rootDir, "src", "content.ts")],
      outfile: path.join(distDir, "content.js"),
      bundle: true,
      metafile: true,
      format: "iife",
      platform: "browser",
      target: "chrome120",
      sourcemap: process.argv.includes("--dev") || process.argv.includes("--test"),
    }),
    esbuild.build({
      entryPoints: [path.join(rootDir, "src", "popup", "popup.ts")],
      outfile: path.join(distDir, "popup.js"),
      bundle: true,
      metafile: true,
      format: "esm",
      platform: "browser",
      target: "chrome120",
      sourcemap: process.argv.includes("--dev") || process.argv.includes("--test"),
    }),
  ]);

  assertBundleIsolation("content.js", contentRes.metafile, [
    { pattern: /(?:^|\/)src\/background(?:[/.-]|$)/, reason: "content must not import background modules" },
    { pattern: /(?:^|\/)src\/popup(?:[/.-]|$)/, reason: "content must not import popup modules" },
    { pattern: /(?:^|\/)(?:\.wasm-pkg\/|src\/shared\/(?:wasm-|origin\.|password-generator\.))/, reason: "content must not import WASM or core origin/password-generator modules" },
  ]);
  assertBundleIsolation("background.js", bgRes.metafile, [
    { pattern: /(?:^|\/)src\/content(?:[/.-]|$)/, reason: "background must not import content modules" },
    { pattern: /(?:^|\/)src\/popup(?:[/.-]|$)/, reason: "background must not import popup modules" },
  ]);
  assertBundleIsolation("popup.js", popupRes.metafile, [
    { pattern: /(?:^|\/)src\/content(?:[/.-]|$)/, reason: "popup must not import content modules" },
    { pattern: /(?:^|\/)src\/background(?:[/.-]|$)/, reason: "popup must not import background modules" },
  ]);

  cpSync(
    path.join(rootDir, "manifest.json"),
    path.join(distDir, "manifest.json")
  );
  cpSync(
    path.join(rootDir, "src", "popup", "popup.html"),
    path.join(distDir, "popup.html")
  );
  cpSync(
    path.join(rootDir, "src", "popup", "popup.css"),
    path.join(distDir, "popup.css")
  );
  cpSync(path.join(rootDir, "icons"), path.join(distDir, "icons"), {
    recursive: true,
  });
  cpSync(
    wasmBinarySrc,
    path.join(distDir, "wasm", "localpass_wasm_bg.wasm")
  );

  console.log("Built extension into", distDir);
}

async function buildTests() {
  rmSync(distTestDir, { recursive: true, force: true });
  mkdirSync(distTestDir, { recursive: true });

  const testsDir = path.join(rootDir, "tests");
  const entries = readdirSync(testsDir)
    .filter((file) => file.endsWith(".test.ts"))
    .map((file) => path.join(testsDir, file));

  if (entries.length === 0) {
    throw new Error("No test files found in tests/");
  }

  const nodeWasmLoaderPlugin = {
    name: "localpass-node-wasm-loader",
    setup(build) {
      build.onResolve({ filter: /wasm-loader\.browser(?:\.(?:js|ts))?$/ }, () => ({
        path: path.join(rootDir, "src", "shared", "wasm-loader.node.ts"),
      }));
    },
  };

  await esbuild.build({
    entryPoints: entries,
    outdir: distTestDir,
    outExtension: { ".js": ".mjs" },
    bundle: true,
    format: "esm",
    platform: "node",
    target: "node22",
    sourcemap: "inline",
    plugins: [nodeWasmLoaderPlugin],
  });

  console.log(`Bundled ${entries.length} test suite(s) into`, distTestDir);
}

await buildExtension();
if (isTestMode) {
  await buildTests();
}
