import * as esbuild from "esbuild";
import { cpSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.join(rootDir, "dist");
const distTestDir = path.join(rootDir, ".test-dist");
const isTestMode = process.argv.includes("--test");

async function buildExtension() {
  rmSync(distDir, { recursive: true, force: true });
  mkdirSync(distDir, { recursive: true });
  mkdirSync(path.join(distDir, "icons"), { recursive: true });

  await Promise.all([
    esbuild.build({
      entryPoints: [path.join(rootDir, "src", "background.ts")],
      outfile: path.join(distDir, "background.js"),
      bundle: true,
      format: "esm",
      platform: "browser",
      target: "chrome120",
      sourcemap: process.argv.includes("--dev") || process.argv.includes("--test"),
    }),
    esbuild.build({
      entryPoints: [path.join(rootDir, "src", "content.ts")],
      outfile: path.join(distDir, "content.js"),
      bundle: true,
      format: "iife",
      platform: "browser",
      target: "chrome120",
      sourcemap: process.argv.includes("--dev") || process.argv.includes("--test"),
    }),
    esbuild.build({
      entryPoints: [path.join(rootDir, "src", "popup", "popup.ts")],
      outfile: path.join(distDir, "popup.js"),
      bundle: true,
      format: "esm",
      platform: "browser",
      target: "chrome120",
      sourcemap: process.argv.includes("--dev") || process.argv.includes("--test"),
    }),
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

  await esbuild.build({
    entryPoints: entries,
    outdir: distTestDir,
    outExtension: { ".js": ".mjs" },
    bundle: true,
    format: "esm",
    platform: "node",
    target: "node22",
    sourcemap: "inline",
  });

  console.log(`Bundled ${entries.length} test suite(s) into`, distTestDir);
}

await buildExtension();
if (isTestMode) {
  await buildTests();
}
