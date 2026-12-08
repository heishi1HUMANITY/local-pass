#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const cargoBin = process.env.CARGO || "cargo";
const outDir = path.join(repoRoot, "extension", ".wasm-pkg");
const wasmPath = path.join(
  repoRoot,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "localpass_wasm.wasm"
);

function runCargo(args) {
  const res = spawnSync(cargoBin, args, {
    cwd: repoRoot,
    stdio: "inherit",
    shell: false,
  });
  if (res.error) {
    throw res.error;
  }
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

runCargo([
  "build",
  "--locked",
  "--release",
  "--target",
  "wasm32-unknown-unknown",
  "-p",
  "localpass-wasm",
]);

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

runCargo([
  "run",
  "--locked",
  "-p",
  "localpass-wasm",
  "--features",
  "bindgen-cli",
  "--bin",
  "localpass-wasm-bindgen",
  "--",
  "--out-dir",
  outDir,
  wasmPath,
]);

console.log("[build-extension-wasm] Generated WASM bindings in", outDir);
