import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as wasm from "../../.wasm-pkg/localpass_wasm.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const candidates = [
  path.resolve(currentDir, "../dist/wasm/localpass_wasm_bg.wasm"),
  path.resolve(currentDir, "../.wasm-pkg/localpass_wasm_bg.wasm"),
  path.resolve(currentDir, "../../dist/wasm/localpass_wasm_bg.wasm"),
  path.resolve(currentDir, "../../.wasm-pkg/localpass_wasm_bg.wasm"),
];

const wasmFile = candidates.find((candidate) => existsSync(candidate));
if (!wasmFile) {
  throw new Error(
    `LocalPass WASM binary not found for Node tests. Checked: ${candidates.join(", ")}`
  );
}

wasm.initSync({ module: readFileSync(wasmFile) });

export function isWasmReady(): boolean {
  return true;
}

export function ensureWasmReady(): Promise<void> {
  return Promise.resolve();
}

export function getWasmBindings(): typeof wasm {
  return wasm;
}
