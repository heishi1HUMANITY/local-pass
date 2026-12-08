import init, * as wasm from "../../.wasm-pkg/localpass_wasm.js";

let initPromise: Promise<void> | null = null;
let ready = false;

export function isWasmReady(): boolean {
  return ready;
}

export function ensureWasmReady(): Promise<void> {
  if (ready) {
    return Promise.resolve();
  }
  if (!initPromise) {
    initPromise = (async () => {
      try {
        const wasmUrl = chrome.runtime.getURL("wasm/localpass_wasm_bg.wasm");
        await init({ module_or_path: wasmUrl });
        ready = true;
      } catch (err) {
        initPromise = null;
        throw err;
      }
    })();
  }
  return initPromise;
}

export function getWasmBindings(): typeof wasm {
  if (!ready) {
    throw new Error("LocalPass WASM core is not initialized yet.");
  }
  return wasm;
}
