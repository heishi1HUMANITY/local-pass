import { localPassAutofillAdapter, localPassOriginReplayAdapter } from "./localpass-autofill.mjs";
import {
  localPassAndroidAutofillAdapter,
  localPassPairingAdapter,
} from "./localpass-pairing-android.mjs";
import { localPassProtocolAdapter } from "./localpass-protocol.mjs";
import {
  localPassPasswordGenerationFlowAdapter,
  localPassPasswordGenerationSaveAdapter,
  localPassPasswordGenerationWriteAdapter,
} from "./localpass-password-generation.mjs";
import {
  localPassPasswordSaveAdapter,
  localPassPasswordSaveAdmissionAdapter,
  localPassPasswordSaveIngressAdapter,
  localPassSaveReceiptAdapter,
} from "./localpass-password-save.mjs";
import {
  localPassBackupAdapter,
  localPassBackupMergeAdapter,
  localPassTransportAdapter,
  localPassVaultAdapter,
} from "./localpass-vault-transport.mjs";

const ADAPTERS = new Map([
  [localPassProtocolAdapter.model, localPassProtocolAdapter],
  [localPassPasswordSaveAdapter.model, localPassPasswordSaveAdapter],
  [localPassPasswordSaveIngressAdapter.model, localPassPasswordSaveIngressAdapter],
  [localPassPasswordSaveAdmissionAdapter.model, localPassPasswordSaveAdmissionAdapter],
  [localPassSaveReceiptAdapter.model, localPassSaveReceiptAdapter],
  [localPassPasswordGenerationFlowAdapter.model, localPassPasswordGenerationFlowAdapter],
  [localPassPasswordGenerationWriteAdapter.model, localPassPasswordGenerationWriteAdapter],
  [localPassPasswordGenerationSaveAdapter.model, localPassPasswordGenerationSaveAdapter],
  [localPassAutofillAdapter.model, localPassAutofillAdapter],
  [localPassOriginReplayAdapter.model, localPassOriginReplayAdapter],
  [localPassPairingAdapter.model, localPassPairingAdapter],
  [localPassAndroidAutofillAdapter.model, localPassAndroidAutofillAdapter],
  [localPassVaultAdapter.model, localPassVaultAdapter],
  [localPassBackupAdapter.model, localPassBackupAdapter],
  [localPassBackupMergeAdapter.model, localPassBackupMergeAdapter],
  [localPassTransportAdapter.model, localPassTransportAdapter],
]);

export function getAdapter(modelName) {
  return ADAPTERS.get(modelName) ?? null;
}

export function registerAdapter(adapter) {
  if (!adapter || typeof adapter.model !== "string" || typeof adapter.buildTraceCheckSpec !== "function") {
    throw new Error("Invalid TLA+ model adapter.");
  }
  ADAPTERS.set(adapter.model, adapter);
}

export function listSupportedModels() {
  return Array.from(ADAPTERS.keys());
}
