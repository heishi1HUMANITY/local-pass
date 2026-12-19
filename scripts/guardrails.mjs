#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_ROOT,
  extractCargoProductionDepSections,
  parseManifestActivities,
  stripRustComments,
} from "./guardrails/shared.mjs";
import {
  checkExtensionGuardrails,
  checkExtensionSenderAuth,
  checkRustCrateBoundaries,
} from "./guardrails/arch.mjs";
import { SENSITIVE_ACTIVITIES, checkAndroidInvariants } from "./guardrails/android.mjs";
import {
  checkAntiSlopRules,
  checkConformanceHygiene,
  checkCsprngAndTestRngGuardrails,
  checkInstallerGuardrails,
} from "./guardrails/security-slop.mjs";
import {
  checkDocAndModelIntegrity,
  checkEnglishOnlyDocs,
  checkSpecSync,
  checkSupplyChainGuardrails,
} from "./guardrails/spec-docs-ci.mjs";
import { checkFormalIntegrity } from "./guardrails/formal.mjs";

export {
  SENSITIVE_ACTIVITIES,
  checkAndroidInvariants,
  checkAntiSlopRules,
  checkConformanceHygiene,
  checkCsprngAndTestRngGuardrails,
  checkDocAndModelIntegrity,
  checkEnglishOnlyDocs,
  checkExtensionGuardrails,
  checkExtensionSenderAuth,
  checkFormalIntegrity,
  checkInstallerGuardrails,
  checkRustCrateBoundaries,
  checkSpecSync,
  checkSupplyChainGuardrails,
  extractCargoProductionDepSections,
  parseManifestActivities,
  stripRustComments,
};

export function runGuardrails(root = DEFAULT_ROOT) {
  const violations = [];
  checkRustCrateBoundaries(root, violations);
  checkExtensionGuardrails(root, violations);
  checkExtensionSenderAuth(root, violations);
  checkAndroidInvariants(root, violations);
  checkCsprngAndTestRngGuardrails(root, violations);
  checkAntiSlopRules(root, violations);
  checkSpecSync(root, violations);
  checkConformanceHygiene(root, violations);
  checkDocAndModelIntegrity(root, violations);
  checkFormalIntegrity(root, violations);
  checkEnglishOnlyDocs(root, violations);
  checkSupplyChainGuardrails(root, violations);
  checkInstallerGuardrails(root, violations);
  return violations;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  const entry = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32"
    ? entry.toLowerCase() === self.toLowerCase()
    : entry === self;
})();

if (isMain) {
  const violations = runGuardrails(DEFAULT_ROOT);
  if (violations.length > 0) {
    console.error(`\n[guardrails] FAILED with ${violations.length} violation(s):\n`);
    for (const v of violations) {
      console.error(`[${v.ruleId}] ${v.rel}:${v.line} — ${v.message}`);
      console.error(`  Remediation: ${v.remediation}\n`);
    }
    process.exit(1);
  }
  console.log(
    "[guardrails] OK — all architecture, security, anti-slop, spec-sync, and doc-integrity invariants passed."
  );
}
