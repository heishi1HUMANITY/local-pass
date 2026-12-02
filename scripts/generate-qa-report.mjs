#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const args = process.argv.slice(2);
function getArg(name, fallback) {
  const idx = args.indexOf(`--${name}`);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

const guardrailsStatus = getArg("guardrails", "UNKNOWN");
const fmtStatus = getArg("fmt", "UNKNOWN");
const clippyStatus = getArg("clippy", "UNKNOWN");
const rustTestsStatus = getArg("rust-tests", "UNKNOWN");
const rustSummary = getArg("rust-summary", "not recorded");
const extTypecheckStatus = getArg("ext-typecheck", "UNKNOWN");
const extBuildStatus = getArg("ext-build", "UNKNOWN");
const extTestStatus = getArg("ext-tests", "UNKNOWN");
const extSummary = getArg("ext-summary", "not recorded");
const durationSec = getArg("duration", "0");

const outDir = path.join(ROOT, "docs", "verification");
fs.mkdirSync(outDir, { recursive: true });
const outPath = path.join(outDir, "latest-report.md");

const nowIso = new Date().toISOString();
const overallOk = [
  guardrailsStatus,
  fmtStatus,
  clippyStatus,
  rustTestsStatus,
  extTypecheckStatus,
  extBuildStatus,
  extTestStatus,
].every((s) => s === "PASS");

const report = `# LocalPass Verification Report

- **Generated (UTC)**: \`${nowIso}\`
- **Overall Gate**: **${overallOk ? "PASS" : "FAIL"}** (${durationSec}s)
- **State Machine Artifact**: [docs/verification/state-chart.md](state-chart.md)
- **Formal TLA+ Spec**: [formal/LocalPassProtocol.tla](../../formal/LocalPassProtocol.tla)

## 1. Layer Summary (Inverted Pyramid)

| Layer | Check | Status | Details |
| :--- | :--- | :--- | :--- |
| **Layer 2 (Guardrails)** | \`node scripts/guardrails.mjs\` | **${guardrailsStatus}** | \`LP-ARCH-001/002\`, \`LP-SEC-001/002\`, \`LP-SLOP-001\`, \`LP-SPEC-001\` |
| **Layer 1/2 (Rust Format)** | \`cargo fmt --all -- --check\` | **${fmtStatus}** | Workspace formatting |
| **Layer 1/2 (Rust Clippy)** | \`cargo clippy --workspace --all-targets -- -D warnings\` | **${clippyStatus}** | \`unsafe_code = "deny"\`, correctness/suspicious/todo/dbg denied |
| **Layer 3 (Rust Tests)** | \`cargo test --workspace\` | **${rustTestsStatus}** | ${rustSummary} |
| **Layer 1 (TS Strict)** | \`npm.cmd run typecheck\` | **${extTypecheckStatus}** | \`strict\`, \`noUncheckedIndexedAccess\`, \`noUnusedLocals\`, \`noUnusedParameters\` |
| **Layer 1 (Ext Bundle)** | \`npm.cmd run build\` | **${extBuildStatus}** | Bundled MV3 extension in \`extension/dist/\` |
| **Layer 3 (Ext Tests)** | \`npm.cmd test\` | **${extTestStatus}** | ${extSummary} |

## 2. Feature Coverage Matrix

| Feature ID | Verified By |
| :--- | :--- |
| **FEAT-01** (QR Pairing & SAS) | \`localpass-protocol\` Noise_IK tests, \`e2e_security::test_1_pairing_and_noise_kk_e2e\`, \`LP-ARCH-002\`, \`LP-SPEC-001\` |
| **FEAT-02** (Biometric Autofill) | \`e2e_security::test_4_native_messaging_binary_e2e\`, \`property_invariants::prop_cbor_fill_messages_and_replay_guard\`, \`extension/tests/property.test.ts\`, \`state_machine_model\`, \`LP-SEC-001/002\` |
| **FEAT-03** (Anti-Phishing & Replay) | \`e2e_security::test_2_negative_security_cases\`, \`property_invariants::prop_origin_validator_never_panics_and_enforces_security\`, \`extension/tests/origin.test.ts\` |
| **FEAT-04** (Zero-Knowledge Vault) | \`localpass-vault\` unit tests, \`property_invariants::prop_vault_zero_knowledge_and_aad_integrity\`, \`LP-ARCH-001\`, \`LP-SEC-002\` |
| **FEAT-05** (Offline LPBK Backup) | \`e2e_security::test_3_offline_backup_and_restore_e2e\`, \`property_invariants::prop_recovery_key_roundtrip_and_single_char_typo_detection\`, \`prop_lpbk_backup_tamper_resistance\` |
| **FEAT-06** (Transport LAN/BLE) | \`localpass-protocol\` TCP/BLE tests, \`property_invariants::prop_ble_chunk_roundtrip_any_mtu\`, \`prop_ble_chunk_rejects_corrupted_seq_without_panic\` |
`;

fs.writeFileSync(outPath, report, "utf8");
console.log(`[qa-report] Wrote ${path.relative(ROOT, outPath)} (${overallOk ? "PASS" : "FAIL"})`);
