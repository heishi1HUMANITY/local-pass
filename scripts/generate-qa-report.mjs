#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const ALLOWED_PROFILES = new Set(["full", "no-android", "affected", "outer-loop"]);
const ALLOWED_STATUSES = new Set(["PASS", "FAIL", "PARTIAL", "NOT_RUN", "SKIPPED", "UNKNOWN"]);
const ALLOWED_VALUE_FLAGS = new Set([
  "--profile",
  "--guardrails",
  "--guardrails-summary",
  "--fmt",
  "--clippy",
  "--rust-tests",
  "--rust-summary",
  "--ext-typecheck",
  "--ext-build",
  "--ext-tests",
  "--ext-summary",
  "--android-tests",
  "--android-summary",
  "--tla-status",
  "--tla-summary",
  "--tla-model-count",
  "--tlc-version",
  "--conformance-status",
  "--conformance-summary",
  "--duration",
  "--out",
]);

function parseArgs(argv) {
  const map = new Map();
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (!ALLOWED_VALUE_FLAGS.has(flag)) {
      throw new Error(`Unknown or unsupported flag: ${flag}`);
    }
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      throw new Error(`Missing value for flag: ${flag}`);
    }
    map.set(flag.slice(2), next);
    i++;
  }
  return map;
}

function sanitizeCell(value) {
  return String(value).replace(/[\r\n]+/g, " ").replace(/\|/g, "/").trim();
}

function validateStatus(name, value) {
  if (!ALLOWED_STATUSES.has(value)) {
    throw new Error(`Invalid status "${value}" for --${name}; expected one of ${[...ALLOWED_STATUSES].join(", ")}`);
  }
  return value;
}

let parsedArgs;
try {
  parsedArgs = parseArgs(process.argv.slice(2));
} catch (err) {
  console.error(`[qa-report] ${err.message}`);
  process.exit(2);
}

const getOpt = (name, fallback) => (parsedArgs.has(name) ? parsedArgs.get(name) : fallback);

const profile = getOpt("profile", "full");
if (!ALLOWED_PROFILES.has(profile)) {
  console.error(
    `[qa-report] Invalid --profile "${profile}"; expected "full", "no-android", "affected", or "outer-loop"`
  );
  process.exit(2);
}

let guardrailsStatus;
let fmtStatus;
let clippyStatus;
let rustTestsStatus;
let extTypecheckStatus;
let extBuildStatus;
let extTestStatus;
let androidTestsStatus;
let tlaStatus;
let conformanceStatus;

try {
  guardrailsStatus = validateStatus("guardrails", getOpt("guardrails", "UNKNOWN"));
  fmtStatus = validateStatus("fmt", getOpt("fmt", "UNKNOWN"));
  clippyStatus = validateStatus("clippy", getOpt("clippy", "UNKNOWN"));
  rustTestsStatus = validateStatus("rust-tests", getOpt("rust-tests", "UNKNOWN"));
  extTypecheckStatus = validateStatus("ext-typecheck", getOpt("ext-typecheck", "UNKNOWN"));
  extBuildStatus = validateStatus("ext-build", getOpt("ext-build", "UNKNOWN"));
  extTestStatus = validateStatus("ext-tests", getOpt("ext-tests", "UNKNOWN"));
  androidTestsStatus = validateStatus("android-tests", getOpt("android-tests", "UNKNOWN"));
  tlaStatus = validateStatus("tla-status", getOpt("tla-status", "UNKNOWN"));
  conformanceStatus = validateStatus("conformance-status", getOpt("conformance-status", "UNKNOWN"));
} catch (err) {
  console.error(`[qa-report] ${err.message}`);
  process.exit(2);
}

const guardrailsSummary = sanitizeCell(
  getOpt(
    "guardrails-summary",
    "`LP-ARCH-001/002`, `LP-SEC-001/002/003/004/005`, `LP-SLOP-001`, `LP-SPEC-001`, `LP-DOC-001/002`, `LP-CI-001`"
  )
);
const rustSummary = sanitizeCell(getOpt("rust-summary", "not recorded"));
const extSummary = sanitizeCell(getOpt("ext-summary", "not recorded"));
const androidSummary = sanitizeCell(getOpt("android-summary", "not recorded"));
const tlaSummary = sanitizeCell(getOpt("tla-summary", "not recorded"));
const tlaModelCountRaw = getOpt("tla-model-count", "");
const tlaModelCount = sanitizeCell(tlaModelCountRaw);
const tlcVersion = sanitizeCell(getOpt("tlc-version", "version not reported"));
const conformanceSummary = sanitizeCell(getOpt("conformance-summary", "not recorded"));
const durationSec = sanitizeCell(getOpt("duration", "0"));

const outArg = getOpt("out", "");
const outPath = outArg ? path.resolve(outArg) : path.join(ROOT, "docs", "verification", "latest-report.md");
const outDir = path.dirname(outPath);

const nonAndroidStatuses = [
  guardrailsStatus,
  fmtStatus,
  clippyStatus,
  rustTestsStatus,
  extTypecheckStatus,
  extBuildStatus,
  extTestStatus,
  tlaStatus,
];

let overallGate = "FAIL";
if (profile === "full") {
  const allFullPass =
    nonAndroidStatuses.every((s) => s === "PASS") &&
    androidTestsStatus === "PASS" &&
    conformanceStatus === "PASS";
  overallGate = allFullPass ? "PASS" : "FAIL";
} else if (profile === "no-android") {
  const nonAndroidPass = nonAndroidStatuses.every((s) => s === "PASS");
  const androidExcluded = androidTestsStatus === "NOT_RUN" || androidTestsStatus === "SKIPPED";
  const conformanceScoped = conformanceStatus === "PARTIAL" || conformanceStatus === "PASS";
  overallGate =
    nonAndroidPass && androidExcluded && conformanceScoped
      ? "PARTIAL (scoped: no-android — NOT a full PASS)"
      : "FAIL";
} else if (profile === "affected") {
  const optionalStatuses = [
    fmtStatus,
    clippyStatus,
    rustTestsStatus,
    extTypecheckStatus,
    extBuildStatus,
    extTestStatus,
    androidTestsStatus,
    tlaStatus,
  ];
  const allowedAffectedLayer = new Set(["PASS", "SKIPPED"]);
  const allowedAffectedConformance = new Set(["PASS", "PARTIAL", "SKIPPED"]);
  const validAffected =
    guardrailsStatus === "PASS" &&
    optionalStatuses.every((s) => allowedAffectedLayer.has(s)) &&
    allowedAffectedConformance.has(conformanceStatus);
  overallGate = validAffected
    ? "SCOPED PASS (profile: affected — NOT a full PASS)"
    : "FAIL";
} else if (profile === "outer-loop") {
  const unexecutedStatuses = [
    fmtStatus,
    clippyStatus,
    extTypecheckStatus,
    extBuildStatus,
    extTestStatus,
    androidTestsStatus,
    tlaStatus,
    conformanceStatus,
  ];
  const allowedUnexecuted = new Set(["NOT_RUN", "SKIPPED"]);
  const validOuterLoop =
    guardrailsStatus === "PASS" &&
    rustTestsStatus === "PASS" &&
    unexecutedStatuses.every((s) => allowedUnexecuted.has(s));
  overallGate = validOuterLoop
    ? "SCOPED PASS (profile: outer-loop — NOT a full PASS)"
    : "FAIL";
}

const tlaCheckLabel = tlaModelCount
  ? `\`tlc2.TLC\` (${tlaModelCount} specs, ${tlcVersion})`
  : `\`tlc2.TLC\` (${tlcVersion})`;

const nowIso = new Date().toISOString();
const report = `# LocalPass Verification Report

- **Generated (UTC)**: \`${nowIso}\`
- **Profile**: \`${profile}\`
- **Overall Gate**: **${overallGate}** (${durationSec}s)
- **State Machine Artifact**: [docs/verification/state-chart.md](state-chart.md)
- **TLA+ Coverage Report**: [docs/verification/tla-coverage-report.md](tla-coverage-report.md)
- **Formal TLA+ Spec**: [formal/LocalPassProtocol.tla](../../formal/LocalPassProtocol.tla)

## 1. Layer Summary (Inverted Pyramid)

| Layer | Check | Status | Details |
| :--- | :--- | :--- | :--- |
| **Layer 2 (Guardrails)** | \`node scripts/guardrails.mjs\` | **${guardrailsStatus}** | ${guardrailsSummary} |
| **Layer 1/2 (Rust Format)** | \`cargo fmt --all -- --check\` | **${fmtStatus}** | Workspace formatting |
| **Layer 1/2 (Rust Clippy)** | \`cargo clippy --locked --workspace --all-targets -- -D warnings\` | **${clippyStatus}** | \`unsafe_code = "deny"\`, correctness/suspicious/todo/dbg denied |
| **Layer 3 (Rust Tests)** | \`cargo test --locked --workspace\` | **${rustTestsStatus}** | ${rustSummary} |
| **Layer 1 (TS Strict)** | \`npm.cmd run typecheck\` | **${extTypecheckStatus}** | \`strict\`, \`noUncheckedIndexedAccess\`, \`noUnusedLocals\`, \`noUnusedParameters\` |
| **Layer 1 (Ext Bundle)** | \`npm.cmd run build\` | **${extBuildStatus}** | Bundled MV3 extension in \`extension/dist/\` |
| **Layer 3 (Ext Tests)** | \`npm.cmd test\` | **${extTestStatus}** | ${extSummary} |
| **Layer 3 (Android Tests)** | \`gradlew.bat -p android testDebugUnitTest\` | **${androidTestsStatus}** | ${androidSummary} |
| **Formal TLA+ Model Checks** | ${tlaCheckLabel} | **${tlaStatus}** | ${tlaSummary} ([tla-coverage-report.md](tla-coverage-report.md)) |
| **Implementation Conformance** | Bidirectional TLA+ Conformance | **${conformanceStatus}** | ${conformanceSummary} |

## 2. Feature Coverage Matrix

| Feature ID | Verified By |
| :--- | :--- |
| **FEAT-01** (QR Pairing & SAS) | \`LocalPassPairing.tla\`, \`LocalPassProtocol.tla\`, \`localpass-core\` Noise_IK tests, \`e2e_security::test_1_pairing_and_noise_kk_e2e\`, \`tla_conformance::feat01_pairing_traces_conform\`, \`Feat0107ConformanceTest\`, \`LP-ARCH-002\`, \`LP-SPEC-001\` |
| **FEAT-02** (Biometric Autofill) | \`LocalPassProtocol.tla\`, \`LocalPassAutofill.tla\`, \`e2e_security::test_4_native_messaging_binary_e2e\`, \`property_invariants::prop_cbor_fill_messages_and_replay_guard\`, \`extension/tests/property.test.ts\`, \`conformance-autofill.test.ts\`, \`conformance-scenarios.test.ts\`, \`state_machine_model\`, \`Feat0203ConformanceTest\`, \`LP-SEC-001/002\` |
| **FEAT-03** (Anti-Phishing & Replay) | \`LocalPassOriginReplay.tla\`, \`LocalPassProtocol.tla\`, \`e2e_security::test_2_negative_security_cases\`, \`property_invariants::prop_origin_validator_never_panics_and_enforces_security\`, \`extension/tests/origin.test.ts\`, \`tla_conformance::pilot_feat03_origin_mismatch_and_replay_rejection\`, \`Feat0203ConformanceTest\` |
| **FEAT-04** (Zero-Knowledge Vault) | \`LocalPassVault.tla\`, \`LocalPassProtocol.tla\`, \`localpass-vault\` unit tests, \`property_invariants::prop_vault_zero_knowledge_and_aad_integrity\`, \`tla_conformance::feat04_05_06_vault_backup_transport_traces_conform\`, \`Feat040506ConformanceTest\`, \`LP-ARCH-001\`, \`LP-SEC-002\` |
| **FEAT-05** (Offline LPBK Backup) | \`LocalPassBackup.tla\`, \`e2e_security::test_3_offline_backup_and_restore_e2e\`, \`property_invariants::prop_recovery_key_roundtrip_and_single_char_typo_detection\`, \`prop_lpbk_backup_tamper_resistance\`, \`lpbk_backup_tests.rs\`, \`Feat040506ConformanceTest\` |
| **FEAT-06** (Transport LAN/BLE) | \`LocalPassTransport.tla\`, \`localpass-core\` / \`localpass-transport\` TCP/BLE tests, \`property_invariants::prop_ble_chunk_roundtrip_any_mtu\`, \`prop_ble_chunk_rejects_corrupted_seq_without_panic\`, \`tla_conformance::feat04_05_06_vault_backup_transport_traces_conform\`, \`Feat040506ConformanceTest\` |
| **FEAT-07** (Android App Autofill) | \`LocalPassAndroidAutofill.tla\`, \`NativeAppBindingTest\`, \`NativeFieldPolicyTest\`, \`SensitiveSurfaceCoordinatorTest\`, \`SensitiveWindowTest\`, \`Feat0107ConformanceTest\`, \`LP-SEC-002\` |
| **FEAT-08** (Password Save & Update) | \`LocalPassPasswordSave.tla\`, \`LocalPassPasswordSaveIngress.tla\`, \`LocalPassPasswordSaveAdmission.tla\`, \`crates/localpass-core/src/save.rs\`, \`crates/pc-helper/tests/integration_tests.rs\`, \`extension/tests/background-save.test.ts\`, \`extension/tests/content-save.test.ts\`, \`extension/tests/save-policy.test.ts\`, \`conformance-scenarios.test.ts\`, \`tla_conformance::feat08_password_save_cross_model_traces_conform\`, \`Feat08ConformanceTest\`, \`LP-SEC-001/002/003/004\`, \`LP-SPEC-001\` |
| **FEAT-09** (Password Generation) | \`LocalPassPasswordGenerationFlow.tla\`, \`LocalPassPasswordGenerationWrite.tla\`, \`LocalPassPasswordGenerationSave.tla\`, \`check_generation_models.py\`, \`password_generation_policy_check.py\`, \`extension/tests/password-generator.test.ts\`, \`extension/tests/background-generate.test.ts\`, \`extension/tests/content-generate.test.ts\`, \`PasswordGeneratorTest\`, \`GeneratedDraftControllerTest\`, \`PasswordHistoryTest\`, \`VaultWriterTest\`, \`LP-SEC-005\` |
`;

try {
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(outPath, report, "utf8");
} catch (err) {
  console.error(`[qa-report] Failed to write report to ${outPath}: ${err.message}`);
  process.exit(1);
}

console.log(`[qa-report] Wrote ${path.relative(ROOT, outPath)} (${overallGate})`);
