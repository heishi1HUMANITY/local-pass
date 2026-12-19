import assert from "node:assert/strict";
import test from "node:test";
import { loadScenarioBundle, loadScenarioRunnerModule } from "./conformance-helpers.js";
import { createExtensionScenarioRunner } from "./conformance-runner.js";

test("extension scenario runner passes all model-generated LocalPassProtocol scenarios", async () => {
  const { runScenarioBundle } = await loadScenarioRunnerModule();
  const bundle = loadScenarioBundle("LocalPassProtocol");
  const runner = createExtensionScenarioRunner();
  await runner.prepareBundle(bundle);
  const report = runScenarioBundle(bundle, runner);
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.equal(report.passed, bundle.scenarios.length);
});

test("extension scenario runner passes all model-generated LocalPassAutofill scenarios", async () => {
  const { runScenarioBundle } = await loadScenarioRunnerModule();
  const bundle = loadScenarioBundle("LocalPassAutofill");
  const runner = createExtensionScenarioRunner();
  await runner.prepareBundle(bundle);
  const report = runScenarioBundle(bundle, runner);
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.equal(report.passed, bundle.scenarios.length);
});

test("extension scenario runner passes all model-generated LocalPassPasswordSave scenarios", async () => {
  const { runScenarioBundle } = await loadScenarioRunnerModule();
  const bundle = loadScenarioBundle("LocalPassPasswordSave");
  const runner = createExtensionScenarioRunner();
  await runner.prepareBundle(bundle);
  const report = runScenarioBundle(bundle, runner);
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.equal(report.passed, bundle.scenarios.length);
});

test("extension scenario runner passes all model-generated LocalPassPasswordSaveIngress scenarios", async () => {
  const { runScenarioBundle } = await loadScenarioRunnerModule();
  const bundle = loadScenarioBundle("LocalPassPasswordSaveIngress");
  const runner = createExtensionScenarioRunner();
  await runner.prepareBundle(bundle);
  const report = runScenarioBundle(bundle, runner);
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.equal(report.passed, bundle.scenarios.length);
});

test("extension scenario runner produces exact first-divergence report on deliberate mismatches", async () => {
  const { runScenario } = await loadScenarioRunnerModule();
  const ingressBundle = loadScenarioBundle("LocalPassPasswordSaveIngress");
  const ttlScenario = ingressBundle.scenarios[0]!;

  // 1. Deliberate decision mismatch at step 8 (Deliver allowed after TTL expiry instead of rejected)
  const decisionMismatchRunner = createExtensionScenarioRunner({
    faultOverride: (_sc, _ev, idx) => (idx === 8 ? { decision: "allow" } : null),
  });
  await decisionMismatchRunner.prepareScenario(ttlScenario);
  const decisionReport = runScenario(ttlScenario, decisionMismatchRunner);
  assert.equal(decisionReport.ok, false);
  assert.equal(decisionReport.divergingStep, 8);
  assert.equal(decisionReport.expectedDecision, "reject");
  assert.equal(decisionReport.actualDecision, "allow");
  assert.match(decisionReport.summary, /diverged at step 8 \(Deliver\)/);

  // 2. Deliberate post-state mismatch at step 7 (Tick timeout leaves phase="pc" instead of "closed")
  const stateMismatchRunner = createExtensionScenarioRunner({
    faultOverride: (_sc, _ev, idx) => (idx === 7 ? { state: { phase: "pc" } } : null),
  });
  await stateMismatchRunner.prepareScenario(ttlScenario);
  const stateReport = runScenario(ttlScenario, stateMismatchRunner);
  assert.equal(stateReport.ok, false);
  assert.equal(stateReport.divergingStep, 7);
  assert.match(stateReport.summary, /post-state diverged at step 7 \(Tick\) on "phase"/);

  // 3. Deliberate early-stop mismatch at step 3
  const earlyStopRunner = createExtensionScenarioRunner({
    faultOverride: (_sc, _ev, idx) => (idx === 3 ? { stopEarly: true } : null),
  });
  await earlyStopRunner.prepareScenario(ttlScenario);
  const earlyReport = runScenario(ttlScenario, earlyStopRunner);
  assert.equal(earlyReport.ok, false);
  assert.equal(earlyReport.divergingStep, 3);
  assert.match(earlyReport.summary, /stopped early at step 3/);

  // 4. Deliberate live runtime transition mutation (save_candidate_result rejected -> accepted)
  const mutatedTransitionRunner = createExtensionScenarioRunner({
    transitionMutator: (ev) =>
      ev.kind === "save_candidate_result" && !ev.accepted
        ? { kind: "save_candidate_result", accepted: true, status: "PENDING" }
        : ev,
  });
  await mutatedTransitionRunner.prepareScenario(ttlScenario);
  const mutatedReport = runScenario(ttlScenario, mutatedTransitionRunner);
  assert.equal(mutatedReport.ok, false);
  assert.equal(mutatedReport.divergingStep, 8);
  assert.equal(mutatedReport.expectedDecision, "reject");
  assert.equal(mutatedReport.actualDecision, "complete");
  assert.match(mutatedReport.summary, /diverged at step 8 \(Deliver\)/);
});
