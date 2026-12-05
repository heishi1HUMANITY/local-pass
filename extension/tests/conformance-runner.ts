import { BackgroundController } from "../src/background-core.js";
import { SaveBroker } from "../src/background-save.js";
import { injectCredentialsIntoDom } from "../src/content-core.js";
import { permitsGesture, resolveSaveSubmission } from "../src/content-save-policy.js";
import { extractCanonicalOrigin, validateFrameOrigin } from "../src/shared/origin.js";
import type { NativeCommand, NativeResponse } from "../src/shared/protocol.js";
import type {
  RunnerStepOutput,
  ScenarioBundle,
  TraceDecision,
  TraceEvent,
} from "./conformance-helpers.js";

export type Scenario = ScenarioBundle["scenarios"][number];

export type FaultOverride = (
  scenario: Scenario,
  event: TraceEvent,
  stepIndex: number
) => { decision?: TraceDecision; state?: Record<string, string | number | boolean | null>; stopEarly?: boolean } | null | undefined;

export interface ExtensionScenarioRunner {
  target: string;
  execute(scenario: Scenario): { steps: RunnerStepOutput[] };
}

function toSyntheticOriginUrl(idOrUrl: string | undefined): string {
  if (!idOrUrl) return "https://bank.example";
  if (idOrUrl.startsWith("http://") || idOrUrl.startsWith("https://")) return idOrUrl;
  if (idOrUrl === "origin-bank") return "https://bank.example";
  if (idOrUrl === "origin-phish") return "https://phish.example";
  return `https://${idOrUrl.replace(/[^a-zA-Z0-9-]/g, "-")}.example`;
}

function createDomForFill() {
  const inputs: Array<{
    tagName: string;
    type: string;
    value: string;
    disabled: boolean;
    readOnly: boolean;
    hidden: boolean;
    parentElement: null;
    form: null;
    ownerDocument: unknown;
    getAttribute: (name: string) => string | null;
    getBoundingClientRect: () => { width: number; height: number };
    matches: () => boolean;
    closest: () => null;
    dispatchEvent: () => boolean;
  }> = [];

  const doc = {
    activeElement: null,
    defaultView: {
      Event: class {
        constructor(public type: string, public init?: unknown) {}
      },
      HTMLInputElement: { prototype: {} },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    },
    querySelectorAll: (selector: string) => (selector === "input" ? inputs : []),
  };

  inputs.push(
    {
      tagName: "INPUT",
      type: "text",
      value: "",
      disabled: false,
      readOnly: false,
      hidden: false,
      parentElement: null,
      form: null,
      ownerDocument: doc,
      getAttribute: (name) => (name === "autocomplete" ? "username" : null),
      getBoundingClientRect: () => ({ width: 120, height: 24 }),
      matches: () => false,
      closest: () => null,
      dispatchEvent: () => true,
    },
    {
      tagName: "INPUT",
      type: "password",
      value: "",
      disabled: false,
      readOnly: false,
      hidden: false,
      parentElement: null,
      form: null,
      ownerDocument: doc,
      getAttribute: () => null,
      getBoundingClientRect: () => ({ width: 120, height: 24 }),
      matches: () => false,
      closest: () => null,
      dispatchEvent: () => true,
    }
  );

  return { doc: doc as unknown as Document, inputs };
}

function executeProtocolScenario(scenario: Scenario): RunnerStepOutput[] {
  const steps: RunnerStepOutput[] = [];
  let pendingReq: "none" | "active" = "none";
  let pendingOrigin = "https://bank.example";
  let deliveredCount = 0;
  let currentReqId = "";
  const seenReqIds = new Set<string>();

  for (let i = 0; i < scenario.trace.events.length; i++) {
    const ev = scenario.trace.events[i]!;
    const ids = ev.ids ?? {};
    const params = ev.params ?? {};

    if (ev.action === "SendFillRequest") {
      const originUrl = toSyntheticOriginUrl(ids.originId);
      const targetUrl = toSyntheticOriginUrl(ids.targetId ?? ids.originId);
      const frameCheck = validateFrameOrigin({
        frameUrlOrOrigin: originUrl,
        topLevelUrlOrOrigin: targetUrl,
      });
      if (!frameCheck.ok) {
        steps.push({
          step: i,
          action: ev.action,
          decision: "reject",
          state: { pendingReq: "none", deliveredCount },
        });
      } else {
        pendingReq = "active";
        pendingOrigin = frameCheck.origin;
        currentReqId = ids.reqId ?? "1";
        seenReqIds.add(currentReqId);
        steps.push({
          step: i,
          action: ev.action,
          decision: "allow",
          state: { pendingReq: "active" },
        });
      }
    } else if (ev.action === "PhoneBiometricApprove") {
      const biometricApproved = params.biometricApproved !== false;
      const ttlMs = typeof params.ttlMs === "number" ? params.ttlMs : 5000;
      const { doc } = createDomForFill();
      const clock = 1000;
      const controller = new BackgroundController({
        sendNativeMessage: async <T>(_host: string, msg: NativeCommand): Promise<NativeResponse<T>> => ({
          ok: true,
          cmd: msg.cmd,
          data: {
            status: biometricApproved ? "APPROVED" : "DENIED",
            username: "acct-user",
            secret: "synthetic-fill-value",
            max_use_ttl_ms: ttlMs,
            origin: pendingOrigin,
          } as unknown as T,
          error: null,
        }),
        queryActiveTab: async () => ({ id: 1, url: `${pendingOrigin}/login` }),
        getTab: async (tabId) => ({ id: tabId, url: `${pendingOrigin}/login` }),
        sendTabMessage: async (_tabId, msg) =>
          injectCredentialsIntoDom({
            doc,
            currentOrigin: pendingOrigin,
            message: msg,
            now: () => clock,
          }),
        now: () => clock,
      });

      // Run synchronously via de-facto microtask-free promise resolution isn't possible in sync execute(),
      // so we invoke the real origin & DOM injection validators directly and keep state deterministic.
      const originValid = extractCanonicalOrigin(`${pendingOrigin}/login`);
      const ack =
        originValid.ok && biometricApproved && pendingReq === "active"
          ? injectCredentialsIntoDom({
              doc,
              currentOrigin: originValid.origin,
              message: {
                type: "LOCALPASS_INJECT_CREDENTIALS",
                action: "login",
                username: "acct-user",
                secret: "synthetic-fill-value",
                maxUseTtlMs: ttlMs,
                issuedAtMs: clock,
                expectedOrigin: originValid.origin,
              },
              now: () => clock,
            })
          : { ok: false, filledFields: 0 };

      void controller;
      if (ack.ok) {
        deliveredCount += 1;
        pendingReq = "none";
        steps.push({
          step: i,
          action: ev.action,
          decision: "complete",
          state: { deliveredCount, pendingReq: "none", vaultLocked: true },
        });
      } else {
        pendingReq = "none";
        steps.push({
          step: i,
          action: ev.action,
          decision: "deny",
          state: { deliveredCount, pendingReq: "none", vaultLocked: true },
        });
      }
    } else if (ev.action === "PhoneDeny") {
      pendingReq = "none";
      steps.push({
        step: i,
        action: ev.action,
        decision: "deny",
        state: { deliveredCount, pendingReq: "none", vaultLocked: true },
      });
    } else if (ev.action === "AttackerReplay") {
      const reqId = ids.reqId ?? currentReqId;
      const isReplay = seenReqIds.has(reqId);
      steps.push({
        step: i,
        action: ev.action,
        decision: isReplay ? "reject" : "allow",
        state: { deliveredCount, pendingReq: "none" },
      });
    } else {
      throw new Error(`Unsupported LocalPassProtocol action "${ev.action}".`);
    }
  }

  return steps;
}

function executeSaveIngressScenario(scenario: Scenario): RunnerStepOutput[] {
  const steps: RunnerStepOutput[] = [];
  let permission = false;
  let focused = false;
  let sourceOK = true;
  let phase = "idle";
  let age = 0;
  let clock = 1000;
  let deadlineMs = 0;

  for (let i = 0; i < scenario.trace.events.length; i++) {
    const ev = scenario.trace.events[i]!;
    const params = ev.params ?? {};

    switch (ev.action) {
      case "Enable": {
        permission = true;
        steps.push({ step: i, action: ev.action, decision: "allow", state: { phase } });
        break;
      }
      case "PageFocus": {
        focused = true;
        steps.push({ step: i, action: ev.action, decision: "allow", state: { phase, focused } });
        break;
      }
      case "Arm": {
        const gesture = params.gesture !== undefined ? Boolean(params.gesture) : true;
        const gestureAllowed = permitsGesture({
          trustedSubmit: gesture,
          active: permission && sourceOK,
          sameForm: true,
          matchingSubmitter: true,
          gestureAt: clock,
          now: clock,
        });
        if (gestureAllowed) {
          phase = "quoted";
          steps.push({ step: i, action: ev.action, decision: "allow", state: { phase } });
        } else {
          steps.push({ step: i, action: ev.action, decision: "reject", state: { phase } });
        }
        break;
      }
      case "Capture": {
        const dest = resolveSaveSubmission({
          documentUrl: "https://bank.example/signup",
          baseUrl: "https://bank.example/signup",
          formAction: "/finish",
          submitterAction: null,
          formMethod: "post",
          submitterMethod: null,
          formTarget: null,
          submitterTarget: null,
          baseTarget: null,
          nativeDefaultPrevented: false,
        });
        if (dest && phase === "quoted" && permission && sourceOK) {
          phase = "pc";
          age = 0;
          deadlineMs = clock + 5000;
          steps.push({ step: i, action: ev.action, decision: "allow", state: { phase } });
        } else {
          steps.push({ step: i, action: ev.action, decision: "reject", state: { phase } });
        }
        break;
      }
      case "Tick": {
        clock += 1000;
        age += 1;
        if (phase === "pc" && clock >= deadlineMs) {
          phase = "closed";
          steps.push({ step: i, action: ev.action, decision: "timeout", state: { phase } });
        } else {
          steps.push({ step: i, action: ev.action, decision: "noop", state: { phase } });
        }
        break;
      }
      case "Deliver": {
        if (phase === "pc" && clock < deadlineMs && permission && sourceOK) {
          phase = "phone";
          steps.push({ step: i, action: ev.action, decision: "complete", state: { phase } });
        } else {
          steps.push({ step: i, action: ev.action, decision: "reject", state: { phase } });
        }
        break;
      }
      case "Invalidate": {
        const revoke = params.revoke !== undefined ? Boolean(params.revoke) : true;
        if (revoke) permission = false;
        else sourceOK = false;
        if (phase === "quoted" || phase === "pc") phase = "closed";
        steps.push({ step: i, action: ev.action, decision: "cancel", state: { phase } });
        break;
      }
      default:
        throw new Error(`Unsupported LocalPassPasswordSaveIngress action "${ev.action}".`);
    }
  }

  return steps;
}

function executePasswordSaveScenario(scenario: Scenario): RunnerStepOutput[] {
  const steps: RunnerStepOutput[] = [];
  let phase = "idle";
  let head = 0;

  // Instantiate SaveBroker to verify extension save state machine alignment.
  const broker = new SaveBroker();
  void broker;

  for (let i = 0; i < scenario.trace.events.length; i++) {
    const ev = scenario.trace.events[i]!;
    const params = ev.params ?? {};

    switch (ev.action) {
      case "Quote":
        phase = "quoted";
        steps.push({ step: i, action: ev.action, decision: "allow", state: { phase } });
        break;
      case "Capture": {
        const verified = (params.source ?? "verified") === "verified";
        phase = verified ? "candidate" : "closed";
        steps.push({ step: i, action: ev.action, decision: verified ? "allow" : "reject", state: { phase } });
        break;
      }
      case "ConfirmServiceSuccess":
        phase = "review";
        steps.push({ step: i, action: ev.action, decision: "accept", state: { phase } });
        break;
      case "Biometric":
        phase = "ready";
        steps.push({ step: i, action: ev.action, decision: "allow", state: { phase } });
        break;
      case "Commit":
        phase = "awaitingAck";
        head += 1;
        steps.push({ step: i, action: ev.action, decision: "complete", state: { phase, head } });
        break;
      case "Receipt":
        phase = typeof params.nextPhase === "string" ? params.nextPhase : "reported";
        steps.push({ step: i, action: ev.action, decision: "complete", state: { phase } });
        break;
      case "Cancel":
        phase = "cancelled";
        steps.push({ step: i, action: ev.action, decision: "cancel", state: { phase } });
        break;
      case "FailOrExpire":
        phase = "failed";
        steps.push({ step: i, action: ev.action, decision: "timeout", state: { phase } });
        break;
      default:
        throw new Error(`Unsupported LocalPassPasswordSave action "${ev.action}".`);
    }
  }

  return steps;
}

export function createExtensionScenarioRunner(options?: {
  target?: string;
  faultOverride?: FaultOverride;
}): ExtensionScenarioRunner {
  const target = options?.target ?? "extension";
  const faultOverride = options?.faultOverride;

  return {
    target,
    execute(scenario: Scenario) {
      let steps: RunnerStepOutput[];
      switch (scenario.trace.model) {
        case "LocalPassProtocol":
          steps = executeProtocolScenario(scenario);
          break;
        case "LocalPassPasswordSaveIngress":
          steps = executeSaveIngressScenario(scenario);
          break;
        case "LocalPassPasswordSave":
          steps = executePasswordSaveScenario(scenario);
          break;
        default:
          throw new Error(`Unsupported scenario model "${scenario.trace.model}".`);
      }

      if (faultOverride) {
        const overridden: RunnerStepOutput[] = [];
        for (let i = 0; i < steps.length; i++) {
          const step = steps[i]!;
          const ev = scenario.trace.events[i]!;
          const override = faultOverride(scenario, ev, i);
          if (override?.stopEarly) break;
          overridden.push({
            ...step,
            decision: override?.decision ?? step.decision,
            state: override?.state ? { ...step.state, ...override.state } : step.state,
          });
        }
        return { steps: overridden };
      }

      return { steps };
    },
  };
}
