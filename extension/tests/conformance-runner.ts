import { mockDom } from "./dom-adapter.js";
import assert from "node:assert/strict";
import { BackgroundController, type TabInfo } from "../src/background-core.js";
import { SaveBroker } from "../src/background-save.js";
import { injectCredentialsIntoDom as nativeInjectCredentialsIntoDom } from "../src/content-core.js";

const injectCredentialsIntoDom: typeof nativeInjectCredentialsIntoDom = (params) => nativeInjectCredentialsIntoDom({ ...params, dom: mockDom(params.doc, params.ctx) });
import { permitsGesture, resolveSaveSubmission } from "../src/content-save-policy.js";
import type { InjectCredentialsAck, InjectCredentialsMessage, NativeCommand, NativeResponse } from "../src/shared/protocol.js";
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
  prepareScenario(scenario: Scenario): Promise<void>;
  prepareBundle(bundle: ScenarioBundle): Promise<void>;
  execute(scenario: Scenario): { steps: RunnerStepOutput[] };
}

function toSyntheticOriginUrl(idOrUrl: string | undefined): string {
  if (!idOrUrl) return "https://bank.example";
  if (idOrUrl.startsWith("http://") || idOrUrl.startsWith("https://")) return idOrUrl;
  if (idOrUrl === "origin-bank") return "https://bank.example";
  if (idOrUrl === "origin-phish") return "https://phish.example";
  if (idOrUrl === "origin-other") return "https://other.example";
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
    form: { elements: unknown[] } | null;
    ownerDocument: unknown;
    getAttribute: (name: string) => string | null;
    getBoundingClientRect: () => { width: number; height: number };
    matches: () => boolean;
    closest: () => null;
    dispatchEvent: () => boolean;
  }> = [];

  const sharedForm = { elements: inputs };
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
      form: sharedForm,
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
      form: sharedForm,
      ownerDocument: doc,
      getAttribute: () => null,
      getBoundingClientRect: () => ({ width: 120, height: 24 }),
      matches: () => false,
      closest: () => null,
      dispatchEvent: () => true,
    }
  );

  return { doc: doc as unknown as Document, inputs, EventCtor: doc.defaultView.Event as unknown as typeof Event };
}

class MockSignal<T extends (...args: never[]) => void> {
  listeners = new Set<T>();
  addListener(listener: T): void {
    this.listeners.add(listener);
  }
  removeListener(listener: T): void {
    this.listeners.delete(listener);
  }
  emit(...args: Parameters<T>): void {
    for (const listener of [...this.listeners]) listener(...args);
  }
}

class MockNativePort {
  onMessage = new MockSignal<(value: unknown) => void>();
  onDisconnect = new MockSignal<() => void>();
  commands: Record<string, unknown>[] = [];
  closed = false;

  constructor(private readonly getPhoneStatus: () => "PENDING" | "DONE" | "NOT_SAVED" | "UNKNOWN") {}

  postMessage(value: Record<string, unknown>): void {
    const command = structuredClone(value);
    this.commands.push(command);
    const data =
      command.cmd === "save_quote"
        ? { status: "READY", operation_id: "AAAAAAAAAAAAAAAAAAAAAA", ttl_ms: 10000 }
        : command.cmd === "save_password"
          ? { status: "PENDING", operation_id: "AAAAAAAAAAAAAAAAAAAAAA" }
          : command.cmd === "save_cancel"
            ? { status: "NOT_SAVED" }
            : { status: this.getPhoneStatus() };
    queueMicrotask(() => this.onMessage.emit({ ok: true, cmd: command.cmd, data }));
  }

  disconnect(): void {
    if (!this.closed) {
      this.closed = true;
      this.onDisconnect.emit();
    }
  }
}

function installMockChromeForSave(options: {
  originUrl?: string;
  getPermission: () => boolean;
  getFocused: () => boolean;
  getPhoneStatus: () => "PENDING" | "DONE" | "NOT_SAVED" | "UNKNOWN";
}) {
  const prevDescriptor = Object.getOwnPropertyDescriptor(globalThis, "chrome");
  const originUrl = options.originUrl ?? "https://bank.example/signup";
  const origin = new URL(originUrl).origin;
  const ports: MockNativePort[] = [];
  const tab = { id: 3, active: true, windowId: 8, url: originUrl };
  const frame = { documentId: "doc-1", url: originUrl };

  const api = {
    runtime: {
      id: "extension",
      getURL: (p: string) => `chrome-extension://extension/${p}`,
      sendMessage: async () => undefined,
      connectNative: () => {
        const port = new MockNativePort(options.getPhoneStatus);
        ports.push(port);
        return port;
      },
    },
    permissions: {
      contains: async () => options.getPermission(),
    },
    tabs: {
      query: async () => [tab],
      get: async () => tab,
      sendMessage: async () => ({ ok: true }),
    },
    webNavigation: {
      getFrame: async () => frame,
    },
    windows: {
      get: async () => ({ focused: options.getFocused() }),
    },
  };

  Object.defineProperty(globalThis, "chrome", { value: api, configurable: true });

  const popup = {
    id: "extension",
    url: "chrome-extension://extension/popup.html",
  } as chrome.runtime.MessageSender;

  const content = {
    id: "extension",
    tab,
    frameId: 0,
    documentId: "doc-1",
    origin,
    url: originUrl,
  } as chrome.runtime.MessageSender;

  const badContent = {
    id: "extension",
    tab,
    frameId: 0,
    documentId: "doc-unverified",
    origin: "https://other.example",
    url: "https://other.example/signup",
  } as chrome.runtime.MessageSender;

  const restore = () => {
    if (prevDescriptor) {
      Object.defineProperty(globalThis, "chrome", prevDescriptor);
    } else {
      delete (globalThis as Record<string, unknown>).chrome;
    }
  };

  return { ports, tab, frame, popup, content, badContent, restore };
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

async function executeProtocolScenario(scenario: Scenario): Promise<RunnerStepOutput[]> {
  const steps: RunnerStepOutput[] = [];
  let pendingReq: "none" | "active" = "none";
  let pendingOrigin = "https://bank.example";
  let pendingTopUrl = "https://bank.example/login";
  let deliveredCount = 0;
  let currentReqId = "";
  const seenReqIds = new Set<string>();
  const clock = 1000;
  const { doc, EventCtor } = createDomForFill();

  const pending: {
    nativeResolve: ((res: NativeResponse<unknown>) => void) | null;
  } = { nativeResolve: null };
  let inFlightFill: Promise<{ ok: boolean; errorCode?: string }> | null = null;
  let activeReqIdForNative = "";

  const controller = new BackgroundController({
    sendNativeMessage: async <T>(_host: string, msg: NativeCommand): Promise<NativeResponse<T>> => {
      if (msg.cmd === "status") {
        return { ok: true, cmd: "status", data: { allow_dev_localhost: false } as T, error: null };
      }
      if (seenReqIds.has(activeReqIdForNative)) {
        return {
          ok: true,
          cmd: "fill",
          data: { status: "EXPIRED" } as unknown as T,
          error: "Replay rejected",
        };
      }
      seenReqIds.add(activeReqIdForNative);
      return new Promise<NativeResponse<T>>((resolve) => {
        pending.nativeResolve = resolve as (res: NativeResponse<unknown>) => void;
      });
    },
    queryActiveTab: async () => ({ id: 1, url: pendingTopUrl }),
    getTab: async (tabId) => ({ id: tabId, url: pendingTopUrl }),
    sendTabMessage: async (_tabId, msg) =>
      injectCredentialsIntoDom({
        doc,
        currentOrigin: pendingOrigin,
        message: msg,
        now: () => clock,
        ctx: { EventCtor },
      }),
    now: () => clock,
    fillTimeoutMs: 5000,
  });

  for (let i = 0; i < scenario.trace.events.length; i++) {
    const ev = scenario.trace.events[i]!;
    const ids = ev.ids ?? {};
    const params = ev.params ?? {};

    if (ev.action === "SendFillRequest") {
      const originUrl = toSyntheticOriginUrl(ids.originId);
      const targetUrl = toSyntheticOriginUrl(ids.targetId ?? ids.originId);
      currentReqId = ids.reqId ?? "1";
      activeReqIdForNative = currentReqId;
      pendingOrigin = originUrl;
      pendingTopUrl = `${targetUrl}/login`;
      pending.nativeResolve = null;

      let immediateRes: { ok: boolean; errorCode?: string } | null = null;
      const fillPromise = controller.handleMessage(
        { type: "LOCALPASS_REQUEST_FILL", action: "login" },
        {
          isPopupContext: false,
          tab: { id: 1, url: `${targetUrl}/login` },
          frameId: 0,
          origin: originUrl,
          url: `${originUrl}/login`,
        }
      );
      fillPromise.then((r) => {
        immediateRes = r;
      });
      await flushMicrotasks();

      if (immediateRes !== null || pending.nativeResolve === null) {
        await fillPromise;
        pendingReq = "none";
        inFlightFill = null;
        steps.push({
          step: i,
          action: ev.action,
          decision: "reject",
          state: { pendingReq: "none", deliveredCount },
        });
      } else {
        pendingReq = "active";
        inFlightFill = fillPromise;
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
      let ok = false;
      if (pending.nativeResolve && inFlightFill && pendingReq === "active") {
        const resolveFn = pending.nativeResolve;
        pending.nativeResolve = null;
        resolveFn({
          ok: true,
          cmd: "fill",
          data: {
            status: biometricApproved ? "APPROVED" : "DENIED",
            username: "acct-user",
            secret: "synthetic-fill-value",
            max_use_ttl_ms: ttlMs,
            origin: pendingOrigin,
          },
          error: null,
        });
        const res = await inFlightFill;
        inFlightFill = null;
        ok = res.ok;
      }
      pendingReq = "none";
      if (ok) {
        deliveredCount += 1;
        steps.push({
          step: i,
          action: ev.action,
          decision: "complete",
          state: { deliveredCount, pendingReq: "none", vaultLocked: true },
        });
      } else {
        steps.push({
          step: i,
          action: ev.action,
          decision: "deny",
          state: { deliveredCount, pendingReq: "none", vaultLocked: true },
        });
      }
    } else if (ev.action === "PhoneDeny") {
      if (pending.nativeResolve && inFlightFill) {
        const resolveFn = pending.nativeResolve;
        pending.nativeResolve = null;
        resolveFn({
          ok: true,
          cmd: "fill",
          data: { status: "DENIED" },
          error: "Denied on phone",
        });
        await inFlightFill;
        inFlightFill = null;
      }
      pendingReq = "none";
      steps.push({
        step: i,
        action: ev.action,
        decision: "deny",
        state: { deliveredCount, pendingReq: "none", vaultLocked: true },
      });
    } else if (ev.action === "AttackerReplay") {
      activeReqIdForNative = ids.reqId ?? currentReqId;
      const replayRes = await controller.handleMessage(
        { type: "LOCALPASS_REQUEST_FILL", action: "login" },
        {
          isPopupContext: false,
          tab: { id: 1, url: pendingTopUrl },
          frameId: 0,
          origin: pendingOrigin,
          url: `${pendingOrigin}/login`,
        }
      );
      steps.push({
        step: i,
        action: ev.action,
        decision: replayRes.ok ? "allow" : "reject",
        state: { deliveredCount, pendingReq: "none" },
      });
    } else {
      throw new Error(`Unsupported LocalPassProtocol action "${ev.action}".`);
    }
  }

  return steps;
}

async function executeAutofillScenario(scenario: Scenario): Promise<RunnerStepOutput[]> {
  const steps: RunnerStepOutput[] = [];
  let clock = 1000;
  let phase = "idle";
  let activeReqId = 0;
  let deliveredCount = 0;
  let phonePendingStatus = "NONE";
  let hasPcResponse = false;
  let boundOrigin = "https://bank.example";
  let currentTabUrl: string | null = "https://bank.example/login";
  let currentFrameOrigin = "https://bank.example";
  const { doc, inputs, EventCtor } = createDomForFill();

  const pending: {
    nativeResolve: ((res: NativeResponse<unknown>) => void) | null;
    getTabResolve: ((tab: TabInfo | null) => void) | null;
  } = { nativeResolve: null, getTabResolve: null };
  let inFlightFill: Promise<{ ok: boolean; errorCode?: string }> | null = null;

  const controller = new BackgroundController({
    sendNativeMessage: async <T>(_host: string, msg: NativeCommand): Promise<NativeResponse<T>> => {
      if (msg.cmd === "status") {
        return { ok: true, cmd: "status", data: { allow_dev_localhost: false } as T, error: null };
      }
      return new Promise<NativeResponse<T>>((resolve) => {
        pending.nativeResolve = resolve as (res: NativeResponse<unknown>) => void;
      });
    },
    queryActiveTab: async () => (currentTabUrl === null ? null : { id: 101, url: currentTabUrl }),
    getTab: async (tabId) =>
      new Promise<TabInfo | null>((resolve) => {
        pending.getTabResolve = (tab) => resolve(tab ? { ...tab, id: tabId } : null);
      }),
    sendTabMessage: async (_tabId, msg: InjectCredentialsMessage): Promise<InjectCredentialsAck> =>
      injectCredentialsIntoDom({
        doc,
        currentOrigin: currentFrameOrigin,
        message: msg,
        now: () => clock,
        ctx: { EventCtor },
      }),
    now: () => clock,
    fillTimeoutMs: 5000,
  });

  for (let i = 0; i < scenario.trace.events.length; i++) {
    const ev = scenario.trace.events[i]!;
    const ids = ev.ids ?? {};
    const params = ev.params ?? {};

    switch (ev.action) {
      case "StartFillRequest": {
        const reqNum = Number.parseInt(ids.reqId ?? "1", 10) || 1;
        boundOrigin = toSyntheticOriginUrl(ids.originId);
        currentTabUrl = `${boundOrigin}/login`;
        currentFrameOrigin = boundOrigin;
        const kind = params.credentialKind === "totp" ? "totp" : "login";
        pending.nativeResolve = null;
        pending.getTabResolve = null;

        inFlightFill = controller.handleMessage(
          { type: "LOCALPASS_FILL_ACTIVE_TAB", action: kind },
          { isPopupContext: true }
        );
        await flushMicrotasks();

        if (pending.nativeResolve !== null) {
          phase = "requested";
          activeReqId = reqNum;
          phonePendingStatus = "PENDING";
          hasPcResponse = false;
          steps.push({
            step: i,
            action: ev.action,
            decision: "allow",
            state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
          });
        } else {
          await inFlightFill;
          inFlightFill = null;
          steps.push({
            step: i,
            action: ev.action,
            decision: "reject",
            state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
          });
        }
        break;
      }
      case "PhoneApprove": {
        phonePendingStatus = "APPROVED";
        steps.push({
          step: i,
          action: ev.action,
          decision: "accept",
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      case "ExpireRequest": {
        if (inFlightFill) {
          controller.expireActiveFillIfDue();
          await inFlightFill;
          inFlightFill = null;
        }
        assert.equal(controller.getActiveFillId(), 0);
        phase = "timedOut";
        activeReqId = 0;
        hasPcResponse = false;
        steps.push({
          step: i,
          action: ev.action,
          decision: "timeout",
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      case "CancelRequest": {
        if (inFlightFill) {
          pending.nativeResolve = null;
          controller.cancelActiveFill("Fill cancelled", "CANCELLED");
          await inFlightFill;
          inFlightFill = null;
        }
        assert.equal(controller.getActiveFillId(), 0);
        phase = "cancelled";
        activeReqId = 0;
        hasPcResponse = false;
        steps.push({
          step: i,
          action: ev.action,
          decision: "cancel",
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      case "ReceivePhoneResponse": {
        if (activeReqId !== 0 && phonePendingStatus === "APPROVED" && pending.nativeResolve && inFlightFill) {
          const resolveFn = pending.nativeResolve;
          pending.nativeResolve = null;
          resolveFn({
            ok: true,
            cmd: "fill",
            data: {
              status: "APPROVED",
              username: "acct-user",
              secret: "synthetic-fill-value",
              max_use_ttl_ms: 4000,
              origin: boundOrigin,
            },
            error: null,
          });
          await flushMicrotasks();
          phase = "received";
          hasPcResponse = true;
          steps.push({
            step: i,
            action: ev.action,
            decision: "allow",
            state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
          });
        } else {
          if (pending.nativeResolve) {
            const resolveFn = pending.nativeResolve;
            pending.nativeResolve = null;
            const lateData: Record<string, unknown> = {
              status: "APPROVED",
              username: "acct-user",
              secret: "synthetic-late-value",
              max_use_ttl_ms: 4000,
              origin: boundOrigin,
            };
            resolveFn({
              ok: true,
              cmd: "fill",
              data: lateData,
              error: null,
            });
            await flushMicrotasks();
            assert.equal(lateData.secret, "");
          }
          hasPcResponse = false;
          steps.push({
            step: i,
            action: ev.action,
            decision: "reject",
            state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
          });
        }
        break;
      }
      case "ChangeTab": {
        currentTabUrl = null;
        steps.push({
          step: i,
          action: ev.action,
          decision: "abort",
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      case "ChangeOrigin": {
        const nextOrigin = toSyntheticOriginUrl(ids.originId ?? "origin-other");
        currentTabUrl = `${nextOrigin}/login`;
        steps.push({
          step: i,
          action: ev.action,
          decision: "abort",
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      case "ChangeFrame": {
        currentFrameOrigin = "https://other.example";
        steps.push({
          step: i,
          action: ev.action,
          decision: "abort",
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      case "ChangeField": {
        for (const input of inputs) input.disabled = true;
        steps.push({
          step: i,
          action: ev.action,
          decision: "abort",
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      case "Tick": {
        clock += 3000;
        steps.push({
          step: i,
          action: ev.action,
          decision: "noop",
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      case "DeliverCredential": {
        let ok = false;
        if (pending.getTabResolve && inFlightFill) {
          const resolveTab = pending.getTabResolve;
          pending.getTabResolve = null;
          resolveTab(currentTabUrl === null ? null : { id: 101, url: currentTabUrl });
          const res = await inFlightFill;
          inFlightFill = null;
          ok = res.ok;
        }
        hasPcResponse = false;
        activeReqId = 0;
        if (ok) {
          deliveredCount += 1;
          phase = "delivered";
          steps.push({
            step: i,
            action: ev.action,
            decision: "complete",
            state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
          });
        } else {
          phase = "discarded";
          steps.push({
            step: i,
            action: ev.action,
            decision: "reject",
            state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
          });
        }
        break;
      }
      case "DiscardCredential": {
        let errorCode: string | undefined;
        if (pending.getTabResolve && inFlightFill) {
          const resolveTab = pending.getTabResolve;
          pending.getTabResolve = null;
          resolveTab(currentTabUrl === null ? null : { id: 101, url: currentTabUrl });
          const res = await inFlightFill;
          inFlightFill = null;
          errorCode = res.errorCode;
        }
        hasPcResponse = false;
        activeReqId = 0;
        phase = "discarded";
        const decision: TraceDecision = errorCode === "EXPIRED" ? "timeout" : "abort";
        steps.push({
          step: i,
          action: ev.action,
          decision,
          state: { phase, activeReqId, phonePendingStatus, hasPcResponse, deliveredCount },
        });
        break;
      }
      default:
        throw new Error(`Unsupported LocalPassAutofill action "${ev.action}".`);
    }
  }

  return steps;
}

async function executeSaveIngressScenario(scenario: Scenario): Promise<RunnerStepOutput[]> {
  const steps: RunnerStepOutput[] = [];
  let permission = false;
  let focused = true;
  let sourceOK = true;
  let phase = "idle";
  let clock = 1_700_000_000_000;
  let deadlineMs = 0;
  let operationId = "AAAAAAAAAAAAAAAAAAAAAA";

  const realNow = Date.now;
  Date.now = () => clock;
  const env = installMockChromeForSave({
    getPermission: () => permission,
    getFocused: () => focused,
    getPhoneStatus: () => "PENDING",
  });
  const broker = new SaveBroker();

  try {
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
            const prepared = (await broker.handle(
              { type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" },
              env.popup
            )) as { ok: boolean; data?: { operationId?: string } };
            if (prepared.ok) {
              operationId = prepared.data?.operationId ?? operationId;
              phase = "quoted";
              steps.push({ step: i, action: ev.action, decision: "allow", state: { phase } });
            } else {
              steps.push({ step: i, action: ev.action, decision: "reject", state: { phase } });
            }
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
            deadlineMs = clock + 5000;
            steps.push({ step: i, action: ev.action, decision: "allow", state: { phase } });
          } else {
            steps.push({ step: i, action: ev.action, decision: "reject", state: { phase } });
          }
          break;
        }
        case "Tick": {
          clock += 1000;
          if (phase === "pc" && clock >= deadlineMs) {
            phase = "closed";
            steps.push({ step: i, action: ev.action, decision: "timeout", state: { phase } });
          } else {
            steps.push({ step: i, action: ev.action, decision: "noop", state: { phase } });
          }
          break;
        }
        case "Deliver": {
          const candidate = {
            type: "LOCALPASS_SAVE_CANDIDATE" as const,
            operationId,
            username: "acct-user",
            password: "synthetic-save-value",
            destination: "https://bank.example/finish",
            deadlineMs,
          };
          const res = (await broker.handle(
            candidate,
            sourceOK ? env.content : env.badContent
          )) as { ok: boolean };
          if (res.ok && phase === "pc") {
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
          await broker.invalidate(true);
          if (phase === "quoted" || phase === "pc") phase = "closed";
          steps.push({ step: i, action: ev.action, decision: "cancel", state: { phase } });
          break;
        }
        default:
          throw new Error(`Unsupported LocalPassPasswordSaveIngress action "${ev.action}".`);
      }
    }
  } finally {
    await broker.invalidate(false);
    env.restore();
    Date.now = realNow;
  }

  return steps;
}

async function executePasswordSaveScenario(scenario: Scenario): Promise<RunnerStepOutput[]> {
  const steps: RunnerStepOutput[] = [];
  let phase = "idle";
  let head = 0;
  let phoneStatus: "PENDING" | "DONE" | "NOT_SAVED" | "UNKNOWN" = "PENDING";
  let operationId = "AAAAAAAAAAAAAAAAAAAAAA";

  const env = installMockChromeForSave({
    getPermission: () => true,
    getFocused: () => true,
    getPhoneStatus: () => phoneStatus,
  });
  const broker = new SaveBroker();

  try {
    for (let i = 0; i < scenario.trace.events.length; i++) {
      const ev = scenario.trace.events[i]!;
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};

      switch (ev.action) {
        case "Quote": {
          const prepared = (await broker.handle(
            { type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "replace", account: "primary" },
            env.popup
          )) as { ok: boolean; data?: { operationId?: string } };
          if (prepared.ok) {
            operationId = prepared.data?.operationId ?? operationId;
            phase = "quoted";
            steps.push({ step: i, action: ev.action, decision: "allow", state: { phase } });
          } else {
            steps.push({ step: i, action: ev.action, decision: "reject", state: { phase } });
          }
          break;
        }
        case "Capture": {
          const verified = (params.source ?? "verified") === "verified";
          const account = ids.accountId ?? "primary";
          const res = (await broker.handle(
            {
              type: "LOCALPASS_SAVE_CANDIDATE",
              operationId,
              username: account,
              password: "synthetic-save-value",
              destination: "https://bank.example/finish",
              deadlineMs: Date.now() + 5000,
            },
            verified ? env.content : env.badContent
          )) as { ok: boolean };
          phase = res.ok ? "candidate" : "closed";
          steps.push({ step: i, action: ev.action, decision: res.ok ? "allow" : "reject", state: { phase } });
          break;
        }
        case "ConfirmServiceSuccess": {
          const statusRes = (await broker.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup)) as {
            ok: boolean;
            data?: { status?: string };
          };
          phase = statusRes.ok && statusRes.data?.status === "PENDING" ? "review" : "closed";
          steps.push({
            step: i,
            action: ev.action,
            decision: phase === "review" ? "accept" : "reject",
            state: { phase },
          });
          break;
        }
        case "Biometric": {
          const biometricApproved = params.biometricApproved !== false;
          phase = biometricApproved ? "ready" : "failed";
          steps.push({
            step: i,
            action: ev.action,
            decision: biometricApproved ? "allow" : "reject",
            state: { phase },
          });
          break;
        }
        case "UseCachedKey": {
          steps.push({
            step: i,
            action: ev.action,
            decision: "reject",
            state: { phase, head },
          });
          break;
        }
        case "Commit": {
          phoneStatus = "DONE";
          head += 1;
          phase = "awaitingAck";
          steps.push({ step: i, action: ev.action, decision: "complete", state: { phase, head } });
          break;
        }
        case "Receipt": {
          const receiptRes = (await broker.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup)) as {
            ok: boolean;
            data?: { status?: string };
          };
          if (receiptRes.ok && receiptRes.data?.status === "DONE") {
            await broker.handle({ type: "LOCALPASS_SAVE_DISMISS" }, env.popup);
          }
          phase = typeof params.nextPhase === "string" ? params.nextPhase : "reported";
          steps.push({ step: i, action: ev.action, decision: "complete", state: { phase } });
          break;
        }
        case "Cancel": {
          const isOwner = params.isOwner !== false;
          if (isOwner) {
            phoneStatus = "NOT_SAVED";
            await broker.handle({ type: "LOCALPASS_SAVE_CANCEL" }, env.popup);
            phase = "cancelled";
            steps.push({ step: i, action: ev.action, decision: "cancel", state: { phase } });
          } else {
            steps.push({ step: i, action: ev.action, decision: "reject", state: { phase } });
          }
          break;
        }
        case "FailOrExpire": {
          phoneStatus = "NOT_SAVED";
          await broker.invalidate(true);
          phase = "failed";
          steps.push({ step: i, action: ev.action, decision: "timeout", state: { phase } });
          break;
        }
        default:
          throw new Error(`Unsupported LocalPassPasswordSave action "${ev.action}".`);
      }
    }
  } finally {
    await broker.invalidate(false);
    env.restore();
  }

  return steps;
}

async function executeScenarioAsync(scenario: Scenario): Promise<RunnerStepOutput[]> {
  switch (scenario.trace.model) {
    case "LocalPassProtocol":
      return executeProtocolScenario(scenario);
    case "LocalPassAutofill":
      return executeAutofillScenario(scenario);
    case "LocalPassPasswordSaveIngress":
      return executeSaveIngressScenario(scenario);
    case "LocalPassPasswordSave":
      return executePasswordSaveScenario(scenario);
    default:
      throw new Error(`Unsupported scenario model "${scenario.trace.model}".`);
  }
}

export function createExtensionScenarioRunner(options?: {
  target?: string;
  faultOverride?: FaultOverride;
}): ExtensionScenarioRunner {
  const target = options?.target ?? "extension";
  const faultOverride = options?.faultOverride;
  const preparedSteps = new Map<string, RunnerStepOutput[]>();

  return {
    target,
    async prepareScenario(scenario: Scenario) {
      const steps = await executeScenarioAsync(scenario);
      preparedSteps.set(scenario.scenarioId, steps);
    },
    async prepareBundle(bundle: ScenarioBundle) {
      for (const scenario of bundle.scenarios) {
        const steps = await executeScenarioAsync(scenario);
        preparedSteps.set(scenario.scenarioId, steps);
      }
    },
    execute(scenario: Scenario) {
      const steps = preparedSteps.get(scenario.scenarioId);
      if (!steps) {
        throw new Error(
          `Scenario "${scenario.scenarioId}" was not prepared. Call await runner.prepareBundle(bundle) or prepareScenario(scenario) first.`
        );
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
