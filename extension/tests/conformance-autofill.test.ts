import { mockDom } from "./dom-adapter.js";
import assert from "node:assert/strict";
import test from "node:test";
import { BackgroundController, type TabInfo } from "../src/background-core.js";
import { SaveBroker } from "../src/background-save.js";
import {
  injectCredentialsIntoDom as nativeInjectCredentialsIntoDom,
  preparePopupFillTarget,
  resolveContentInjectOptions,
  type PendingContentFillState,
} from "../src/content-core.js";
import { extractCanonicalOrigin } from "../src/shared/origin.js";
import { createDefaultPasswordPolicy } from "../src/shared/password-generator.js";
import type {
  InjectCredentialsMessage,
  NativeCommand,
  NativeResponse,
  PrepareFillTargetAck,
  PrepareFillTargetMessage,
  ReleaseFillTargetMessage,
} from "../src/shared/protocol.js";
import {
  type CanonicalTrace,
  runTraceChecker,
} from "./conformance-helpers.js";
import {
  ExtensionTraceCollector,
  assertTransitionsClean,
  projectAutofillTrace,
  projectOriginReplayTrace,
  projectSaveIngressTrace,
} from "./conformance-observer.js";

const injectCredentialsIntoDom: typeof nativeInjectCredentialsIntoDom = (params) =>
  nativeInjectCredentialsIntoDom({ ...params, dom: mockDom(params.doc, params.ctx) });

class MockDomInput {
  readonly tagName = "INPUT";
  type: string;
  value = "";
  disabled = false;
  readOnly = false;
  hidden = false;
  isConnected = true;
  parentElement = null;
  form: { elements: MockDomInput[] } | null = null;
  ownerDocument: MockDomDocument;
  private attrs: Record<string, string>;

  constructor(doc: MockDomDocument, type: string, attrs: Record<string, string> = {}) {
    this.ownerDocument = doc;
    this.type = type;
    this.attrs = attrs;
  }

  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null;
  }

  getBoundingClientRect() {
    return { width: 120, height: 24 };
  }

  matches(): boolean {
    return false;
  }

  closest(): null {
    return null;
  }

  dispatchEvent(): boolean {
    return true;
  }
}

class MockDomDocument {
  activeElement: unknown = null;
  defaultView = {
    Event: class {
      constructor(public type: string, public init?: unknown) {}
    },
    HTMLInputElement: { prototype: {} },
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
  };
  private inputs: MockDomInput[] = [];
  private sharedForm = { elements: this.inputs };

  addInput(type: string, attrs: Record<string, string> = {}): MockDomInput {
    const input = new MockDomInput(this, type, attrs);
    input.form = this.sharedForm;
    this.inputs.push(input);
    return input;
  }

  replaceInput(oldInput: MockDomInput, newInput: MockDomInput): void {
    oldInput.isConnected = false;
    const idx = this.inputs.indexOf(oldInput);
    if (idx >= 0) {
      this.inputs[idx] = newInput;
    } else {
      this.inputs.push(newInput);
    }
    newInput.form = this.sharedForm;
    newInput.isConnected = true;
  }

  removeInput(target: MockDomInput): void {
    target.isConnected = false;
    const idx = this.inputs.indexOf(target);
    if (idx >= 0) {
      this.inputs.splice(idx, 1);
    }
  }

  querySelectorAll(selector: string): MockDomInput[] {
    return selector === "input" ? this.inputs : [];
  }
}

function createAutofillHarness(opts: {
  initialUrl?: string;
  getTabUrl?: () => string | null;
  nativeDecision?: "APPROVED" | "DENIED" | "EXPIRED" | "CANCELLED";
  nativeTtlMs?: number;
  allowDevLocalhost?: boolean;
  prepareFillTarget?: (
    msg: PrepareFillTargetMessage
  ) => PrepareFillTargetAck | Promise<PrepareFillTargetAck | undefined>;
  releaseFillTarget?: (msg: ReleaseFillTargetMessage) => void | Promise<void>;
  onInject?: (msg: InjectCredentialsMessage) => { ok: boolean; filledFields: number; error?: string };
  now?: () => number;
  collector?: ExtensionTraceCollector;
  deferNativeFill?: (resolve: (res: NativeResponse<unknown>) => void) => void;
  fillTimeoutMs?: number;
}) {
  const initialUrl = opts.initialUrl ?? "https://bank.example/login";
  let allowDevLocalhost = opts.allowDevLocalhost ?? false;
  let tokenSeq = 1;
  const delivered: InjectCredentialsMessage[] = [];
  const releasedTokens: ReleaseFillTargetMessage[] = [];
  const collector = opts.collector ?? new ExtensionTraceCollector();

  const controller = new BackgroundController({
    sendNativeMessage: async <T>(_host: string, msg: NativeCommand): Promise<NativeResponse<T>> => {
      if (msg.cmd === "status") {
        return { ok: true, cmd: "status", data: { allow_dev_localhost: allowDevLocalhost } as T, error: null };
      }
      if (msg.cmd === "set_preferences") {
        allowDevLocalhost = msg.allow_dev_localhost;
        return { ok: true, cmd: "set_preferences", data: { allow_dev_localhost: allowDevLocalhost } as T, error: null };
      }
      if (opts.deferNativeFill) {
        return new Promise<NativeResponse<T>>((resolve) => {
          opts.deferNativeFill!(resolve as (res: NativeResponse<unknown>) => void);
        });
      }
      const status = opts.nativeDecision ?? "APPROVED";
      if (status !== "APPROVED") {
        return {
          ok: true,
          cmd: "fill",
          data: { status } as unknown as T,
          error: `Fill ${status.toLowerCase()}`,
        };
      }
      const isTotp = msg.cmd === "fill" && msg.action === "totp";
      return {
        ok: true,
        cmd: "fill",
        data: {
          status: "APPROVED",
          username: isTotp ? "" : "acct-user",
          secret: isTotp ? "123456" : "synthetic-fill-value",
          max_use_ttl_ms: opts.nativeTtlMs ?? 4000,
          origin: msg.cmd === "fill" ? msg.origin : "https://bank.example",
        } as unknown as T,
        error: null,
      };
    },
    queryActiveTab: async (): Promise<TabInfo | null> => ({ id: 101, url: initialUrl }),
    getTab: async (tabId: number): Promise<TabInfo | null> => {
      const nextUrl = opts.getTabUrl ? opts.getTabUrl() : initialUrl;
      return nextUrl === null ? null : { id: tabId, url: nextUrl };
    },
    prepareFillTarget: async (_tabId, msg) => {
      if (opts.prepareFillTarget) {
        return await opts.prepareFillTarget(msg);
      }
      return { ok: true, requestToken: `cf-tok-${tokenSeq++}` };
    },
    releaseFillTarget: async (_tabId, msg) => {
      releasedTokens.push(msg);
      if (opts.releaseFillTarget) {
        await opts.releaseFillTarget(msg);
      }
    },
    sendTabMessage: async (_tabId, msg) => {
      delivered.push({ ...msg });
      if (opts.onInject) return opts.onInject(msg);
      return { ok: true, filledFields: msg.action === "totp" ? 1 : 2 };
    },
    now: opts.now ?? (() => 1000),
    fillTimeoutMs: opts.fillTimeoutMs,
    onTransition: collector.observer,
  });

  return { controller, delivered, releasedTokens, collector };
}

function assertTraceValidates(trace: CanonicalTrace): void {
  assert.ok(trace.events.length > 0, `${trace.traceId} produced empty trace events`);
  const result = runTraceChecker(trace);
  assert.equal(result.ok, true, `${trace.traceId} failed TLC check: ${result.summary}\n${result.tlcDiagnostic ?? ""}`);
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

test("FEAT-02 pilot: approval and DOM injection emits valid LocalPassAutofill trace", async () => {
  let clock = 1000;
  const doc = new MockDomDocument();
  const userInput = doc.addInput("text", { autocomplete: "username" });
  const passInput = doc.addInput("password");
  const collector = new ExtensionTraceCollector();

  let pendingFill: PendingContentFillState | null = null;
  const { controller, delivered } = createAutofillHarness({
    now: () => clock,
    collector,
    prepareFillTarget: (msg) => {
      const prepared = preparePopupFillTarget({
        doc: doc as unknown as Document,
        currentOrigin: "https://bank.example",
        expectedOrigin: msg.expectedOrigin,
        action: msg.action,
        dom: mockDom(doc as unknown as Document),
      });
      assert.equal(prepared.ok, true);
      if (!prepared.ok) return prepared;
      pendingFill = {
        token: "cf-approval-tok",
        action: msg.action,
        input: prepared.input,
        initialActiveElement: prepared.initialActiveElement,
        invalidated: false,
      };
      return { ok: true, requestToken: "cf-approval-tok" };
    },
    onInject: (msg) => {
      clock += 500;
      const injectOpts = resolveContentInjectOptions({
        requestToken: msg.requestToken,
        action: msg.action,
        pendingFill,
      });
      return injectCredentialsIntoDom({
        doc: doc as unknown as Document,
        currentOrigin: "https://bank.example",
        message: msg,
        preferredTargetInput: injectOpts.preferredTargetInput,
        initialActiveElement: injectOpts.initialActiveElement,
        strictTargetBinding: injectOpts.strictTargetBinding,
        now: () => clock,
        ctx: { EventCtor: doc.defaultView.Event as unknown as typeof Event },
        onTransition: collector.observer,
      });
    },
  });

  const res = await controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(res.ok, true);
  assert.equal(delivered.length, 1);
  assert.equal(userInput.value, "acct-user");
  assert.equal(passInput.value, "synthetic-fill-value");

  const transitions = collector.take();
  assert.ok(transitions.some((e) => e.kind === "bg_fill_started"));
  assert.ok(transitions.some((e) => e.kind === "bg_fill_response_received" && e.accepted));
  assert.ok(transitions.some((e) => e.kind === "content_inject_delivered"));
  assert.ok(transitions.some((e) => e.kind === "bg_fill_delivered"));
  await assertTransitionsClean(transitions, ["synthetic-fill-value", "acct-user"]);

  assertTraceValidates(projectAutofillTrace("ext-autofill-approval-01", transitions));
});

test("FEAT-02 pilot: timeout, cancellation, target changes, and TTL expiry emit valid LocalPassAutofill traces", async () => {
  // 1. Timeout + late response discarded
  let timeoutClock = 1000;
  const timeoutDeferred: { resolve: ((res: NativeResponse<unknown>) => void) | null } = { resolve: null };
  const timeoutCollector = new ExtensionTraceCollector();
  const timeoutHarness = createAutofillHarness({
    now: () => timeoutClock,
    fillTimeoutMs: 5000,
    collector: timeoutCollector,
    deferNativeFill: (resolve) => {
      timeoutDeferred.resolve = resolve;
    },
  });
  const timeoutPromise = timeoutHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  await flushMicrotasks();
  assert.ok(timeoutDeferred.resolve !== null);
  timeoutClock += 6000;
  assert.equal(timeoutHarness.controller.expireActiveFillIfDue(), true);
  const timeoutRes = await timeoutPromise;
  assert.equal(timeoutRes.ok, false);
  assert.equal(timeoutHarness.delivered.length, 0);
  const lateData: Record<string, unknown> = {
    status: "APPROVED",
    username: "acct-user",
    secret: "synthetic-late-value",
    max_use_ttl_ms: 4000,
    origin: "https://bank.example",
  };
  timeoutDeferred.resolve({ ok: true, cmd: "fill", data: lateData, error: null });
  await flushMicrotasks();
  assert.equal(lateData.secret, "");

  const timeoutTransitions = timeoutCollector.take();
  assert.ok(timeoutTransitions.some((e) => e.kind === "bg_fill_cancelled" && e.errorCode === "EXPIRED"));
  assert.ok(timeoutTransitions.some((e) => e.kind === "bg_fill_late_response_discarded"));
  await assertTransitionsClean(timeoutTransitions, ["synthetic-late-value", "acct-user"]);
  assertTraceValidates(projectAutofillTrace("ext-autofill-timeout-01", timeoutTransitions));

  // 2. Cancellation
  const cancelDeferred: { resolve: ((res: NativeResponse<unknown>) => void) | null } = { resolve: null };
  const cancelCollector = new ExtensionTraceCollector();
  const cancelHarness = createAutofillHarness({
    collector: cancelCollector,
    deferNativeFill: (resolve) => {
      cancelDeferred.resolve = resolve;
    },
  });
  const cancelPromise = cancelHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  await flushMicrotasks();
  assert.ok(cancelDeferred.resolve !== null);
  cancelHarness.controller.cancelActiveFill("Fill cancelled", "CANCELLED");
  const cancelRes = await cancelPromise;
  assert.equal(cancelRes.ok, false);
  assert.equal(cancelHarness.delivered.length, 0);
  const cancelTransitions = cancelCollector.take();
  assert.ok(cancelTransitions.some((e) => e.kind === "bg_fill_cancelled" && e.errorCode === "CANCELLED"));
  await assertTransitionsClean(cancelTransitions);
  assertTraceValidates(projectAutofillTrace("ext-autofill-cancel-01", cancelTransitions));

  // 3. Tab closed/switched before delivery
  const tabCollector = new ExtensionTraceCollector();
  const tabSwitchHarness = createAutofillHarness({
    collector: tabCollector,
    getTabUrl: () => null,
  });
  const tabSwitchRes = await tabSwitchHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(tabSwitchRes.ok, false);
  assert.equal(tabSwitchRes.errorCode, "TAB_CLOSED");
  const tabTransitions = tabCollector.take();
  assert.ok(tabTransitions.some((e) => e.kind === "bg_fill_target_aborted" && e.reason === "tab"));
  await assertTransitionsClean(tabTransitions, ["synthetic-fill-value"]);
  assertTraceValidates(projectAutofillTrace("ext-autofill-tab-change-01", tabTransitions));

  // 4. Origin changed before delivery
  const originCollector = new ExtensionTraceCollector();
  const originChangeHarness = createAutofillHarness({
    collector: originCollector,
    getTabUrl: () => "https://other.example/login",
  });
  const originChangeRes = await originChangeHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(originChangeRes.ok, false);
  assert.equal(originChangeRes.errorCode, "ORIGIN_MISMATCH");
  const originTransitions = originCollector.take();
  assert.ok(originTransitions.some((e) => e.kind === "bg_fill_target_aborted" && e.reason === "origin"));
  await assertTransitionsClean(originTransitions, ["synthetic-fill-value"]);
  assertTraceValidates(projectAutofillTrace("ext-autofill-origin-change-01", originTransitions));

  // 5. Frame change before delivery (DOM origin mismatch inside BackgroundController -> content-core)
  const docFrame = new MockDomDocument();
  docFrame.addInput("password");
  const frameCollector = new ExtensionTraceCollector();
  const frameHarness = createAutofillHarness({
    collector: frameCollector,
    onInject: (msg) =>
      injectCredentialsIntoDom({
        doc: docFrame as unknown as Document,
        currentOrigin: "https://other.example",
        message: msg,
        now: () => 1100,
        onTransition: frameCollector.observer,
      }),
  });
  const frameRes = await frameHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(frameRes.ok, false);
  const frameTransitions = frameCollector.take();
  assert.ok(frameTransitions.some((e) => e.kind === "content_inject_rejected" && e.reason === "frame"));
  assert.ok(frameTransitions.some((e) => e.kind === "bg_fill_inject_failed"));
  await assertTransitionsClean(frameTransitions, ["synthetic-fill-value"]);
  assertTraceValidates(projectAutofillTrace("ext-autofill-frame-change-01", frameTransitions));

  // 6. Field change before delivery (popup-bound password field disabled during approval)
  const docField = new MockDomDocument();
  const fieldInput = docField.addInput("password");
  const fieldCollector = new ExtensionTraceCollector();
  let boundFieldPending: PendingContentFillState | null = null;
  const fieldHarness = createAutofillHarness({
    collector: fieldCollector,
    prepareFillTarget: (msg) => {
      const prepared = preparePopupFillTarget({
        doc: docField as unknown as Document,
        currentOrigin: "https://bank.example",
        expectedOrigin: msg.expectedOrigin,
        action: msg.action,
        dom: mockDom(docField as unknown as Document),
      });
      assert.equal(prepared.ok, true);
      if (!prepared.ok) return prepared;
      boundFieldPending = {
        token: "field-pilot-tok",
        action: msg.action,
        input: prepared.input,
        initialActiveElement: prepared.initialActiveElement,
        invalidated: false,
      };
      return { ok: true, requestToken: "field-pilot-tok" };
    },
    onInject: (msg) => {
      fieldInput.disabled = true;
      const injectOpts = resolveContentInjectOptions({
        requestToken: msg.requestToken,
        action: msg.action,
        pendingFill: boundFieldPending,
      });
      return injectCredentialsIntoDom({
        doc: docField as unknown as Document,
        currentOrigin: "https://bank.example",
        message: msg,
        preferredTargetInput: injectOpts.preferredTargetInput,
        initialActiveElement: injectOpts.initialActiveElement,
        strictTargetBinding: injectOpts.strictTargetBinding,
        now: () => 1100,
        onTransition: fieldCollector.observer,
      });
    },
  });
  const fieldRes = await fieldHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(fieldRes.ok, false);
  assert.equal(fieldInput.value, "");
  const fieldTransitions = fieldCollector.take();
  assert.ok(fieldTransitions.some((e) => e.kind === "content_inject_rejected" && e.reason === "field"));
  assert.ok(fieldTransitions.some((e) => e.kind === "bg_fill_inject_failed"));
  await assertTransitionsClean(fieldTransitions, ["synthetic-fill-value"]);
  assertTraceValidates(projectAutofillTrace("ext-autofill-field-change-01", fieldTransitions));

  // 7. Credential TTL expiry before delivery
  let ttlClock = 1000;
  const ttlCollector = new ExtensionTraceCollector();
  const ttlHarness = createAutofillHarness({
    now: () => ttlClock,
    nativeTtlMs: 4000,
    collector: ttlCollector,
    onInject: (msg) => {
      ttlClock += 5000;
      return injectCredentialsIntoDom({
        doc: new MockDomDocument() as unknown as Document,
        currentOrigin: "https://bank.example",
        message: msg,
        now: () => ttlClock,
        onTransition: ttlCollector.observer,
      });
    },
  });
  const ttlRes = await ttlHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(ttlRes.ok, false);
  const ttlTransitions = ttlCollector.take();
  assert.ok(ttlTransitions.some((e) => e.kind === "content_inject_rejected" && e.reason === "ttl"));
  await assertTransitionsClean(ttlTransitions, ["synthetic-fill-value"]);
  assertTraceValidates(projectAutofillTrace("ext-autofill-ttl-expiry-01", ttlTransitions));
});

test("FEAT-03 pilot: origin policy, Punycode IDN, and cross-origin iframe emit valid LocalPassOriginReplay traces", async () => {
  // 1. Punycode IDN warning + exact match via BackgroundController
  const idnCheck = extractCanonicalOrigin("https://xn--bcher-kva.example/login");
  assert.equal(idnCheck.ok, true);
  if (idnCheck.ok) assert.equal(idnCheck.idnWarning, true);
  const idnCollector = new ExtensionTraceCollector();
  const idnHarness = createAutofillHarness({
    initialUrl: "https://xn--bcher-kva.example/login",
    collector: idnCollector,
  });
  const idnRes = await idnHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(idnRes.ok, true);
  const idnTransitions = idnCollector.take();
  assert.ok(idnTransitions.some((e) => e.kind === "bg_fill_started" && e.originTag === "origin-idn"));
  await assertTransitionsClean(idnTransitions, ["synthetic-fill-value"]);
  assertTraceValidates(projectOriginReplayTrace("ext-origin-punycode-01", idnTransitions));

  // 2. Cross-origin iframe rejected via BackgroundController
  const iframeCollector = new ExtensionTraceCollector();
  const iframeHarness = createAutofillHarness({
    initialUrl: "https://evilbank.example/page",
    collector: iframeCollector,
  });
  const iframeRes = await iframeHarness.controller.handleMessage(
    { type: "LOCALPASS_REQUEST_FILL", action: "login" },
    {
      isPopupContext: false,
      tab: { id: 101, url: "https://evilbank.example/page" },
      frameId: 1,
      origin: "https://bank.example",
      url: "https://bank.example/embed",
    }
  );
  assert.equal(iframeRes.ok, false);
  assert.equal(iframeRes.errorCode, "ORIGIN_MISMATCH");
  const iframeTransitions = iframeCollector.take();
  assert.ok(
    iframeTransitions.some(
      (e) =>
        e.kind === "bg_fill_preflight_rejected" &&
        e.crossOrigin &&
        e.originTag === "origin-bank" &&
        e.topOriginTag === "origin-phish"
    )
  );
  await assertTransitionsClean(iframeTransitions);
  assertTraceValidates(projectOriginReplayTrace("ext-origin-cross-iframe-01", iframeTransitions));

  // 3. Scheme policy: HTTP non-localhost rejected, localhost allowed when dev flag enabled
  const schemeCollector = new ExtensionTraceCollector();
  const httpBankHarness = createAutofillHarness({
    initialUrl: "http://bank.example/login",
    allowDevLocalhost: true,
    collector: schemeCollector,
  });
  const httpBankRes = await httpBankHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(httpBankRes.ok, false);
  assert.equal(httpBankRes.errorCode, "INSECURE_SCHEME");

  const httpLocalHarness = createAutofillHarness({
    initialUrl: "http://localhost/login",
    allowDevLocalhost: true,
    collector: schemeCollector,
  });
  const httpLocalRes = await httpLocalHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(httpLocalRes.ok, true);
  const schemeTransitions = schemeCollector.take();
  assert.ok(
    schemeTransitions.some(
      (e) => e.kind === "bg_fill_preflight_rejected" && e.errorCode === "INSECURE_SCHEME"
    )
  );
  assert.ok(
    schemeTransitions.some(
      (e) => e.kind === "bg_fill_started" && e.originTag === "origin-localhost"
    )
  );
  await assertTransitionsClean(schemeTransitions, ["synthetic-fill-value"]);
  assertTraceValidates(
    projectOriginReplayTrace("ext-origin-scheme-01", schemeTransitions, {
      allowDevLocalhost: true,
    })
  );
});

class MockSaveSignal<T extends (...args: never[]) => void> {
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

class MockSaveNativePort {
  onMessage = new MockSaveSignal<(value: unknown) => void>();
  onDisconnect = new MockSaveSignal<() => void>();
  closed = false;

  postMessage(command: Record<string, unknown>): void {
    const data =
      command.cmd === "save_quote"
        ? { status: "READY", operation_id: "AAAAAAAAAAAAAAAAAAAAAA", ttl_ms: 10000 }
        : command.cmd === "save_password"
          ? { status: "PENDING", operation_id: "AAAAAAAAAAAAAAAAAAAAAA" }
          : command.cmd === "save_cancel"
            ? { status: "NOT_SAVED" }
            : { status: "PENDING" };
    queueMicrotask(() => this.onMessage.emit({ ok: true, cmd: command.cmd, data }));
  }

  disconnect(): void {
    if (!this.closed) {
      this.closed = true;
      this.onDisconnect.emit();
    }
  }
}

test("FEAT-08/09: SaveBroker and content-save emit clean live transitions and valid save-ingress trace", async () => {
  const prevChrome = Object.getOwnPropertyDescriptor(globalThis, "chrome");
  const originUrl = "https://bank.example/signup";
  const tab = { id: 3, active: true, windowId: 8, url: originUrl };
  const frame = { documentId: "doc-1", url: originUrl };

  const sessionStore = new Map<string, unknown>();
  Object.defineProperty(globalThis, "chrome", {
    value: {
      runtime: {
        id: "extension",
        getURL: (p: string) => `chrome-extension://extension/${p}`,
        sendMessage: async () => ({ ok: true }),
        connectNative: () => new MockSaveNativePort(),
      },
      permissions: { contains: async () => true },
      storage: {
        session: {
          get: async (key: string) => (sessionStore.has(key) ? { [key]: structuredClone(sessionStore.get(key)) } : {}),
          set: async (items: Record<string, unknown>) => {
            for (const [k, v] of Object.entries(items)) sessionStore.set(k, structuredClone(v));
          },
          remove: async (key: string) => { sessionStore.delete(key); },
        },
      },
      tabs: {
        query: async () => [tab],
        get: async () => tab,
        sendMessage: async (_tabId: number, _msg: Record<string, unknown>) => ({ ok: true }),
      },
      webNavigation: { getFrame: async () => frame },
      windows: { get: async () => ({ focused: true }) },
    },
    configurable: true,
  });

  const popup = {
    id: "extension",
    url: "chrome-extension://extension/popup.html",
  } as chrome.runtime.MessageSender;
  const content = {
    id: "extension",
    tab,
    frameId: 0,
    documentId: "doc-1",
    origin: "https://bank.example",
    url: originUrl,
  } as chrome.runtime.MessageSender;

  const collector = new ExtensionTraceCollector();
  const broker = new SaveBroker({ onTransition: collector.observer });

  try {
    // FEAT-08 save prepare -> candidate -> status -> dismiss blocked while PENDING -> cancel -> dismiss
    const prepared = (await broker.handle(
      { type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" },
      popup
    )) as { ok: boolean; data?: { operationId?: string } };
    assert.equal(prepared.ok, true);
    const operationId = prepared.data?.operationId ?? "AAAAAAAAAAAAAAAAAAAAAA";

    const candidateRes = (await broker.handle(
      {
        type: "LOCALPASS_SAVE_CANDIDATE",
        operationId,
        username: "acct-user",
        password: "synthetic-save-secret-value",
        destination: "https://bank.example/finish",
        deadlineMs: Date.now() + 5000,
      },
      content
    )) as { ok: boolean };
    assert.equal(candidateRes.ok, true);

    const statusRes = (await broker.handle({ type: "LOCALPASS_SAVE_STATUS" }, popup)) as { ok: boolean };
    assert.equal(statusRes.ok, true);
    const pendingDismissRes = (await broker.handle({ type: "LOCALPASS_SAVE_DISMISS" }, popup)) as { ok: boolean };
    assert.equal(pendingDismissRes.ok, false, "PENDING receipt must not be dismissed");
    const cancelRes = (await broker.handle({ type: "LOCALPASS_SAVE_CANCEL" }, popup)) as { ok: boolean };
    assert.equal(cancelRes.ok, true);
    const dismissRes = (await broker.handle({ type: "LOCALPASS_SAVE_DISMISS" }, popup)) as { ok: boolean };
    assert.equal(dismissRes.ok, true);

    const saveTransitions = collector.take();
    assert.ok(saveTransitions.some((e) => e.kind === "save_quote_result" && e.accepted && !e.isGeneration));
    assert.ok(saveTransitions.some((e) => e.kind === "save_candidate_result" && e.accepted));
    assert.ok(saveTransitions.some((e) => e.kind === "save_status_queried"));
    assert.ok(saveTransitions.some((e) => e.kind === "save_dismissed"));
    await assertTransitionsClean(saveTransitions, ["synthetic-save-secret-value", "acct-user"]);
    assertTraceValidates(projectSaveIngressTrace("ext-save-ingress-live-01", saveTransitions));

    // FEAT-09 SaveBroker generation prepare + preflight + place
    const genRes = (await broker.handle(
      {
        type: "LOCALPASS_GEN_PREPARE_AND_FILL",
        phoneId: "phone",
        mode: "create",
        account: "acct-user",
        policy: createDefaultPasswordPolicy(),
        targetModeConfirmed: true,
        recoveryConfirmed: true,
      },
      popup
    )) as { ok: boolean };
    assert.equal(genRes.ok, true);

    const genTransitions = collector.take();
    assert.ok(genTransitions.some((e) => e.kind === "gen_preflight_result" && e.ok));
    assert.ok(genTransitions.some((e) => e.kind === "gen_place_result" && e.ok));
    assert.ok(genTransitions.some((e) => e.kind === "save_quote_result" && e.accepted && e.isGeneration));
    await assertTransitionsClean(genTransitions, ["acct-user"]);

    await broker.invalidate(true);
    const invTransitions = collector.take();
    assert.ok(invTransitions.some((e) => e.kind === "save_invalidated"));
    await assertTransitionsClean(invTransitions);
  } finally {
    await broker.invalidate(false);
    if (prevChrome) {
      Object.defineProperty(globalThis, "chrome", prevChrome);
    } else {
      delete (globalThis as Record<string, unknown>).chrome;
    }
  }
});

test("FEAT-08/09: content-save live observer emits clean arm, preflight, place, and disarm transitions", async () => {
  const savedGlobals = new Map<string, PropertyDescriptor | undefined>();
  const setGlobal = (name: string, value: unknown): void => {
    if (!savedGlobals.has(name)) {
      savedGlobals.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    }
    Object.defineProperty(globalThis, name, { value, configurable: true });
  };

  class MockNode {
    _baseURI = "https://bank.example/signup";
    _isConnected = true;
    children: MockElement[] = [];
    parentNode: MockNode | null = null;
    get baseURI(): string { return this._baseURI; }
    get isConnected(): boolean { return this._isConnected; }
    append(...nodes: MockElement[]): void {
      for (const n of nodes) {
        n.parentNode = this;
        n._isConnected = true;
        this.children.push(n);
      }
    }
    remove(): void {
      if (this.parentNode) {
        this.parentNode.children = this.parentNode.children.filter((c) => c !== (this as unknown as MockElement));
        this.parentNode = null;
      }
      this._isConnected = false;
    }
  }
  class MockElement extends MockNode {
    readonly tagName: string;
    id = "";
    textContent = "";
    style = { cssText: "" };
    private attrs = new Map<string, string>();
    constructor(tagName: string, attrs?: Record<string, string>) {
      super();
      this.tagName = tagName.toLowerCase();
      if (attrs) {
        for (const [k, v] of Object.entries(attrs)) this.attrs.set(k.toLowerCase(), v);
      }
    }
    getAttribute(name: string): string | null { return this.attrs.get(name.toLowerCase()) ?? null; }
    getBoundingClientRect() { return { left: 10, bottom: 40, width: 140, height: 28 }; }
    attachShadow() { return new MockElement("#shadow-root"); }
    addEventListener(): void {}
  }
  class MockHTMLElement extends MockElement {}
  class MockFormElement extends MockHTMLElement {
    constructor(attrs?: Record<string, string>) { super("form", attrs); }
  }
  class MockValidityState {
    valueMissing = true;
  }
  class MockInputElement extends MockHTMLElement {
    _form: MockFormElement | null = null;
    _value = "";
    _type = "text";
    _disabled = false;
    _readOnly = false;
    _required = true;
    _maxLength = -1;
    _validity = new MockValidityState();
    constructor(opts: { form?: MockFormElement | null; type?: string; value?: string; autocomplete?: string }) {
      super("input", opts.autocomplete ? { autocomplete: opts.autocomplete } : undefined);
      this._form = opts.form ?? null;
      this._type = opts.type ?? "text";
      this._value = opts.value ?? "";
      this._validity.valueMissing = this._value.length === 0;
    }
    get form() { return this._form; }
    get value() { return this._value; }
    get type() { return this._type; }
    get disabled() { return this._disabled; }
    get readOnly() { return this._readOnly; }
    get required() { return this._required; }
    get maxLength() { return this._maxLength; }
    get validity() { return this._validity; }
  }
  class MockButtonElement extends MockHTMLElement {
    _form: MockFormElement | null = null;
    constructor(form: MockFormElement | null) { super("button", { type: "submit" }); this._form = form; }
    get form() { return this._form; }
  }
  class MockSubmitEvent {}
  class MockDocument {
    _baseURI = "https://bank.example/signup";
    documentElement = new MockHTMLElement("html");
    forms: MockFormElement[] = [];
    inputs: MockInputElement[] = [];
    get URL() { return "https://bank.example/signup"; }
    get baseURI() { return this._baseURI; }
    get visibilityState() { return "visible"; }
    hasFocus() { return true; }
    querySelectorAll(selector: string) {
      if (selector === "form") return this.forms;
      if (selector === "input") return this.inputs;
      return [];
    }
    querySelector() { return null; }
    getElementById() { return null; }
    createElement(tag: string) { return new MockHTMLElement(tag); }
  }

  const doc = new MockDocument();
  const form = new MockFormElement({ action: "/finish", method: "post" });
  const account = new MockInputElement({ form, type: "text", value: "acct-user", autocomplete: "username" });
  const pw = new MockInputElement({ form, type: "password", value: "", autocomplete: "new-password" });
  doc.forms.push(form);
  doc.inputs.push(account, pw);

  setGlobal("Node", MockNode);
  setGlobal("Element", MockElement);
  setGlobal("HTMLElement", MockHTMLElement);
  setGlobal("HTMLFormElement", MockFormElement);
  setGlobal("HTMLInputElement", MockInputElement);
  setGlobal("HTMLButtonElement", MockButtonElement);
  setGlobal("SubmitEvent", MockSubmitEvent);
  setGlobal("ValidityState", MockValidityState);
  setGlobal("Document", MockDocument);
  setGlobal("document", doc);
  const winObj: Record<string, unknown> = {
    top: null,
    location: { origin: "https://bank.example", href: "https://bank.example/signup" },
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
  };
  winObj.top = winObj;
  setGlobal("window", winObj);

  try {
    const { handleSaveContentMessage } = await import("../src/content-save.js");
    const dom = mockDom(doc as unknown as Document);
    dom.inputs = (f) => doc.inputs.filter((i) => (i as unknown as HTMLFormElement) === f || (i.form as unknown as HTMLFormElement) === f) as unknown as HTMLInputElement[];
    dom.setValue = (el, val) => {
      const inp = el as unknown as MockInputElement;
      inp._value = val;
      inp._validity.valueMissing = val.length === 0;
    };
    dom.dispatch = () => true;
    const collector = new ExtensionTraceCollector();

    const armRes = handleSaveContentMessage(
      {
        type: "LOCALPASS_SAVE_ARM",
        operationId: "AAAAAAAAAAAAAAAAAAAAAA",
        origin: "https://bank.example",
        mode: "create",
        account: "acct-user",
        expiresAt: Date.now() + 10000,
      },
      dom,
      collector.observer
    ) as { ok: boolean };
    assert.equal(armRes.ok, true);

    const disarmRes = handleSaveContentMessage(
      { type: "LOCALPASS_SAVE_DISARM", operationId: "AAAAAAAAAAAAAAAAAAAAAA" },
      dom,
      collector.observer
    ) as { ok: boolean };
    assert.equal(disarmRes.ok, true);

    const genOpId = "BBBBBBBBBBBBBBBBBBBBBB";
    const preflightRes = handleSaveContentMessage(
      {
        type: "LOCALPASS_GEN_PREFLIGHT",
        operationId: genOpId,
        origin: "https://bank.example",
        mode: "create",
        account: "acct-user",
        policyLength: 20,
        expiresAt: Date.now() + 10000,
        fillDeadlineMs: Date.now() + 5000,
      },
      dom,
      collector.observer
    ) as { ok: boolean };
    assert.equal(preflightRes.ok, true, JSON.stringify(preflightRes));

    const syntheticGenPassword = "A1!b2@C3#d4$E5%f6^G7";
    const placeRes = handleSaveContentMessage(
      {
        type: "LOCALPASS_GEN_PLACE",
        operationId: genOpId,
        origin: "https://bank.example",
        mode: "create",
        account: "acct-user",
        policyLength: 20,
        password: syntheticGenPassword,
        expiresAt: Date.now() + 10000,
        fillDeadlineMs: Date.now() + 5000,
      },
      dom,
      collector.observer
    ) as { ok: boolean };
    assert.equal(placeRes.ok, true, JSON.stringify(placeRes));

    handleSaveContentMessage(
      { type: "LOCALPASS_GEN_DISARM", operationId: genOpId },
      dom,
      collector.observer
    );

    const events = collector.take();
    assert.ok(events.some((e) => e.kind === "content_save_armed" && e.accepted));
    assert.ok(events.some((e) => e.kind === "content_save_disarmed"));
    assert.ok(events.some((e) => e.kind === "content_gen_preflight" && e.ok));
    assert.ok(events.some((e) => e.kind === "content_gen_placed" && e.ok));
    await assertTransitionsClean(events, [syntheticGenPassword, "acct-user"]);
  } finally {
    for (const [name, desc] of savedGlobals.entries()) {
      if (desc) Object.defineProperty(globalThis, name, desc);
      else delete (globalThis as Record<string, unknown>)[name];
    }
  }
});

test("negative conformance: mutated live coordinator violations are rejected by real TLC", async () => {
  // 1. Frame origin abort mutated to bg_fill_delivered -> ChangeFrame -> DeliverCredential rejected by TLC
  const docFrame = new MockDomDocument();
  docFrame.addInput("password");
  const abortCollector = new ExtensionTraceCollector({
    mutator: (ev) =>
      ev.kind === "bg_fill_inject_failed"
        ? { kind: "bg_fill_delivered", reqId: ev.reqId, filledFields: 1 }
        : ev,
  });
  const abortHarness = createAutofillHarness({
    collector: abortCollector,
    onInject: (msg) =>
      injectCredentialsIntoDom({
        doc: docFrame as unknown as Document,
        currentOrigin: "https://other.example",
        message: msg,
        now: () => 1100,
        onTransition: abortCollector.observer,
      }),
  });
  await abortHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  const abortTrace = projectAutofillTrace("ext-neg-frame-delivered-01", abortCollector.take());
  const abortResult = runTraceChecker(abortTrace);
  assert.equal(abortResult.ok, false, "Expected TLC to reject DeliverCredential after frame change");
  assert.equal(abortResult.phase, "tlc");

  // 2. Late response discarded after ExpireRequest mutated to accepted -> TLC rejects
  let lateClock = 1000;
  const lateDeferred: { resolve: ((res: NativeResponse<unknown>) => void) | null } = { resolve: null };
  const lateCollector = new ExtensionTraceCollector({
    mutator: (ev) =>
      ev.kind === "bg_fill_late_response_discarded"
        ? { kind: "bg_fill_response_received", reqId: ev.reqId, status: "APPROVED", accepted: true }
        : ev,
  });
  const lateHarness = createAutofillHarness({
    now: () => lateClock,
    fillTimeoutMs: 5000,
    collector: lateCollector,
    deferNativeFill: (resolve) => {
      lateDeferred.resolve = resolve;
    },
  });
  const latePromise = lateHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  await flushMicrotasks();
  assert.ok(lateDeferred.resolve !== null);
  lateClock += 6000;
  assert.equal(lateHarness.controller.expireActiveFillIfDue(), true);
  await latePromise;
  lateDeferred.resolve({
    ok: true,
    cmd: "fill",
    data: {
      status: "APPROVED",
      username: "acct-user",
      secret: "synthetic-late-value",
      max_use_ttl_ms: 4000,
      origin: "https://bank.example",
    },
    error: null,
  });
  await flushMicrotasks();
  const lateTrace = projectAutofillTrace("ext-neg-late-accepted-01", lateCollector.take());
  const lateResult = runTraceChecker(lateTrace);
  assert.equal(lateResult.ok, false, "Expected TLC to reject accepted late response after ExpireRequest");
  assert.equal(lateResult.phase, "tlc");

  // 3. Cross-origin iframe preflight rejected mutated to bg_fill_started -> TLC rejects
  const crossOriginCollector = new ExtensionTraceCollector({
    mutator: (ev) =>
      ev.kind === "bg_fill_preflight_rejected" && ev.crossOrigin
        ? {
            kind: "bg_fill_started",
            reqId: 1,
            originTag: ev.originTag,
            topOriginTag: ev.topOriginTag,
            action: "login",
          }
        : ev,
  });
  const crossOriginHarness = createAutofillHarness({
    initialUrl: "https://evilbank.example/page",
    collector: crossOriginCollector,
  });
  await crossOriginHarness.controller.handleMessage(
    { type: "LOCALPASS_REQUEST_FILL", action: "login" },
    {
      isPopupContext: false,
      tab: { id: 101, url: "https://evilbank.example/page" },
      frameId: 1,
      origin: "https://bank.example",
      url: "https://bank.example/embed",
    }
  );
  const crossOriginTrace = projectOriginReplayTrace(
    "ext-neg-cross-origin-admitted-01",
    crossOriginCollector.take()
  );
  const crossOriginResult = runTraceChecker(crossOriginTrace);
  assert.equal(crossOriginResult.ok, false, "Expected TLC to reject admitted cross-origin iframe request");
  assert.equal(crossOriginResult.phase, "tlc");
});

test("FEAT-02 strict target binding: popup login/TOTP, inline login SPA replacement, and negative mutated TOTP emit valid/rejected LocalPassAutofill traces", async () => {
  // 1. Popup login bound via preparePopupFillTarget -> SPA replacement -> zero writes -> TLC valid
  {
    const doc = new MockDomDocument();
    const user = doc.addInput("text", { autocomplete: "username" });
    const oldPw = doc.addInput("password");
    const newPw = new MockDomInput(doc, "password");
    const collector = new ExtensionTraceCollector();
    let pendingFill: PendingContentFillState | null = null;
    const harness = createAutofillHarness({
      collector,
      prepareFillTarget: (msg) => {
        const prepared = preparePopupFillTarget({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          expectedOrigin: msg.expectedOrigin,
          action: msg.action,
          dom: mockDom(doc as unknown as Document),
        });
        assert.equal(prepared.ok, true);
        if (!prepared.ok) return prepared;
        pendingFill = {
          token: "cf-popup-login-spa",
          action: msg.action,
          input: prepared.input,
          initialActiveElement: prepared.initialActiveElement,
          invalidated: false,
        };
        return { ok: true, requestToken: "cf-popup-login-spa" };
      },
      onInject: (msg) => {
        doc.replaceInput(oldPw, newPw);
        const opts = resolveContentInjectOptions({
          requestToken: msg.requestToken,
          action: msg.action,
          pendingFill,
        });
        return injectCredentialsIntoDom({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          message: msg,
          preferredTargetInput: opts.preferredTargetInput,
          initialActiveElement: opts.initialActiveElement,
          strictTargetBinding: opts.strictTargetBinding,
          now: () => 1100,
          ctx: { EventCtor: doc.defaultView.Event as unknown as typeof Event },
          onTransition: collector.observer,
        });
      },
    });
    const res = await harness.controller.handleMessage(
      { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
      { isPopupContext: true }
    );
    assert.equal(res.ok, false);
    assert.equal(oldPw.value, "");
    assert.equal(newPw.value, "");
    assert.equal(user.value, "");
    const transitions = collector.take();
    assert.ok(transitions.some((e) => e.kind === "content_inject_rejected" && e.reason === "field"));
    await assertTransitionsClean(transitions, ["synthetic-fill-value", "acct-user", "cf-popup-login-spa"]);
    assertTraceValidates(projectAutofillTrace("ext-popup-login-spa-replace-01", transitions));
  }

  // 2. Popup TOTP bound via preparePopupFillTarget -> stable delivery -> TLC valid
  {
    const doc = new MockDomDocument();
    const lure = doc.addInput("text");
    const otp = doc.addInput("text", { autocomplete: "one-time-code" });
    doc.activeElement = lure;
    const collector = new ExtensionTraceCollector();
    let pendingFill: PendingContentFillState | null = null;
    const harness = createAutofillHarness({
      collector,
      prepareFillTarget: (msg) => {
        const prepared = preparePopupFillTarget({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          expectedOrigin: msg.expectedOrigin,
          action: msg.action,
          dom: mockDom(doc as unknown as Document),
        });
        assert.equal(prepared.ok, true);
        if (!prepared.ok) return prepared;
        pendingFill = {
          token: "cf-popup-totp-ok",
          action: msg.action,
          input: prepared.input,
          initialActiveElement: prepared.initialActiveElement,
          invalidated: false,
        };
        return { ok: true, requestToken: "cf-popup-totp-ok" };
      },
      onInject: (msg) => {
        const opts = resolveContentInjectOptions({
          requestToken: msg.requestToken,
          action: msg.action,
          pendingFill,
        });
        return injectCredentialsIntoDom({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          message: msg,
          preferredTargetInput: opts.preferredTargetInput,
          initialActiveElement: opts.initialActiveElement,
          strictTargetBinding: opts.strictTargetBinding,
          now: () => 1100,
          ctx: { EventCtor: doc.defaultView.Event as unknown as typeof Event },
          onTransition: collector.observer,
        });
      },
    });
    const res = await harness.controller.handleMessage(
      { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "totp" },
      { isPopupContext: true }
    );
    assert.equal(res.ok, true);
    assert.equal(otp.value, "123456");
    assert.equal(lure.value, "");
    const transitions = collector.take();
    assert.ok(transitions.some((e) => e.kind === "bg_fill_delivered"));
    await assertTransitionsClean(transitions, ["123456", "cf-popup-totp-ok"]);
    assertTraceValidates(projectAutofillTrace("ext-popup-totp-bound-ok-01", transitions));
  }

  // 3. Popup TOTP bound via preparePopupFillTarget -> SPA replacement + focus shift -> zero writes -> TLC valid
  {
    const doc = new MockDomDocument();
    const lure = doc.addInput("text");
    const oldOtp = doc.addInput("text", { autocomplete: "one-time-code" });
    const newOtp = new MockDomInput(doc, "text", { autocomplete: "one-time-code" });
    const collector = new ExtensionTraceCollector();
    let pendingFill: PendingContentFillState | null = null;
    const harness = createAutofillHarness({
      collector,
      prepareFillTarget: (msg) => {
        const prepared = preparePopupFillTarget({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          expectedOrigin: msg.expectedOrigin,
          action: msg.action,
          dom: mockDom(doc as unknown as Document),
        });
        assert.equal(prepared.ok, true);
        if (!prepared.ok) return prepared;
        pendingFill = {
          token: "cf-popup-totp-spa",
          action: msg.action,
          input: prepared.input,
          initialActiveElement: prepared.initialActiveElement,
          invalidated: false,
        };
        return { ok: true, requestToken: "cf-popup-totp-spa" };
      },
      onInject: (msg) => {
        doc.replaceInput(oldOtp, newOtp);
        doc.activeElement = lure;
        const opts = resolveContentInjectOptions({
          requestToken: msg.requestToken,
          action: msg.action,
          pendingFill,
        });
        return injectCredentialsIntoDom({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          message: msg,
          preferredTargetInput: opts.preferredTargetInput,
          initialActiveElement: opts.initialActiveElement,
          strictTargetBinding: opts.strictTargetBinding,
          now: () => 1100,
          ctx: { EventCtor: doc.defaultView.Event as unknown as typeof Event },
          onTransition: collector.observer,
        });
      },
    });
    const res = await harness.controller.handleMessage(
      { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "totp" },
      { isPopupContext: true }
    );
    assert.equal(res.ok, false);
    assert.equal(oldOtp.value, "");
    assert.equal(newOtp.value, "");
    assert.equal(lure.value, "");
    const transitions = collector.take();
    assert.ok(transitions.some((e) => e.kind === "content_inject_rejected" && e.reason === "field"));
    await assertTransitionsClean(transitions, ["123456", "cf-popup-totp-spa"]);
    assertTraceValidates(projectAutofillTrace("ext-popup-totp-spa-replace-01", transitions));
  }

  // 4. Inline login (LOCALPASS_REQUEST_FILL with requestToken) -> SPA replacement -> zero writes -> TLC valid
  {
    const doc = new MockDomDocument();
    const user = doc.addInput("text", { autocomplete: "username" });
    const oldPw = doc.addInput("password");
    const newPw = new MockDomInput(doc, "password");
    const collector = new ExtensionTraceCollector();
    const pendingFill: PendingContentFillState = {
      token: "cf-inline-login-spa",
      action: "login",
      input: oldPw as unknown as HTMLInputElement,
      initialActiveElement: oldPw as unknown as Element,
      invalidated: false,
    };
    const harness = createAutofillHarness({
      collector,
      onInject: (msg) => {
        doc.replaceInput(oldPw, newPw);
        const opts = resolveContentInjectOptions({
          requestToken: msg.requestToken,
          action: msg.action,
          pendingFill,
        });
        return injectCredentialsIntoDom({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          message: msg,
          preferredTargetInput: opts.preferredTargetInput,
          initialActiveElement: opts.initialActiveElement,
          strictTargetBinding: opts.strictTargetBinding,
          now: () => 1100,
          ctx: { EventCtor: doc.defaultView.Event as unknown as typeof Event },
          onTransition: collector.observer,
        });
      },
    });
    const res = await harness.controller.handleMessage(
      { type: "LOCALPASS_REQUEST_FILL", action: "login", requestToken: "cf-inline-login-spa" },
      {
        isPopupContext: false,
        tab: { id: 101, url: "https://bank.example/login", active: true, windowId: 1 },
        frameId: 0,
        origin: "https://bank.example",
      }
    );
    assert.equal(res.ok, false);
    assert.equal(oldPw.value, "");
    assert.equal(newPw.value, "");
    assert.equal(user.value, "");
    const transitions = collector.take();
    assert.ok(transitions.some((e) => e.kind === "content_inject_rejected" && e.reason === "field"));
    await assertTransitionsClean(transitions, ["synthetic-fill-value", "acct-user", "cf-inline-login-spa"]);
    assertTraceValidates(projectAutofillTrace("ext-inline-login-spa-replace-01", transitions));
  }

  // 5. Negative conformance: mutated popup TOTP ChangeField -> bg_fill_delivered rejected by real TLC
  {
    const doc = new MockDomDocument();
    const oldOtp = doc.addInput("text", { autocomplete: "one-time-code" });
    const newOtp = new MockDomInput(doc, "text", { autocomplete: "one-time-code" });
    const collector = new ExtensionTraceCollector({
      mutator: (ev) =>
        ev.kind === "bg_fill_inject_failed"
          ? { kind: "bg_fill_delivered", reqId: ev.reqId, filledFields: 1 }
          : ev,
    });
    let pendingFill: PendingContentFillState | null = null;
    const harness = createAutofillHarness({
      collector,
      prepareFillTarget: (msg) => {
        const prepared = preparePopupFillTarget({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          expectedOrigin: msg.expectedOrigin,
          action: msg.action,
          dom: mockDom(doc as unknown as Document),
        });
        assert.equal(prepared.ok, true);
        if (!prepared.ok) return prepared;
        pendingFill = {
          token: "cf-neg-totp",
          action: msg.action,
          input: prepared.input,
          initialActiveElement: prepared.initialActiveElement,
          invalidated: false,
        };
        return { ok: true, requestToken: "cf-neg-totp" };
      },
      onInject: (msg) => {
        doc.replaceInput(oldOtp, newOtp);
        const opts = resolveContentInjectOptions({
          requestToken: msg.requestToken,
          action: msg.action,
          pendingFill,
        });
        return injectCredentialsIntoDom({
          doc: doc as unknown as Document,
          currentOrigin: "https://bank.example",
          message: msg,
          preferredTargetInput: opts.preferredTargetInput,
          initialActiveElement: opts.initialActiveElement,
          strictTargetBinding: opts.strictTargetBinding,
          now: () => 1100,
          onTransition: collector.observer,
        });
      },
    });
    await harness.controller.handleMessage(
      { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "totp" },
      { isPopupContext: true }
    );
    const trace = projectAutofillTrace("ext-neg-popup-totp-field-delivered-01", collector.take());
    const result = runTraceChecker(trace);
    assert.equal(result.ok, false, "Expected TLC to reject DeliverCredential after popup TOTP ChangeField");
    assert.equal(result.phase, "tlc");
  }
});
