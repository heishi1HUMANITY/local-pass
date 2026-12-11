import { mockDom } from "./dom-adapter.js";
import assert from "node:assert/strict";
import test from "node:test";
import { BackgroundController, type TabInfo } from "../src/background-core.js";
import { injectCredentialsIntoDom as nativeInjectCredentialsIntoDom } from "../src/content-core.js";

const injectCredentialsIntoDom: typeof nativeInjectCredentialsIntoDom = (params) => nativeInjectCredentialsIntoDom({ ...params, dom: mockDom(params.doc, params.ctx) });
import { extractCanonicalOrigin, validateFrameOrigin } from "../src/shared/origin.js";
import type { InjectCredentialsMessage, NativeCommand, NativeResponse } from "../src/shared/protocol.js";
import {
  type CanonicalTrace,
  type TraceEvent,
  SCHEMA_VERSION,
  runTraceChecker,
} from "./conformance-helpers.js";

class MockDomInput {
  readonly tagName = "INPUT";
  type: string;
  value = "";
  disabled = false;
  readOnly = false;
  hidden = false;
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
  onInject?: (msg: InjectCredentialsMessage) => { ok: boolean; filledFields: number; error?: string };
  now?: () => number;
}) {
  const initialUrl = opts.initialUrl ?? "https://bank.example/login";
  let allowDevLocalhost = opts.allowDevLocalhost ?? false;
  const delivered: InjectCredentialsMessage[] = [];

  const controller = new BackgroundController({
    sendNativeMessage: async <T>(_host: string, msg: NativeCommand): Promise<NativeResponse<T>> => {
      if (msg.cmd === "status") {
        return { ok: true, cmd: "status", data: { allow_dev_localhost: allowDevLocalhost } as T, error: null };
      }
      if (msg.cmd === "set_preferences") {
        allowDevLocalhost = msg.allow_dev_localhost;
        return { ok: true, cmd: "set_preferences", data: { allow_dev_localhost: allowDevLocalhost } as T, error: null };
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
      return {
        ok: true,
        cmd: "fill",
        data: {
          status: "APPROVED",
          username: "acct-user",
          secret: "synthetic-fill-value",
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
    sendTabMessage: async (_tabId, msg) => {
      delivered.push({ ...msg });
      if (opts.onInject) return opts.onInject(msg);
      return { ok: true, filledFields: 2 };
    },
    now: opts.now ?? (() => 1000),
  });

  return { controller, delivered };
}

function assertTraceValidates(trace: CanonicalTrace): void {
  const result = runTraceChecker(trace);
  assert.equal(result.ok, true, `${trace.traceId} failed TLC check: ${result.summary}\n${result.tlcDiagnostic ?? ""}`);
}

test("FEAT-02 pilot: approval and DOM injection emits valid LocalPassAutofill trace", async () => {
  let clock = 1000;
  const doc = new MockDomDocument();
  const userInput = doc.addInput("text", { autocomplete: "username" });
  const passInput = doc.addInput("password");
  const events: TraceEvent[] = [];

  const { controller, delivered } = createAutofillHarness({
    now: () => clock,
    onInject: (msg) => {
      clock += 500;
      return injectCredentialsIntoDom({
        doc: doc as unknown as Document,
        currentOrigin: "https://bank.example",
        message: msg,
        now: () => clock,
        ctx: { EventCtor: doc.defaultView.Event as unknown as typeof Event },
      });
    },
  });

  events.push({
    step: 0,
    action: "StartFillRequest",
    decision: "allow",
    logicalTime: 0,
    ids: { reqId: "1", originId: "origin-bank" },
    params: { credentialKind: "login" },
  });

  const res = await controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(res.ok, true);
  assert.equal(delivered.length, 1);
  assert.equal(userInput.value, "acct-user");
  assert.equal(passInput.value, "synthetic-fill-value");

  events.push(
    { step: 1, action: "PhoneApprove", decision: "accept", logicalTime: 0, ids: { accountId: "acc1" } },
    { step: 2, action: "ReceivePhoneResponse", decision: "allow", logicalTime: 0 },
    { step: 3, action: "DeliverCredential", decision: "complete", logicalTime: 1 }
  );

  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-autofill-approval-01",
    model: "LocalPassAutofill",
    feature: "autofill",
    events,
  });
});

test("FEAT-02 pilot: timeout, cancellation, target changes, and TTL expiry emit valid LocalPassAutofill traces", async () => {
  // 1. Timeout + late response discarded
  const timeoutHarness = createAutofillHarness({ nativeDecision: "EXPIRED" });
  const timeoutRes = await timeoutHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(timeoutRes.ok, false);
  assert.equal(timeoutHarness.delivered.length, 0);
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-autofill-timeout-01",
    model: "LocalPassAutofill",
    feature: "autofill",
    events: [
      { step: 0, action: "StartFillRequest", decision: "allow", logicalTime: 0, ids: { reqId: "1", originId: "origin-bank" }, params: { credentialKind: "login" } },
      { step: 1, action: "Tick", decision: "noop", logicalTime: 1 },
      { step: 2, action: "Tick", decision: "noop", logicalTime: 2 },
      { step: 3, action: "ExpireRequest", decision: "timeout", logicalTime: 2 },
      { step: 4, action: "PhoneApprove", decision: "accept", logicalTime: 2, ids: { accountId: "acc1" } },
      { step: 5, action: "ReceivePhoneResponse", decision: "reject", logicalTime: 2 },
    ],
  });

  // 2. Cancellation
  const cancelHarness = createAutofillHarness({ nativeDecision: "CANCELLED" });
  const cancelRes = await cancelHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(cancelRes.ok, false);
  assert.equal(cancelHarness.delivered.length, 0);
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-autofill-cancel-01",
    model: "LocalPassAutofill",
    feature: "autofill",
    events: [
      { step: 0, action: "StartFillRequest", decision: "allow", logicalTime: 0, ids: { reqId: "1", originId: "origin-bank" }, params: { credentialKind: "login" } },
      { step: 1, action: "CancelRequest", decision: "cancel", logicalTime: 0 },
    ],
  });

  // 3. Tab closed/switched before delivery
  const tabSwitchHarness = createAutofillHarness({ getTabUrl: () => null });
  const tabSwitchRes = await tabSwitchHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(tabSwitchRes.ok, false);
  assert.equal(tabSwitchRes.errorCode, "TAB_CLOSED");
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-autofill-tab-change-01",
    model: "LocalPassAutofill",
    feature: "autofill",
    events: [
      { step: 0, action: "StartFillRequest", decision: "allow", logicalTime: 0, ids: { reqId: "1", originId: "origin-bank" }, params: { credentialKind: "login" } },
      { step: 1, action: "PhoneApprove", decision: "accept", logicalTime: 0, ids: { accountId: "acc1" } },
      { step: 2, action: "ReceivePhoneResponse", decision: "allow", logicalTime: 0 },
      { step: 3, action: "ChangeTab", decision: "abort", logicalTime: 0, ids: { targetId: "tab2" } },
      { step: 4, action: "DiscardCredential", decision: "abort", logicalTime: 0 },
    ],
  });

  // 4. Origin changed before delivery
  const originChangeHarness = createAutofillHarness({ getTabUrl: () => "https://other.example/login" });
  const originChangeRes = await originChangeHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(originChangeRes.ok, false);
  assert.equal(originChangeRes.errorCode, "ORIGIN_MISMATCH");
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-autofill-origin-change-01",
    model: "LocalPassAutofill",
    feature: "autofill",
    events: [
      { step: 0, action: "StartFillRequest", decision: "allow", logicalTime: 0, ids: { reqId: "1", originId: "origin-bank" }, params: { credentialKind: "login" } },
      { step: 1, action: "PhoneApprove", decision: "accept", logicalTime: 0, ids: { accountId: "acc1" } },
      { step: 2, action: "ReceivePhoneResponse", decision: "allow", logicalTime: 0 },
      { step: 3, action: "ChangeOrigin", decision: "abort", logicalTime: 0, ids: { originId: "origin-other" } },
      { step: 4, action: "DiscardCredential", decision: "abort", logicalTime: 0 },
    ],
  });

  // 5. Frame change before delivery (DOM origin mismatch)
  const docFrame = new MockDomDocument();
  docFrame.addInput("password");
  const frameAck = injectCredentialsIntoDom({
    doc: docFrame as unknown as Document,
    currentOrigin: "https://other.example",
    message: {
      type: "LOCALPASS_INJECT_CREDENTIALS",
      action: "login",
      username: "acct-user",
      secret: "synthetic-fill-value",
      maxUseTtlMs: 4000,
      issuedAtMs: 1000,
      expectedOrigin: "https://bank.example",
    },
    now: () => 1100,
  });
  assert.equal(frameAck.ok, false);
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-autofill-frame-change-01",
    model: "LocalPassAutofill",
    feature: "autofill",
    events: [
      { step: 0, action: "StartFillRequest", decision: "allow", logicalTime: 0, ids: { reqId: "1", originId: "origin-bank" }, params: { credentialKind: "login" } },
      { step: 1, action: "PhoneApprove", decision: "accept", logicalTime: 0, ids: { accountId: "acc1" } },
      { step: 2, action: "ReceivePhoneResponse", decision: "allow", logicalTime: 0 },
      { step: 3, action: "ChangeFrame", decision: "abort", logicalTime: 0, ids: { frameId: "frame1" } },
      { step: 4, action: "DiscardCredential", decision: "abort", logicalTime: 0 },
    ],
  });

  // 6. Field change before delivery (preferred password field became disabled/removed)
  const docField = new MockDomDocument();
  const fieldInput = docField.addInput("password");
  fieldInput.disabled = true;
  const fieldAck = injectCredentialsIntoDom({
    doc: docField as unknown as Document,
    currentOrigin: "https://bank.example",
    message: {
      type: "LOCALPASS_INJECT_CREDENTIALS",
      action: "login",
      username: "acct-user",
      secret: "synthetic-fill-value",
      maxUseTtlMs: 4000,
      issuedAtMs: 1000,
      expectedOrigin: "https://bank.example",
    },
    preferredPasswordInput: fieldInput as unknown as HTMLInputElement,
    now: () => 1100,
  });
  assert.equal(fieldAck.ok, false);
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-autofill-field-change-01",
    model: "LocalPassAutofill",
    feature: "autofill",
    events: [
      { step: 0, action: "StartFillRequest", decision: "allow", logicalTime: 0, ids: { reqId: "1", originId: "origin-bank" }, params: { credentialKind: "login" } },
      { step: 1, action: "PhoneApprove", decision: "accept", logicalTime: 0, ids: { accountId: "acc1" } },
      { step: 2, action: "ReceivePhoneResponse", decision: "allow", logicalTime: 0 },
      { step: 3, action: "ChangeField", decision: "abort", logicalTime: 0, params: { field: "field2" } },
      { step: 4, action: "DiscardCredential", decision: "abort", logicalTime: 0 },
    ],
  });

  // 7. Credential TTL expiry before delivery
  let ttlClock = 1000;
  const ttlHarness = createAutofillHarness({
    now: () => ttlClock,
    nativeTtlMs: 4000,
    onInject: (msg) => {
      ttlClock += 5000; // exceeds 4000ms TTL
      return injectCredentialsIntoDom({
        doc: new MockDomDocument() as unknown as Document,
        currentOrigin: "https://bank.example",
        message: msg,
        now: () => ttlClock,
      });
    },
  });
  const ttlRes = await ttlHarness.controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(ttlRes.ok, false);
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-autofill-ttl-expiry-01",
    model: "LocalPassAutofill",
    feature: "autofill",
    events: [
      { step: 0, action: "StartFillRequest", decision: "allow", logicalTime: 0, ids: { reqId: "1", originId: "origin-bank" }, params: { credentialKind: "login" } },
      { step: 1, action: "PhoneApprove", decision: "accept", logicalTime: 0, ids: { accountId: "acc1" } },
      { step: 2, action: "ReceivePhoneResponse", decision: "allow", logicalTime: 0 },
      { step: 3, action: "Tick", decision: "noop", logicalTime: 1 },
      { step: 4, action: "Tick", decision: "noop", logicalTime: 2 },
      { step: 5, action: "DiscardCredential", decision: "timeout", logicalTime: 2 },
    ],
  });
});

test("FEAT-03 pilot: origin policy, Punycode IDN, and cross-origin iframe emit valid LocalPassOriginReplay traces", () => {
  // 1. Punycode IDN warning + exact match
  const idnCheck = extractCanonicalOrigin("https://xn--bcher-kva.example/login");
  assert.equal(idnCheck.ok, true);
  if (idnCheck.ok) assert.equal(idnCheck.idnWarning, true);
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-origin-punycode-01",
    model: "LocalPassOriginReplay",
    feature: "origin-replay",
    events: [
      {
        step: 0,
        action: "AdmitRequest",
        decision: "allow",
        logicalTime: 0,
        ids: {
          peerId: "paired1",
          reqId: "1",
          originId: "origin-idn",
          targetId: "origin-idn",
        },
        params: { noiseAuth: true },
      },
      {
        step: 1,
        action: "BiometricApprove",
        decision: "complete",
        logicalTime: 0,
        params: { entryOrigin: "https://xn--bcher-kva.example", allowSubdomains: false },
      },
    ],
  });

  // 2. Cross-origin iframe rejected
  const iframeCheck = validateFrameOrigin({
    frameUrlOrOrigin: "https://bank.example/embed",
    topLevelUrlOrOrigin: "https://evilbank.example/page",
  });
  assert.equal(iframeCheck.ok, false);
  if (!iframeCheck.ok) assert.equal(iframeCheck.errorCode, "ORIGIN_MISMATCH");
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-origin-cross-iframe-01",
    model: "LocalPassOriginReplay",
    feature: "origin-replay",
    events: [
      {
        step: 0,
        action: "AdmitRequest",
        decision: "reject",
        logicalTime: 0,
        ids: {
          peerId: "paired1",
          reqId: "1",
          originId: "origin-bank",
          targetId: "origin-evil",
        },
        params: { noiseAuth: true },
      },
    ],
  });

  // 3. Scheme policy: HTTP non-localhost rejected, localhost allowed when dev flag enabled
  const httpBank = extractCanonicalOrigin("http://bank.example/login", { allowDevLocalhost: true });
  assert.equal(httpBank.ok, false);
  if (!httpBank.ok) assert.equal(httpBank.errorCode, "INSECURE_SCHEME");
  const httpLocal = extractCanonicalOrigin("http://localhost/login", { allowDevLocalhost: true });
  assert.equal(httpLocal.ok, true);
  assertTraceValidates({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-origin-scheme-01",
    model: "LocalPassOriginReplay",
    feature: "origin-replay",
    events: [
      {
        step: 0,
        action: "AdmitRequest",
        decision: "reject",
        logicalTime: 0,
        ids: { peerId: "paired1", reqId: "1", originId: "origin-http", targetId: "origin-http" },
        params: { noiseAuth: true },
      },
      { step: 1, action: "Tick", decision: "noop", logicalTime: 1 },
      {
        step: 2,
        action: "AdmitRequest",
        decision: "allow",
        logicalTime: 1,
        ids: { peerId: "paired1", reqId: "1", originId: "origin-localhost", targetId: "origin-localhost" },
        params: { noiseAuth: true },
      },
    ],
  });
});
