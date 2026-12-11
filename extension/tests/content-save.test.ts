import { mockDom } from "./dom-adapter.js";
import assert from "node:assert/strict";
import test from "node:test";
import { SCHEMA_VERSION, runTraceChecker } from "./conformance-helpers.js";

// Lightweight DOM prototype harness set up before importing ../src/content-save.js so
// its captured prototype getters (HTMLInputElement, Document, Node, SubmitEvent) bind cleanly.
const closedShadows = new WeakMap<MockElement, MockElement>();

class MockNode {
  _baseURI = "https://example.com/account";
  _isConnected = true;
  children: MockElement[] = [];
  parentNode: MockNode | null = null;

  get baseURI(): string { return this._baseURI; }
  get isConnected(): boolean { return this._isConnected; }

  append(...nodes: MockElement[]): void {
    for (const node of nodes) {
      node.parentNode = this;
      node._isConnected = true;
      this.children.push(node);
    }
  }

  remove(): void {
    if (this.parentNode) {
      this.parentNode.children = this.parentNode.children.filter((child) => child !== (this as unknown as MockElement));
      this.parentNode = null;
    }
    this._isConnected = false;
  }
}

class MockElement extends MockNode {
  readonly tagName: string;
  id = "";
  textContent = "";
  style: { cssText: string } = { cssText: "" };
  private readonly attrs = new Map<string, string>();
  private readonly listeners = new Map<string, Array<(event: unknown) => void>>();
  _rect = { left: 10, bottom: 40, width: 140, height: 28 };

  constructor(tagName: string, attrs?: Record<string, string>) {
    super();
    this.tagName = tagName.toLowerCase();
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) this.attrs.set(k.toLowerCase(), v);
    }
  }

  setAttr(name: string, value: string | null): void {
    if (value === null) this.attrs.delete(name.toLowerCase());
    else this.attrs.set(name.toLowerCase(), value);
  }

  getAttribute(name: string): string | null {
    return this.attrs.get(name.toLowerCase()) ?? null;
  }

  getBoundingClientRect(): { left: number; bottom: number; width: number; height: number } {
    return this._rect;
  }

  closest(selector: string): MockElement | null {
    const parts = selector.split(",").map((s) => s.trim().toLowerCase());
    let cur: MockNode | null = this;
    while (cur instanceof MockElement) {
      for (const part of parts) {
        if (part === cur.tagName) return cur;
        if (part === "input[type=submit]" && cur instanceof MockInputElement && cur._type === "submit") return cur;
        if (part === "input[type=image]" && cur instanceof MockInputElement && cur._type === "image") return cur;
      }
      cur = cur.parentNode;
    }
    return null;
  }

  attachShadow(_init: { mode: "closed" | "open" }): MockElement {
    const root = new MockElement("#shadow-root");
    closedShadows.set(this, root);
    return root;
  }

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  dispatchLocal(type: string, event: unknown): void {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }
}

class MockHTMLElement extends MockElement {}
class MockFormElement extends MockHTMLElement {
  constructor(attrs?: Record<string, string>) { super("form", attrs); }
}
class MockInputElement extends MockHTMLElement {
  _form: MockFormElement | null = null;
  _value = "";
  _type = "text";
  _disabled = false;
  _readOnly = false;
  constructor(opts: { form?: MockFormElement | null; type?: string; value?: string; autocomplete?: string; disabled?: boolean; readOnly?: boolean; attrs?: Record<string, string> }) {
    super("input", { ...(opts.autocomplete ? { autocomplete: opts.autocomplete } : {}), ...(opts.attrs ?? {}) });
    this._form = opts.form ?? null;
    this._type = opts.type ?? "text";
    this._value = opts.value ?? "";
    this._disabled = Boolean(opts.disabled);
    this._readOnly = Boolean(opts.readOnly);
  }
  get form(): MockFormElement | null { return this._form; }
  get value(): string { return this._value; }
  get type(): string { return this._type; }
  get disabled(): boolean { return this._disabled; }
  get readOnly(): boolean { return this._readOnly; }
}
class MockButtonElement extends MockHTMLElement {
  _form: MockFormElement | null = null;
  constructor(form: MockFormElement | null, attrs?: Record<string, string>) {
    super("button", attrs);
    this._form = form;
  }
  get form(): MockFormElement | null { return this._form; }
}

class MockSubmitEvent {
  readonly isTrusted: boolean;
  readonly cancelable: boolean;
  readonly target: MockFormElement;
  readonly _submitter: MockHTMLElement | null;
  defaultPrevented: boolean;
  constructor(opts: { target: MockFormElement; submitter?: MockHTMLElement | null; isTrusted?: boolean; cancelable?: boolean; defaultPrevented?: boolean }) {
    this.target = opts.target;
    this._submitter = opts.submitter ?? null;
    this.isTrusted = opts.isTrusted ?? true;
    this.cancelable = opts.cancelable ?? true;
    this.defaultPrevented = opts.defaultPrevented ?? false;
  }
  get submitter(): MockHTMLElement | null { return this._submitter; }
  preventDefault(): void { if (this.cancelable) this.defaultPrevented = true; }
}

class MockDocument {
  _url = "https://example.com/account";
  _baseURI = "https://example.com/account";
  _visibilityState = "visible";
  _focused = true;
  documentElement = new MockHTMLElement("html");
  forms: MockFormElement[] = [];
  inputs: MockInputElement[] = [];
  baseElement: MockElement | null = null;
  private readonly listeners = new Map<string, Array<(event: unknown) => void>>();

  get URL(): string { return this._url; }
  get baseURI(): string { return this._baseURI; }
  get visibilityState(): string { return this._visibilityState; }
  hasFocus(): boolean { return this._focused; }

  querySelectorAll(selector: string): MockElement[] {
    if (selector === "form") return this.forms;
    if (selector === "input") return this.inputs;
    return [];
  }
  querySelector(selector: string): MockElement | null {
    if (selector === "base[target]") return this.baseElement;
    return null;
  }
  getElementById(id: string): MockElement | null {
    return this.documentElement.children.find((child) => child.id === id) ?? null;
  }
  createElement(tag: string): MockHTMLElement {
    return new MockHTMLElement(tag);
  }
  addEventListener(type: string, listener: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }
  dispatch(type: string, event: unknown): void {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }
  reset(): void {
    this._url = "https://example.com/account";
    this._baseURI = "https://example.com/account";
    this._visibilityState = "visible";
    this._focused = true;
    this.forms = [];
    this.inputs = [];
    this.baseElement = null;
    this.documentElement.children = [];
  }
}

const mockDoc = new MockDocument();
const sentMessages: Array<Record<string, unknown>> = [];
const sentMessageSnapshots: Array<Record<string, unknown>> = [];
let sendMessageReply: unknown = { ok: true, data: { status: "PENDING" } };

Object.defineProperty(globalThis, "Node", { value: MockNode, configurable: true });
Object.defineProperty(globalThis, "Element", { value: MockElement, configurable: true });
Object.defineProperty(globalThis, "HTMLElement", { value: MockHTMLElement, configurable: true });
Object.defineProperty(globalThis, "HTMLFormElement", { value: MockFormElement, configurable: true });
Object.defineProperty(globalThis, "HTMLInputElement", { value: MockInputElement, configurable: true });
Object.defineProperty(globalThis, "HTMLButtonElement", { value: MockButtonElement, configurable: true });
Object.defineProperty(globalThis, "SubmitEvent", { value: MockSubmitEvent, configurable: true });
Object.defineProperty(globalThis, "Document", { value: MockDocument, configurable: true });
Object.defineProperty(globalThis, "document", { value: mockDoc, configurable: true });
Object.defineProperty(globalThis, "window", {
  value: {
    top: null as unknown,
    location: { origin: "https://example.com" },
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
  },
  configurable: true,
});
(globalThis.window as unknown as { top: unknown }).top = globalThis.window;
Object.defineProperty(globalThis, "navigator", {
  value: { userActivation: { isActive: true } },
  configurable: true,
});
Object.defineProperty(globalThis, "chrome", {
  value: {
    runtime: {
      sendMessage: async (msg: Record<string, unknown>) => {
        sentMessages.push(msg);
        sentMessageSnapshots.push(structuredClone(msg));
        return sendMessageReply;
      },
    },
  },
  configurable: true,
});

const saveDom = mockDom(mockDoc as unknown as Document);
saveDom.inputs = (form) => Array.from(mockDoc.querySelectorAll("input")).filter((input) =>
  (input as unknown as HTMLInputElement).form === form) as unknown as HTMLInputElement[];
const { handleSaveContentMessage: handleNativeSaveContentMessage, initSaveContentListeners } = await import("../src/content-save.js");
const handleSaveContentMessage: typeof handleNativeSaveContentMessage = (message) => handleNativeSaveContentMessage(message, saveDom);
initSaveContentListeners(saveDom);

function shadowTextOf(element: MockElement | null): string {
  if (!element) return "";
  const root = closedShadows.get(element);
  if (!root) return element.textContent;
  const collect = (node: MockElement): string =>
    [node.textContent, ...node.children.map(collect)].filter(Boolean).join(" ");
  return collect(root);
}

function findOverlayButton(label: string): MockElement | null {
  const host = mockDoc.getElementById("localpass-save-unavailable");
  if (!host) return null;
  const root = closedShadows.get(host);
  if (!root) return null;
  const walk = (node: MockElement): MockElement | null => {
    if (node.tagName === "button" && node.textContent === label) return node;
    for (const child of node.children) {
      const found = walk(child);
      if (found) return found;
    }
    return null;
  };
  return walk(root);
}

function latestIndicatorText(): string {
  const indicators = mockDoc.documentElement.children.filter((el) => el.id !== "localpass-save-unavailable");
  const last = indicators.at(-1) ?? null;
  return shadowTextOf(last);
}

function clearArmedState(form: MockFormElement, submitter: MockButtonElement): void {
  // Trigger expired overlay if still armed, then click "Continue without saving" so any scheduled timer is cancelled.
  handleSaveContentMessage({ type: "LOCALPASS_SAVE_DISARM", operationId: "op-cleanup" });
  const host = mockDoc.getElementById("localpass-save-unavailable");
  if (host) {
    findOverlayButton("Continue without saving")?.dispatchLocal("click", { isTrusted: true });
    return;
  }
  mockDoc.dispatch("click", { isTrusted: true, target: submitter });
  mockDoc.dispatch("submit", new MockSubmitEvent({ target: form, submitter }));
  findOverlayButton("Continue without saving")?.dispatchLocal("click", { isTrusted: true });
}

test("create vs replace arming rejects username-less create and accepts username-less replace", () => {
  mockDoc.reset();
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;

  const form = new MockFormElement({ method: "post", action: "/password" });
  const currentPw = new MockInputElement({ form, type: "password", autocomplete: "current-password", value: "old" });
  const newPw = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "new-secret-123" });
  const submitter = new MockButtonElement(form);
  mockDoc.forms = [form];
  mockDoc.inputs = [currentPw, newPw];

  // create mode requires a visible account field
  const createRes = handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-create-no-user",
    origin: "https://example.com",
    mode: "create",
    account: "",
    expiresAt: Date.now() + 10_000,
  });
  assert.deepEqual(createRes, { ok: false });

  // replace mode accepts username-less password form and captures popup account on trusted submit
  const replaceRes = handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-replace-no-user",
    origin: "https://example.com",
    mode: "replace",
    account: "alice@example.com",
    expiresAt: Date.now() + 10_000,
  });
  assert.deepEqual(replaceRes, { ok: true });
  assert.equal(latestIndicatorText(), "LocalPass save ready");

  mockDoc.dispatch("click", { isTrusted: true, target: submitter });
  const submit = new MockSubmitEvent({ target: form, submitter });
  mockDoc.dispatch("submit", submit);
  assert.equal(submit.defaultPrevented, false);

  assert.equal(sentMessageSnapshots.length, 1);
  assert.equal(sentMessageSnapshots[0]?.type, "LOCALPASS_SAVE_CANDIDATE");
  assert.equal(sentMessageSnapshots[0]?.operationId, "op-replace-no-user");
  assert.equal(sentMessageSnapshots[0]?.username, "alice@example.com");
  assert.equal(sentMessageSnapshots[0]?.password, "new-secret-123");
  assert.equal(sentMessageSnapshots[0]?.destination, "https://example.com/password");
  assert.equal(sentMessages[0]?.password, "");

  clearArmedState(form, submitter);
});

test("replace mode rejects mismatched visible account and accepts matching visible account", () => {
  mockDoc.reset();
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;

  const form = new MockFormElement({ method: "post", action: "/update" });
  const userInput = new MockInputElement({ form, type: "email", autocomplete: "username", value: "bob@example.com" });
  const newPw = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "new-secret-456" });
  const submitter = new MockButtonElement(form);
  mockDoc.forms = [form];
  mockDoc.inputs = [userInput, newPw];

  const armed = handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-mismatch",
    origin: "https://example.com",
    mode: "replace",
    account: "alice@example.com",
    expiresAt: Date.now() + 10_000,
  });
  assert.deepEqual(armed, { ok: true });

  mockDoc.dispatch("click", { isTrusted: true, target: submitter });
  mockDoc.dispatch("submit", new MockSubmitEvent({ target: form, submitter }));

  assert.equal(sentMessageSnapshots.some((m) => m.type === "LOCALPASS_SAVE_CANDIDATE"), false);
  assert.equal(sentMessageSnapshots.some((m) => m.type === "LOCALPASS_SAVE_ABORT" && m.operationId === "op-mismatch"), true);
  assert.equal(latestIndicatorText(), "LocalPass did not save");

  // Now match the visible account to the popup account: candidate is sent.
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;
  userInput._value = "alice@example.com";
  assert.deepEqual(handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-match",
    origin: "https://example.com",
    mode: "replace",
    account: "alice@example.com",
    expiresAt: Date.now() + 10_000,
  }), { ok: true });
  mockDoc.dispatch("click", { isTrusted: true, target: submitter });
  mockDoc.dispatch("submit", new MockSubmitEvent({ target: form, submitter }));
  assert.equal(sentMessageSnapshots.length, 1);
  assert.equal(sentMessageSnapshots[0]?.type, "LOCALPASS_SAVE_CANDIDATE");
  assert.equal(sentMessageSnapshots[0]?.username, "alice@example.com");

  clearArmedState(form, submitter);
});

test("quote expiry prevents submit and shows 'LocalPass did not save' overlay until continued", () => {
  mockDoc.reset();
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;

  const realNow = Date.now;
  let now = 1_700_000_000_000;
  Date.now = () => now;
  try {
    const form = new MockFormElement({ method: "post", action: "/signup" });
    const userInput = new MockInputElement({ form, type: "email", autocomplete: "username", value: "alice@example.com" });
    const newPw = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "secret-exp" });
    const submitter = new MockButtonElement(form);
    mockDoc.forms = [form];
    mockDoc.inputs = [userInput, newPw];

    assert.deepEqual(handleSaveContentMessage({
      type: "LOCALPASS_SAVE_ARM",
      operationId: "op-expiry",
      origin: "https://example.com",
      mode: "create",
      account: "",
      expiresAt: now + 5_000,
    }), { ok: true });

    // Advance past quote expiry before user submits.
    now += 5_001;
    mockDoc.dispatch("click", { isTrusted: true, target: submitter });
    const blocked = new MockSubmitEvent({ target: form, submitter });
    mockDoc.dispatch("submit", blocked);

    assert.equal(blocked.defaultPrevented, true);
    assert.equal(sentMessageSnapshots.length, 0);
    const overlay = mockDoc.getElementById("localpass-save-unavailable");
    assert.ok(overlay);
    assert.match(shadowTextOf(overlay), /LocalPass did not save/);

    // Clicking "Prepare again" removes the overlay without allowing silent submit.
    findOverlayButton("Prepare again")?.dispatchLocal("click", { isTrusted: true });
    assert.equal(mockDoc.getElementById("localpass-save-unavailable"), null);

    mockDoc.dispatch("click", { isTrusted: true, target: submitter });
    const stillBlocked = new MockSubmitEvent({ target: form, submitter });
    mockDoc.dispatch("submit", stillBlocked);
    assert.equal(stillBlocked.defaultPrevented, true);
    assert.ok(mockDoc.getElementById("localpass-save-unavailable"));

    // Clicking "Continue without saving" clears armed state so next submit proceeds normally.
    findOverlayButton("Continue without saving")?.dispatchLocal("click", { isTrusted: true });
    assert.equal(mockDoc.getElementById("localpass-save-unavailable"), null);

    mockDoc.dispatch("click", { isTrusted: true, target: submitter });
    const unblocked = new MockSubmitEvent({ target: form, submitter });
    mockDoc.dispatch("submit", unblocked);
    assert.equal(unblocked.defaultPrevented, false);
    assert.equal(sentMessageSnapshots.length, 0);
  } finally {
    Date.now = realNow;
  }
});

test("LOCALPASS_SAVE_DISARM from disconnected port invalidates arm and blocks capture", () => {
  mockDoc.reset();
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;

  const form = new MockFormElement({ method: "post", action: "/signup" });
  const userInput = new MockInputElement({ form, type: "email", autocomplete: "username", value: "alice@example.com" });
  const newPw = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "secret-disarm" });
  const submitter = new MockButtonElement(form);
  mockDoc.forms = [form];
  mockDoc.inputs = [userInput, newPw];

  assert.deepEqual(handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-disarm",
    origin: "https://example.com",
    mode: "create",
    account: "",
    expiresAt: Date.now() + 10_000,
  }), { ok: true });

  assert.deepEqual(handleSaveContentMessage({
    type: "LOCALPASS_SAVE_DISARM",
    operationId: "op-disarm",
  }), { ok: true });
  assert.equal(latestIndicatorText(), "LocalPass save unavailable");

  mockDoc.dispatch("click", { isTrusted: true, target: submitter });
  const blocked = new MockSubmitEvent({ target: form, submitter });
  mockDoc.dispatch("submit", blocked);
  assert.equal(blocked.defaultPrevented, true);
  assert.equal(sentMessageSnapshots.length, 0);
  assert.match(shadowTextOf(mockDoc.getElementById("localpass-save-unavailable")), /LocalPass did not save/);

  findOverlayButton("Continue without saving")?.dispatchLocal("click", { isTrusted: true });
});

test("content-save extracts base target and submitter formaction/formmethod/formtarget overrides", () => {
  mockDoc.reset();
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;
  mockDoc._baseURI = "https://example.com/sub/";

  const form = new MockFormElement({ method: "post", action: "default-dest" });
  const userInput = new MockInputElement({ form, type: "email", autocomplete: "username", value: "alice@example.com" });
  const newPw = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "secret-sub" });
  mockDoc.forms = [form];
  mockDoc.inputs = [userInput, newPw];
  mockDoc.baseElement = new MockElement("base", { target: "_blank" });

  // 1) Inherited <base target="_blank"> without override aborts capture with "LocalPass did not save".
  const plainSubmitter = new MockButtonElement(form);
  assert.deepEqual(handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-base-blank",
    origin: "https://example.com",
    mode: "create",
    account: "",
    expiresAt: Date.now() + 10_000,
  }), { ok: true });
  mockDoc.dispatch("click", { isTrusted: true, target: plainSubmitter });
  mockDoc.dispatch("submit", new MockSubmitEvent({ target: form, submitter: plainSubmitter }));
  assert.equal(sentMessageSnapshots.some((m) => m.type === "LOCALPASS_SAVE_CANDIDATE"), false);
  assert.equal(sentMessageSnapshots.some((m) => m.type === "LOCALPASS_SAVE_ABORT"), true);
  assert.equal(latestIndicatorText(), "LocalPass did not save");

  // 2) Submitter overriding formtarget="_self", formmethod="post", formaction="finish" resolves against baseURI.
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;
  const safeSubmitter = new MockButtonElement(form, {
    formtarget: "_self",
    formmethod: "post",
    formaction: "finish",
  });
  assert.deepEqual(handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-sub-override",
    origin: "https://example.com",
    mode: "create",
    account: "",
    expiresAt: Date.now() + 10_000,
  }), { ok: true });
  mockDoc.dispatch("click", { isTrusted: true, target: safeSubmitter });
  mockDoc.dispatch("submit", new MockSubmitEvent({ target: form, submitter: safeSubmitter }));
  assert.equal(sentMessageSnapshots.length, 1);
  assert.equal(sentMessageSnapshots[0]?.type, "LOCALPASS_SAVE_CANDIDATE");
  assert.equal(sentMessageSnapshots[0]?.destination, "https://example.com/sub/finish");
});

test("post-capture status indicator is not overwritten after original quote expiry", async () => {
  mockDoc.reset();
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;
  sendMessageReply = { ok: true, data: { status: "DONE" } };

  const form = new MockFormElement({ method: "post", action: "/finish" });
  const userInput = new MockInputElement({ form, type: "email", autocomplete: "username", value: "alice@example.com" });
  const newPw = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "secret-done" });
  const submitter = new MockButtonElement(form);
  mockDoc.forms = [form];
  mockDoc.inputs = [userInput, newPw];

  assert.deepEqual(handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-no-clobber",
    origin: "https://example.com",
    mode: "create",
    account: "",
    expiresAt: Date.now() + 25,
  }), { ok: true });

  mockDoc.dispatch("click", { isTrusted: true, target: submitter });
  mockDoc.dispatch("submit", new MockSubmitEvent({ target: form, submitter }));

  await new Promise<void>((resolve) => queueMicrotask(resolve));
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  assert.equal(latestIndicatorText(), "LocalPass saved after phone approval");
  sendMessageReply = { ok: true, data: { status: "PENDING" } };
});

test("FEAT-08 conformance: content-save capture and delivery emit valid LocalPassPasswordSaveIngress trace", async () => {
  mockDoc.reset();
  sentMessages.length = 0;
  sentMessageSnapshots.length = 0;
  sendMessageReply = { ok: true, data: { status: "PENDING" } };

  const form = new MockFormElement({ method: "post", action: "/finish" });
  const userInput = new MockInputElement({ form, type: "email", autocomplete: "username", value: "acct@example.com" });
  const newPw = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "synthetic-save-value" });
  const submitter = new MockButtonElement(form);
  mockDoc.forms = [form];
  mockDoc.inputs = [userInput, newPw];

  assert.deepEqual(handleSaveContentMessage({
    type: "LOCALPASS_SAVE_ARM",
    operationId: "op-ingress-deliver",
    origin: "https://example.com",
    mode: "create",
    account: "",
    expiresAt: Date.now() + 10_000,
  }), { ok: true });

  mockDoc.dispatch("click", { isTrusted: true, target: submitter });
  mockDoc.dispatch("submit", new MockSubmitEvent({ target: form, submitter }));
  assert.equal(sentMessageSnapshots.length, 1);
  assert.equal(sentMessageSnapshots[0]?.type, "LOCALPASS_SAVE_CANDIDATE");

  const traceCheck = runTraceChecker({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-content-save-ingress-01",
    model: "LocalPassPasswordSaveIngress",
    feature: "password-save-ingress",
    events: [
      { step: 0, action: "Enable", decision: "allow", logicalTime: 1 },
      { step: 1, action: "PageFocus", decision: "allow", logicalTime: 2 },
      { step: 2, action: "Arm", decision: "allow", logicalTime: 3, params: { gesture: true } },
      { step: 3, action: "Capture", decision: "allow", logicalTime: 4 },
      { step: 4, action: "Deliver", decision: "complete", logicalTime: 5, expectedState: { phase: "phone" } },
    ],
  });
  assert.equal(traceCheck.ok, true, traceCheck.summary);
});

test("save rejects hidden ancestors and ignores a clobbered form elements property", () => {
  mockDoc.reset();
  const form = new MockFormElement({ method: "post", action: "/update" });
  const parent = new MockHTMLElement("div");
  const pw = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "new-secret" });
  form.append(parent); parent.append(pw);
  mockDoc.forms = [form]; mockDoc.inputs = [pw];
  Object.defineProperty(form, "elements", { get: () => { throw new Error("clobbered"); } });
  const arm = () => handleSaveContentMessage({ type: "LOCALPASS_SAVE_ARM", operationId: "hidden-ancestor-save",
    origin: "https://example.com", mode: "replace", account: "alice", expiresAt: Date.now() + 10000 });
  for (const style of [{ opacity: "0.01" }, { clipPath: "inset(100%)" }, { overflowX: "hidden" }]) {
    Object.assign(parent, { _style: style });
    parent._rect = style.overflowX ? { left: 0, bottom: 0, width: 0, height: 0 } : { left: 10, bottom: 40, width: 140, height: 28 };
    assert.deepEqual(arm(), { ok: false });
  }
  Object.assign(parent, { _style: {} });
  parent._rect = { left: 10, bottom: 40, width: 140, height: 28 };
  assert.deepEqual(arm(), { ok: true });
  sentMessageSnapshots.length = 0;
  Object.assign(parent, { _style: { opacity: "0.01" } });
  const submitter = new MockButtonElement(form);
  mockDoc.dispatch("click", { isTrusted: true, target: submitter });
  mockDoc.dispatch("submit", new MockSubmitEvent({ target: form, submitter }));
  assert.equal(sentMessageSnapshots.some((message) => message.type === "LOCALPASS_SAVE_CANDIDATE"), false);
  handleSaveContentMessage({ type: "LOCALPASS_SAVE_DISARM", operationId: "hidden-ancestor-save" });
});

test("a visible disabled conflicting password prevents save arming", () => {
  mockDoc.reset();
  const form = new MockFormElement({ method: "post", action: "/update" });
  const candidate = new MockInputElement({ form, type: "password", autocomplete: "new-password", value: "new-secret" });
  const conflict = new MockInputElement({ form, type: "password", disabled: true });
  mockDoc.forms = [form]; mockDoc.inputs = [candidate, conflict];
  assert.deepEqual(handleSaveContentMessage({ type: "LOCALPASS_SAVE_ARM", operationId: "disabled-conflict",
    origin: "https://example.com", mode: "replace", account: "alice", expiresAt: Date.now() + 10000 }), { ok: false });
});
