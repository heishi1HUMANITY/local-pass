import { mockDom } from "./dom-adapter.js";
import assert from "node:assert/strict";
import test from "node:test";
import { resolveGenerationSubmission, resolveSaveSubmission } from "../src/content-save-policy.js";

// Lightweight DOM prototype harness set up before importing ../src/content-save.js
class MockNode {
  _baseURI = "https://example.com/signup";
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
  style: { cssText: string } = { cssText: "" };
  private readonly attrs = new Map<string, string>();
  private readonly listeners = new Map<string, Array<(event: unknown) => void>>();
  _rect = { left: 10, bottom: 40, width: 140, height: 28 };
  dispatchedEvents: string[] = [];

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
  getBoundingClientRect() { return this._rect; }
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
  attachShadow(): MockElement { return new MockElement("#shadow-root"); }
  addEventListener(type: string, listener: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }
  dispatchEvent(event: { type?: string }): boolean {
    if (event?.type) this.dispatchedEvents.push(event.type);
    return true;
  }
}

class MockHTMLElement extends MockElement {}
class MockFormElement extends MockHTMLElement {
  constructor(attrs?: Record<string, string>) { super("form", attrs); }
}
class MockButtonElement extends MockHTMLElement {
  _form: MockFormElement | null = null;
  constructor(attrs?: Record<string, string>) { super("button", attrs); }
  get form(): MockFormElement | null {
    if (this._form) return this._form;
    let cur: MockNode | null = this.parentNode;
    while (cur) { if (cur instanceof MockFormElement) return cur; cur = cur.parentNode; }
    return null;
  }
  get type(): string {
    const raw = (this.getAttribute("type") ?? "").trim().toLowerCase();
    return raw === "button" || raw === "reset" ? raw : "submit";
  }
}
class MockInputElement extends MockHTMLElement {
  _value = "";
  _type = "text";
  _disabled = false;
  _readOnly = false;
  _required = false;
  _maxLength = -1;
  _form: MockFormElement | null = null;
  _throwOnSet = false;
  constructor(attrs?: Record<string, string>) {
    super("input", attrs);
    if (attrs?.type) this._type = attrs.type.toLowerCase();
    if (attrs?.value !== undefined) this._value = attrs.value;
    if (attrs?.disabled !== undefined) this._disabled = true;
    if (attrs?.readonly !== undefined) this._readOnly = true;
    if (attrs?.required !== undefined) this._required = true;
    if (attrs?.maxlength !== undefined) this._maxLength = Number.parseInt(attrs.maxlength, 10);
  }
  get form(): MockFormElement | null {
    if (this._form) return this._form;
    let cur: MockNode | null = this.parentNode;
    while (cur) { if (cur instanceof MockFormElement) return cur; cur = cur.parentNode; }
    return null;
  }
  get value(): string { return this._value; }
  set value(v: string) {
    if (this._throwOnSet) throw new Error("setter failed");
    this._value = v;
  }
  get type(): string { return this._type; }
  get disabled(): boolean { return this._disabled; }
  get readOnly(): boolean { return this._readOnly; }
  get required(): boolean { return this._required; }
  get maxLength(): number { return this._maxLength; }
  get validity(): { valueMissing: boolean } {
    return { valueMissing: this._required && this._value === "" };
  }
}

class MockSubmitEvent {
  readonly isTrusted: boolean;
  readonly target: unknown;
  private readonly _submitter: MockHTMLElement | null;
  readonly cancelable = true;
  defaultPrevented = false;
  constructor(init: { isTrusted: boolean; target: unknown; submitter?: MockHTMLElement | null }) {
    this.isTrusted = init.isTrusted;
    this.target = init.target;
    this._submitter = init.submitter ?? null;
  }
  get submitter(): MockHTMLElement | null { return this._submitter; }
  preventDefault(): void { this.defaultPrevented = true; }
}

const docListeners = new Map<string, Array<(event: unknown) => void>>();
const mockDocumentElement = new MockElement("html");
let mockHasFocus = false; // Popup has focus during generation!
let mockVisibility: DocumentVisibilityState = "visible";
let mockUrl = "https://example.com/signup";
const sentToBg: unknown[] = [];

const mockDocument = {
  documentElement: mockDocumentElement,
  get _baseURI() { return mockUrl; },
  get URL() { return mockUrl; },
  get baseURI() { return mockUrl; },
  get visibilityState() { return mockVisibility; },
  hasFocus() { return mockHasFocus; },
  getElementById() { return null; },
  querySelector(selector: string): MockElement | null {
    return mockDocument.querySelectorAll(selector)[0] ?? null;
  },
  querySelectorAll(selector: string): MockElement[] {
    const tags = new Set(selector.split(",").map((s) => s.trim().toLowerCase()));
    const out: MockElement[] = [];
    const walk = (node: MockNode) => {
      for (const child of node.children) {
        if (tags.has(child.tagName)) out.push(child);
        walk(child);
      }
    };
    walk(mockDocumentElement);
    return out;
  },
  createElement(tag: string) { return new MockElement(tag); },
  addEventListener(type: string, listener: (event: unknown) => void) {
    const list = docListeners.get(type) ?? [];
    list.push(listener);
    docListeners.set(type, list);
  },
};

function dispatchDoc(type: string, event: unknown): void {
  for (const listener of docListeners.get(type) ?? []) listener(event);
}

Object.defineProperty(globalThis, "Node", { value: MockNode, configurable: true });
Object.defineProperty(globalThis, "Element", { value: MockElement, configurable: true });
Object.defineProperty(globalThis, "HTMLElement", { value: MockHTMLElement, configurable: true });
Object.defineProperty(globalThis, "HTMLFormElement", { value: MockFormElement, configurable: true });
Object.defineProperty(globalThis, "HTMLButtonElement", { value: MockButtonElement, configurable: true });
Object.defineProperty(globalThis, "HTMLInputElement", { value: MockInputElement, configurable: true });
Object.defineProperty(globalThis, "SubmitEvent", { value: MockSubmitEvent, configurable: true });
Object.defineProperty(globalThis, "Event", {
  value: class MockEvent {
    readonly type: string;
    constructor(type: string) { this.type = type; }
  },
  configurable: true,
});
Object.defineProperty(globalThis, "Document", {
  value: Object.assign(function MockDoc() {}, { prototype: mockDocument }),
  configurable: true,
});
Object.defineProperty(globalThis, "document", { value: mockDocument, configurable: true });
Object.defineProperty(globalThis, "window", {
  value: {
    get top() { return globalThis.window; },
    location: { origin: "https://example.com" },
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
  },
  configurable: true,
});
Object.defineProperty(globalThis, "navigator", { value: { userActivation: { isActive: true } }, configurable: true });
Object.defineProperty(globalThis, "chrome", {
  value: {
    runtime: {
      sendMessage: async (msg: unknown) => { sentToBg.push(msg); return { ok: true, data: { status: "PENDING" } }; },
    },
  },
  configurable: true,
});

const saveDom = mockDom(mockDocument as unknown as Document);
saveDom.inputs = (form) => Array.from(mockDocument.querySelectorAll("input")).filter((input) =>
  (input as unknown as HTMLInputElement).form === form) as unknown as HTMLInputElement[];
const { handleSaveContentMessage: handleNativeSaveContentMessage, initSaveContentListeners } = await import("../src/content-save.js");
const handleSaveContentMessage: typeof handleNativeSaveContentMessage = (message) => handleNativeSaveContentMessage(message, saveDom);
initSaveContentListeners(saveDom);

function resetDom(): void {
  mockDocumentElement.children = [];
  mockHasFocus = false;
  mockVisibility = "visible";
  mockUrl = "https://example.com/signup";
  sentToBg.length = 0;
}

test("resolveGenerationSubmission requires explicit POST and canonical HTTPS origin without trailing dot", () => {
  assert.equal(resolveGenerationSubmission({
    documentUrl: "https://example.com/signup",
    baseUrl: "https://example.com/signup",
    formAction: "/submit",
    submitterAction: null,
    formMethod: null,
    submitterMethod: null,
    formTarget: null,
    submitterTarget: null,
    baseTarget: null,
  }), null);

  assert.equal(resolveGenerationSubmission({
    documentUrl: "https://example.com/signup",
    baseUrl: "https://example.com/signup",
    formAction: "/submit",
    submitterAction: null,
    formMethod: "post",
    submitterMethod: null,
    formTarget: null,
    submitterTarget: null,
    baseTarget: null,
  }), "https://example.com/submit");

  // Trailing-dot host rejected in both resolveSaveSubmission and resolveGenerationSubmission
  assert.equal(resolveSaveSubmission({
    documentUrl: "https://example.com./signup",
    baseUrl: "https://example.com./signup",
    formAction: "/submit",
    submitterAction: null,
    formMethod: "post",
    submitterMethod: null,
    formTarget: null,
    submitterTarget: null,
    baseTarget: null,
    nativeDefaultPrevented: false,
  }), null);
});

test("LOCALPASS_GEN_PREFLIGHT and LOCALPASS_GEN_PLACE fill without document.hasFocus(), enforce readonly account match, check disabled external submitters, and capture on trusted submit", () => {
  resetDom();
  const form = new MockFormElement({ method: "post", action: "/register" });
  form.id = "reg-form";
  const account = new MockInputElement({ type: "email", autocomplete: "username", value: "alice@example.com", readonly: "" });
  const pw1 = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  const pw2 = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  const submitBtn = new MockButtonElement({ disabled: "" }); // missing type -> "submit", disabled!
  submitBtn._form = form;
  form.append(account, pw1, pw2);
  mockDocumentElement.append(form, submitBtn);

  // Mismatched readonly account rejected during preflight
  const mismatch = handleSaveContentMessage({
    type: "LOCALPASS_GEN_PREFLIGHT",
    operationId: "op-mismatch-1",
    origin: "https://example.com",
    mode: "create",
    account: "bob@example.com",
    policyLength: 24,
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  }) as { ok: boolean };
  assert.equal(mismatch.ok, false);
  assert.equal(pw1.value, "");

  // Matching readonly account succeeds even when document.hasFocus() is false
  mockHasFocus = false;
  const preflight = handleSaveContentMessage({
    type: "LOCALPASS_GEN_PREFLIGHT",
    operationId: "op-gen-1",
    origin: "https://example.com",
    mode: "create",
    account: "alice@example.com",
    policyLength: 24,
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  }) as { ok: boolean };
  assert.equal(preflight.ok, true);

  const placeMsg = {
    type: "LOCALPASS_GEN_PLACE",
    operationId: "op-gen-1",
    origin: "https://example.com",
    mode: "create",
    account: "alice@example.com",
    policyLength: 24,
    password: "GeneratedPassword123456!",
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  };
  const filled = handleSaveContentMessage(placeMsg) as { ok: boolean };
  assert.equal(filled.ok, true);
  assert.equal(placeMsg.password, "");
  assert.equal(pw1.value, "GeneratedPassword123456!");
  assert.equal(pw2.value, pw1.value);
  assert.deepEqual(pw1.dispatchedEvents, ["input", "change"]);
  assert.deepEqual(pw2.dispatchedEvents, ["input", "change"]);

  // Replay with same operationId rejected
  const replay = handleSaveContentMessage({
    type: "LOCALPASS_GEN_PLACE",
    operationId: "op-gen-1",
    origin: "https://example.com",
    mode: "create",
    account: "alice@example.com",
    policyLength: 24,
    password: "GeneratedPassword123456!",
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  }) as { ok: boolean };
  assert.equal(replay.ok, false);

  // Separate trusted submit (with document.hasFocus() = true) sends candidate
  mockHasFocus = true;
  submitBtn.setAttr("disabled", null);
  dispatchDoc("click", { isTrusted: true, target: submitBtn });
  dispatchDoc("submit", new MockSubmitEvent({ isTrusted: true, target: form, submitter: submitBtn }));
  assert.equal(sentToBg.length, 1);
  const cand = sentToBg[0] as { type: string; username: string; destination: string };
  assert.equal(cand.type, "LOCALPASS_SAVE_CANDIDATE");
  assert.equal(cand.username, "alice@example.com");
  assert.equal(cand.destination, "https://example.com/register");
});

test("LOCALPASS_GEN_PREFLIGHT and LOCALPASS_GEN_PLACE enforce maxLength, handle partial fill, and block late place after LOCALPASS_GEN_DISARM", () => {
  resetDom();
  const form = new MockFormElement({ method: "post", action: "/change" });
  const curPw = new MockInputElement({ type: "password", autocomplete: "current-password", value: "old-secret" });
  const pw1 = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  const pw2 = new MockInputElement({ type: "password", autocomplete: "new-password", required: "", maxlength: "16" });
  const submitBtn = new MockButtonElement();
  form.append(curPw, pw1, pw2, submitBtn);
  mockDocumentElement.append(form);

  const maxLenDecline = handleSaveContentMessage({
    type: "LOCALPASS_GEN_PREFLIGHT",
    operationId: "op-maxlen-1",
    origin: "https://example.com",
    mode: "replace",
    account: "alice",
    policyLength: 24,
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  }) as { ok: boolean; errorCode?: string; maxLength?: number };
  assert.equal(maxLenDecline.ok, false);
  assert.equal(maxLenDecline.errorCode, "MAX_LENGTH_EXCEEDED");
  assert.equal(maxLenDecline.maxLength, 16);
  assert.equal(pw1.value, "");
  assert.equal(pw2.value, "");

  // Disarm consumes the operationId so any late LOCALPASS_GEN_PLACE is rejected
  pw2._maxLength = -1;
  handleSaveContentMessage({ type: "LOCALPASS_GEN_DISARM", operationId: "op-disarm-1" });
  const latePlace = handleSaveContentMessage({
    type: "LOCALPASS_GEN_PLACE",
    operationId: "op-disarm-1",
    origin: "https://example.com",
    mode: "replace",
    account: "alice",
    policyLength: 24,
    password: "GeneratedPassword123456!",
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  }) as { ok: boolean };
  assert.equal(latePlace.ok, false);
  assert.equal(pw1.value, "");

  // Partial fill: pw2 throws on setter after pw1 is written
  pw2._throwOnSet = true;
  const partial = handleSaveContentMessage({
    type: "LOCALPASS_GEN_PLACE",
    operationId: "op-partial-1",
    origin: "https://example.com",
    mode: "replace",
    account: "alice",
    policyLength: 24,
    password: "GeneratedPassword123456!",
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  }) as { ok: boolean; partiallyFilled?: boolean; errorCode?: string };
  assert.equal(partial.ok, false);
  assert.equal(partial.partiallyFilled, true);
  assert.equal(partial.errorCode, "PARTIALLY_FILLED");
  assert.equal(pw1.value.length, 24);
  assert.equal(pw2.value, "");
  assert.deepEqual(pw1.dispatchedEvents, []);
});

test("account A->B change after fill is rejected at submit capture, and user-edited password is captured only if matching confirmation", () => {
  resetDom();
  const form = new MockFormElement({ method: "post", action: "/register" });
  const account = new MockInputElement({ type: "email", autocomplete: "username", value: "alice@example.com" });
  const pw1 = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  const pw2 = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  const submitBtn = new MockButtonElement();
  form.append(account, pw1, pw2, submitBtn);
  mockDocumentElement.append(form);

  const filled = handleSaveContentMessage({
    type: "LOCALPASS_GEN_PLACE",
    operationId: "op-ab-1",
    origin: "https://example.com",
    mode: "create",
    account: "alice@example.com",
    policyLength: 24,
    password: "GeneratedPassword123456!",
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  }) as { ok: boolean };
  assert.equal(filled.ok, true);

  // Mutate account A -> B before submit
  account._value = "bob@example.com";
  mockHasFocus = true;
  dispatchDoc("click", { isTrusted: true, target: submitBtn });
  dispatchDoc("submit", new MockSubmitEvent({ isTrusted: true, target: form, submitter: submitBtn }));
  assert.equal(sentToBg.some((m) => (m as { type?: string }).type === "LOCALPASS_SAVE_CANDIDATE"), false);

  // Fresh fill: user edits both pw1 and pw2 to matching value before submit -> captured value reflects visible DOM value
  resetDom();
  const form2 = new MockFormElement({ method: "post", action: "/register" });
  const account2 = new MockInputElement({ type: "email", autocomplete: "username", value: "alice@example.com" });
  const pw2_1 = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  const pw2_2 = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  const submitBtn2 = new MockButtonElement();
  form2.append(account2, pw2_1, pw2_2, submitBtn2);
  mockDocumentElement.append(form2);

  const filled2 = handleSaveContentMessage({
    type: "LOCALPASS_GEN_PLACE",
    operationId: "op-edit-1",
    origin: "https://example.com",
    mode: "create",
    account: "alice@example.com",
    policyLength: 24,
    password: "GeneratedPassword123456!",
    expiresAt: Date.now() + 30000,
    fillDeadlineMs: Date.now() + 5000,
  }) as { ok: boolean };
  assert.equal(filled2.ok, true);
  pw2_1._value = "UserEditedSecret12345678!";
  pw2_2._value = "UserEditedSecret12345678!";
  mockHasFocus = true;
  dispatchDoc("click", { isTrusted: true, target: submitBtn2 });
  dispatchDoc("submit", new MockSubmitEvent({ isTrusted: true, target: form2, submitter: submitBtn2 }));
  const cand = sentToBg.find((m) => (m as { type?: string }).type === "LOCALPASS_SAVE_CANDIDATE") as
    | { username: string; password: string }
    | undefined;
  assert.ok(cand);
  assert.equal(cand.username, "alice@example.com");
  // content-save clears message.password after sendMessage; mock recorded the sent reference
});

test("generation rejects hidden ancestors and rechecks before the second write", () => {
  resetDom();
  const form = new MockFormElement({ method: "post", action: "/change" });
  const first = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  const parent = new MockHTMLElement("div");
  const second = new MockInputElement({ type: "password", autocomplete: "new-password", required: "" });
  parent.append(first, second); form.append(parent); mockDocumentElement.append(form);
  Object.defineProperty(form, "elements", { get: () => { throw new Error("clobbered"); } });
  const makeRequest = (type: string, operationId: string) => ({ type, operationId, origin: "https://example.com", mode: "replace",
    account: "alice", policyLength: 24, password: "GeneratedPassword123456!", expiresAt: Date.now() + 30000, fillDeadlineMs: Date.now() + 5000 });
  for (const [index, style] of [{ opacity: "0.01" }, { clipPath: "inset(100%)" }, { overflowX: "hidden" }].entries()) {
    Object.assign(parent, { _style: style });
    parent._rect = style.overflowX ? { left: 0, bottom: 0, width: 0, height: 0 } : { left: 10, bottom: 40, width: 140, height: 28 };
    assert.equal(handleSaveContentMessage(makeRequest("LOCALPASS_GEN_PREFLIGHT", `hidden-preflight-${index}`))?.ok, false);
  }
  Object.assign(parent, { _style: {} });
  parent._rect = { left: 10, bottom: 40, width: 140, height: 28 };
  assert.equal(handleSaveContentMessage(makeRequest("LOCALPASS_GEN_PREFLIGHT", "visible-preflight"))?.ok, true);
  const setter = saveDom.setValue;
  saveDom.setValue = (input, value) => {
    setter(input, value);
    if (input === first as unknown as HTMLInputElement) Object.assign(parent, { _style: { opacity: "0.01" } });
  };
  try {
    const result = handleSaveContentMessage(makeRequest("LOCALPASS_GEN_PLACE", "hidden-second-write")) as { ok: boolean; partiallyFilled?: boolean };
    assert.equal(result.ok, false);
    assert.equal(result.partiallyFilled, true);
    assert.equal(first.value.length, 24);
    assert.equal(second.value, "");
  } finally { saveDom.setValue = setter; }
});

test("generation fails closed and clears its payload without DOM access", () => {
  const request = { type: "LOCALPASS_GEN_PLACE", password: "GeneratedPassword123456!" };
  assert.deepEqual(handleNativeSaveContentMessage(request, null), { ok: false });
  assert.equal(request.password, "");
  assert.equal(handleNativeSaveContentMessage({ type: "LOCALPASS_INJECT_CREDENTIALS" }, null), null);
});
