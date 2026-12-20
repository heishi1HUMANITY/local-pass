import { mockDom } from "./dom-adapter.js";
import assert from "node:assert/strict";
import test from "node:test";
import {
  findAssociatedUsernameInput as nativeFindAssociatedUsernameInput,
  findPasswordInputs as nativeFindPasswordInputs,
  injectCredentialsIntoDom as nativeInjectCredentialsIntoDom,
  isPendingFillTargetValid,
  prepareInlineFillTarget as nativePrepareInlineFillTarget,
  preparePopupFillTarget,
  resolveContentInjectOptions,
  shouldInvalidatePendingFillOnFocus,
  type PendingContentFillState,
} from "../src/content-core.js";

const injectCredentialsIntoDom: typeof nativeInjectCredentialsIntoDom = (params) => nativeInjectCredentialsIntoDom({ ...params, dom: mockDom(params.doc, params.ctx) });
const findPasswordInputs: typeof nativeFindPasswordInputs = (doc) => nativeFindPasswordInputs(doc, mockDom(doc));
const findAssociatedUsernameInput: typeof nativeFindAssociatedUsernameInput = (input) => nativeFindAssociatedUsernameInput(input, mockDom(input.ownerDocument));
const prepareInlineFillTarget: typeof nativePrepareInlineFillTarget = (doc, input, focus) => nativePrepareInlineFillTarget(doc, input, focus, mockDom(doc));
import type { InjectCredentialsMessage } from "../src/shared/protocol.js";

class MockEvent {
  readonly type: string;
  readonly bubbles: boolean;
  readonly composed: boolean;
  constructor(type: string, init?: { bubbles?: boolean; composed?: boolean }) {
    this.type = type;
    this.bubbles = Boolean(init?.bubbles);
    this.composed = Boolean(init?.composed);
  }
}

function createMockInput(opts: {
  type: string;
  autocomplete?: string;
  disabled?: boolean;
  readOnly?: boolean;
  form?: object | null;
  role?: string;
  width?: number;
  opacity?: string;
}) {
  let rawValue = "";
  let nativeSetterCalls = 0;
  let instanceSetterCalls = 0;
  const firedEvents: MockEvent[] = [];

  const el = {
    type: opts.type,
    disabled: Boolean(opts.disabled),
    readOnly: Boolean(opts.readOnly),
    form: opts.form ?? null,
    parentElement: null as HTMLElement | null,
    ownerDocument: {
      defaultView: { getComputedStyle: () => ({ opacity: opts.opacity ?? "1" }) },
    } as unknown as Document,
    getBoundingClientRect: () => ({ width: opts.width ?? 120, height: 30 }),
    getAttribute(name: string) {
      if (name === "role") return opts.role ?? null;
      if (name === "type") return opts.type;
      if (name === "autocomplete") return opts.autocomplete ?? null;
      return null;
    },
    dispatchEvent(evt: MockEvent) {
      firedEvents.push(evt);
      return true;
    },
    get _rawValue() {
      return rawValue;
    },
    set _rawValue(v: string) {
      nativeSetterCalls += 1;
      rawValue = v;
    },
    get value() {
      return rawValue;
    },
    set value(v: string) {
      instanceSetterCalls += 1;
      rawValue = v;
    },
    getMetrics() {
      return { rawValue, nativeSetterCalls, instanceSetterCalls, firedEvents };
    },
  };

  return el;
}

function createMockDoc(inputs: ReturnType<typeof createMockInput>[]) {
  return {
    querySelectorAll(selector: string) {
      assert.equal(selector, "input");
      return inputs;
    },
  } as unknown as Document;
}

test("injectCredentialsIntoDom uses native setter, dispatches input+change, and clears secret", () => {
  const form = {};
  const userInput = createMockInput({
    type: "email",
    autocomplete: "username",
    form,
  });
  const passInput = createMockInput({
    type: "password",
    autocomplete: "current-password",
    form,
  });
  Object.assign(form, {
    querySelectorAll: () => [userInput, passInput],
  });

  const doc = createMockDoc([userInput, passInput]);
  const msg: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice@example.com",
    secret: "hunter2-secret",
    maxUseTtlMs: 5000,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };

  const ack = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: msg,
    now: () => 2500,
    ctx: {
      EventCtor: MockEvent as unknown as typeof Event,
      valueSetter(this: HTMLInputElement, val: string) {
        (this as unknown as ReturnType<typeof createMockInput>)._rawValue = val;
      },
    },
  });

  assert.equal(ack.ok, true);
  assert.equal(ack.filledFields, 2);

  const uMetrics = userInput.getMetrics();
  assert.equal(uMetrics.rawValue, "alice@example.com");
  assert.equal(uMetrics.nativeSetterCalls, 1);
  assert.equal(uMetrics.instanceSetterCalls, 0);
  assert.deepEqual(
    uMetrics.firedEvents.map((e) => [e.type, e.bubbles, e.composed]),
    [
      ["input", true, true],
      ["change", true, true],
    ]
  );

  const pMetrics = passInput.getMetrics();
  assert.equal(pMetrics.rawValue, "hunter2-secret");
  assert.equal(pMetrics.nativeSetterCalls, 1);
  assert.equal(pMetrics.instanceSetterCalls, 0);
  assert.deepEqual(
    pMetrics.firedEvents.map((e) => [e.type, e.bubbles, e.composed]),
    [
      ["input", true, true],
      ["change", true, true],
    ]
  );

  // Temporary secret/username cleared immediately
  assert.equal(msg.secret, "");
  assert.equal(msg.username, "");
});

test("injectCredentialsIntoDom rejects expired TTL and origin mismatch and clears secret", () => {
  const passInput = createMockInput({ type: "password" });
  const doc = createMockDoc([passInput]);

  const expiredMsg: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice",
    secret: "secret-1",
    maxUseTtlMs: 5000,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };
  const expiredAck = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: expiredMsg,
    now: () => 6500,
  });
  assert.equal(expiredAck.ok, false);
  assert.equal(passInput.getMetrics().rawValue, "");
  assert.equal(expiredMsg.secret, "");
  assert.equal(expiredMsg.username, "");

  const mismatchMsg: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice",
    secret: "secret-2",
    maxUseTtlMs: 3000,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };
  const mismatchAck = injectCredentialsIntoDom({
    doc,
    currentOrigin: "null",
    message: mismatchMsg,
    now: () => 1500,
  });
  assert.equal(mismatchAck.ok, false);
  assert.equal(passInput.getMetrics().rawValue, "");
  assert.equal(mismatchMsg.secret, "");
});

test("findPasswordInputs skips disabled/readonly and finds preceding username without form", () => {
  const disabledPass = createMockInput({ type: "password", disabled: true });
  const hiddenInput = createMockInput({ type: "hidden" });
  const textUser = createMockInput({ type: "text" });
  const activePass = createMockInput({ type: "password" });
  const hiddenPass = createMockInput({ type: "password", opacity: "0" });
  const search = createMockInput({ type: "text", role: "searchbox" });
  const doc = createMockDoc([disabledPass, hiddenInput, search, hiddenPass, textUser, activePass]);
  activePass.parentElement = {
    tagName: "DIV",
    matches: () => false,
    querySelectorAll: () => [textUser, activePass],
  } as unknown as HTMLElement;

  const found = findPasswordInputs(doc);
  assert.equal(found.length, 1);
  assert.equal(found[0], activePass as unknown as HTMLInputElement);

  const matchedUser = findAssociatedUsernameInput(activePass as unknown as HTMLInputElement);
  assert.equal(matchedUser, textUser as unknown as HTMLInputElement);
});

test("for a formless password, username lookup stays within the local container", () => {
  const password = createMockInput({ type: "password" });
  const localSearch = createMockInput({ type: "text", role: "searchbox" });
  const hiddenUsername = createMockInput({ type: "text", width: 0 });
  const section = {
    tagName: "SECTION",
    matches: () => true,
    querySelectorAll: () => [localSearch, hiddenUsername, password],
  };
  password.parentElement = section as unknown as HTMLElement;
  assert.equal(findAssociatedUsernameInput(password as unknown as HTMLInputElement), null);
});

test("TOTP fills a single visible one-time-code input on a passwordless page", () => {
  const hidden = createMockInput({ type: "text", autocomplete: "one-time-code", opacity: "0" });
  const otp = createMockInput({ type: "number", autocomplete: "one-time-code" });
  const username = createMockInput({ type: "text", autocomplete: "username" });
  const doc = createMockDoc([hidden, username, otp]);
  const message: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "totp", username: "unused", secret: "012345",
    expectedOrigin: "https://example.com", maxUseTtlMs: 1000, issuedAtMs: 1000,
  };
  const result = injectCredentialsIntoDom({
    doc, currentOrigin: message.expectedOrigin, message, now: () => 1000,
    ctx: { EventCtor: MockEvent as unknown as typeof Event },
  });
  assert.deepEqual(result, { ok: true, filledFields: 1 });
  assert.equal(otp.value, "012345");
  assert.equal(hidden.value, "");
  assert.equal(username.value, "");
});

test("injectCredentialsIntoDom discards rather than falling back when bound password input changes or is unfocused", () => {
  const boundPass = createMockInput({ type: "password" });
  const otherPass = createMockInput({ type: "password" });
  const doc = createMockDoc([boundPass, otherPass]);

  // 1. Bound input becomes disabled while a second password field exists -> must NOT fall back to otherPass
  boundPass.disabled = true;
  const msg1: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice",
    secret: "secret-1",
    maxUseTtlMs: 4000,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };
  const ack1 = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: msg1,
    preferredPasswordInput: boundPass as unknown as HTMLInputElement,
    now: () => 1100,
  });
  assert.equal(ack1.ok, false);
  assert.equal(otherPass.getMetrics().rawValue, "");
  assert.equal(msg1.secret, "");

  // 2. Focus moved to another password input -> must discard
  boundPass.disabled = false;
  (doc as unknown as { activeElement: unknown }).activeElement = otherPass;
  const msg2: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice",
    secret: "secret-2",
    maxUseTtlMs: 4000,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };
  const ack2 = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: msg2,
    preferredPasswordInput: boundPass as unknown as HTMLInputElement,
    now: () => 1100,
  });
  assert.equal(ack2.ok, false);
  assert.equal(boundPass.getMetrics().rawValue, "");
  assert.equal(otherPass.getMetrics().rawValue, "");
  assert.equal(msg2.secret, "");

  // 3. Unbound multi-password page refuses ambiguous fallback
  (doc as unknown as { activeElement: unknown }).activeElement = null;
  const msg3: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice",
    secret: "secret-3",
    maxUseTtlMs: 4000,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };
  const ack3 = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: msg3,
    now: () => 1100,
  });
  assert.equal(ack3.ok, false);
  assert.equal(boundPass.getMetrics().rawValue, "");
  assert.equal(otherPass.getMetrics().rawValue, "");
  assert.equal(msg3.secret, "");
});

test("injectCredentialsIntoDom enforces strictTargetBinding for login+totp and rejects clock rollback / fractional TTL", () => {
  const otp = createMockInput({ type: "text", autocomplete: "one-time-code" });
  const pass = createMockInput({ type: "password" });
  const doc = createMockDoc([otp, pass]);

  // strictTargetBinding with null input rejects even totp
  const totpMsg: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "totp",
    username: "",
    secret: "123456",
    maxUseTtlMs: 4000,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };
  const totpAck = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: totpMsg,
    preferredPasswordInput: null,
    strictTargetBinding: true,
    now: () => 1100,
  });
  assert.equal(totpAck.ok, false);
  assert.equal(otp.value, "");
  assert.equal(totpMsg.secret, "");

  // Clock rollback (now < issuedAtMs)
  const rollbackMsg: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice",
    secret: "secret-rb",
    maxUseTtlMs: 4000,
    issuedAtMs: 2000,
    expectedOrigin: "https://example.com",
  };
  const rollbackAck = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: rollbackMsg,
    now: () => 1999,
  });
  assert.equal(rollbackAck.ok, false);
  assert.equal(pass.getMetrics().rawValue, "");
  assert.equal(rollbackMsg.secret, "");

  // Fractional TTL rejected
  const fracMsg: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice",
    secret: "secret-frac",
    maxUseTtlMs: 2500.5,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };
  const fracAck = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: fracMsg,
    now: () => 1100,
  });
  assert.equal(fracAck.ok, false);
  assert.equal(pass.getMetrics().rawValue, "");
  assert.equal(fracMsg.secret, "");
});

test("prepareInlineFillTarget focuses target input and rejects hostile focus hijacking", () => {
  const input1 = createMockInput({ type: "password" });
  const input2 = createMockInput({ type: "password" });
  const mockDoc = createMockDoc([input1, input2]) as unknown as {
    activeElement: unknown;
    querySelectorAll: Document["querySelectorAll"];
  };
  mockDoc.activeElement = input2;

  // Clicking trigger for input1 while input2 has focus moves focus to input1 and succeeds
  const ok = prepareInlineFillTarget(
    mockDoc as unknown as Document,
    input1 as unknown as HTMLInputElement,
    (target) => {
      mockDoc.activeElement = target;
    }
  );
  assert.equal(ok, true);
  assert.equal(mockDoc.activeElement, input1);

  // Hostile focus handler redirecting focus back to input2 aborts pre-request
  mockDoc.activeElement = input2;
  const hijacked = prepareInlineFillTarget(
    mockDoc as unknown as Document,
    input1 as unknown as HTMLInputElement,
    () => {
      mockDoc.activeElement = input2;
    }
  );
  assert.equal(hijacked, false);
});

test("resolveContentInjectOptions enforces strictTargetBinding with zero fallback when token is missing, mismatched, invalidated, or wrong action", () => {
  const loginPw = createMockInput({ type: "password" });
  const lurePw = createMockInput({ type: "password" });
  const otp = createMockInput({ type: "text", autocomplete: "one-time-code" });
  const doc = createMockDoc([loginPw, lurePw, otp]);

  const cases: Array<{
    name: string;
    requestToken?: string;
    action: "login" | "totp";
    pendingFill: PendingContentFillState | null;
    expectedClear: boolean;
  }> = [
    {
      name: "missing token",
      requestToken: undefined,
      action: "login",
      pendingFill: { token: "tok-1", action: "login", input: loginPw as unknown as HTMLInputElement, invalidated: false },
      expectedClear: false,
    },
    {
      name: "empty token",
      requestToken: "",
      action: "login",
      pendingFill: { token: "tok-1", action: "login", input: loginPw as unknown as HTMLInputElement, invalidated: false },
      expectedClear: false,
    },
    {
      name: "mismatched token",
      requestToken: "tok-wrong",
      action: "login",
      pendingFill: { token: "tok-1", action: "login", input: loginPw as unknown as HTMLInputElement, invalidated: false },
      expectedClear: false,
    },
    {
      name: "invalidated pending fill",
      requestToken: "tok-1",
      action: "login",
      pendingFill: { token: "tok-1", action: "login", input: loginPw as unknown as HTMLInputElement, invalidated: true },
      expectedClear: true,
    },
    {
      name: "cross-action login token used for totp",
      requestToken: "tok-1",
      action: "totp",
      pendingFill: { token: "tok-1", action: "login", input: loginPw as unknown as HTMLInputElement, invalidated: false },
      expectedClear: true,
    },
    {
      name: "cross-action totp token used for login",
      requestToken: "tok-2",
      action: "login",
      pendingFill: { token: "tok-2", action: "totp", input: otp as unknown as HTMLInputElement, invalidated: false },
      expectedClear: true,
    },
  ];

  for (const tc of cases) {
    const opts = resolveContentInjectOptions({
      requestToken: tc.requestToken,
      action: tc.action,
      pendingFill: tc.pendingFill,
    });
    assert.equal(opts.strictTargetBinding, true, tc.name);
    assert.equal(opts.preferredTargetInput, null, tc.name);
    assert.equal(opts.preferredPasswordInput, null, tc.name);
    assert.equal(opts.clearPendingFill, tc.expectedClear, tc.name);

    const msg: InjectCredentialsMessage = {
      type: "LOCALPASS_INJECT_CREDENTIALS",
      action: tc.action,
      username: tc.action === "login" ? "alice" : "",
      secret: tc.action === "login" ? "popup-secret" : "123456",
      maxUseTtlMs: 4000,
      issuedAtMs: 1000,
      expectedOrigin: "https://example.com",
      ...(tc.requestToken !== undefined ? { requestToken: tc.requestToken } : {}),
    };
    const ack = injectCredentialsIntoDom({
      doc,
      currentOrigin: "https://example.com",
      message: msg,
      preferredTargetInput: opts.preferredTargetInput,
      strictTargetBinding: opts.strictTargetBinding,
      now: () => 1100,
    });
    assert.equal(ack.ok, false, tc.name);
    assert.equal(loginPw.getMetrics().rawValue, "", tc.name);
    assert.equal(lurePw.getMetrics().rawValue, "", tc.name);
    assert.equal(otp.getMetrics().rawValue, "", tc.name);
    assert.equal(msg.secret, "", tc.name);
    assert.equal(msg.username, "", tc.name);
  }
});

test("TOTP ignores focus on an unmarked field and excludes postal codes", () => {
  const field = createMockInput({ type: "text" });
  const originalGetAttribute = field.getAttribute;
  field.getAttribute = (name: string) => name === "name" ? "postal-code" : originalGetAttribute(name);
  const doc = createMockDoc([field]);
  Object.assign(doc, { activeElement: field });
  const message: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "totp", username: "", secret: "123456",
    maxUseTtlMs: 5000, issuedAtMs: 1000, expectedOrigin: "https://example.com",
  };
  const result = injectCredentialsIntoDom({ doc, currentOrigin: "https://example.com", message, now: () => 1001 });
  assert.equal(result.ok, false);
  assert.equal(field.value, "");
  assert.equal(message.secret, "");
});

test("password is not written when a username event disables it", () => {
  const form = {};
  const username = createMockInput({ type: "text", autocomplete: "username", form });
  const password = createMockInput({ type: "password", form });
  Object.assign(form, { querySelectorAll: () => [username, password] });
  username.dispatchEvent = () => { password.disabled = true; return true; };
  const message: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "login", username: "alice", secret: "secret",
    maxUseTtlMs: 5000, issuedAtMs: 1000, expectedOrigin: "https://example.com",
  };
  const result = injectCredentialsIntoDom({
    doc: createMockDoc([username, password]), currentOrigin: "https://example.com", message, now: () => 1001,
    ctx: { EventCtor: MockEvent as unknown as typeof Event, valueSetter(value) { this.value = value; } },
  });
  assert.equal(result.ok, false);
  assert.equal(password.value, "");
  assert.equal(message.secret, "");
});

test("missing native DOM access fails closed without an injected adapter", () => {
  const field = createMockInput({ type: "password" });
  const doc = createMockDoc([field]);
  assert.deepEqual(nativeFindPasswordInputs(doc), []);
  const message: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "login", username: "", secret: "secret",
    maxUseTtlMs: 5000, issuedAtMs: 1000, expectedOrigin: "https://example.com",
  };
  const result = nativeInjectCredentialsIntoDom({ doc, currentOrigin: "https://example.com", message, now: () => 1001 });
  assert.equal(result.ok, false);
  assert.equal(field.value, "");
  assert.equal(message.secret, "");
});

test("gesture proof requires the actual field to already be a password", async () => {
  const { recordPasswordGesture, matchesPasswordGesture } = await import("../src/content-core.js");
  const field = createMockInput({ type: "text" });
  const dom = mockDom(createMockDoc([field]));
  const target = field as unknown as HTMLInputElement;
  const proof = recordPasswordGesture(target, true, 100, dom);
  field.type = "password";
  assert.equal(proof, null);
  assert.equal(matchesPasswordGesture(proof, target, true, true, 110), false);
  const valid = recordPasswordGesture(target, true, 200, dom);
  assert.equal(matchesPasswordGesture(valid, target, true, true, 220), true);
  assert.equal(matchesPasswordGesture(valid, target, true, true, 701), false);
});

test("popup login pre-approval binding resolves single/preferred targets and rejects replacement, visibility loss, and focus shifts", () => {
  function makeBoundDoc() {
    const form: Record<string, unknown> = {};
    const user = Object.assign(createMockInput({ type: "email", autocomplete: "username", form }), { isConnected: true });
    const pw1 = Object.assign(createMockInput({ type: "password", form }), { isConnected: true });
    const pw2 = Object.assign(createMockInput({ type: "password", form }), { isConnected: true });
    const otherText = Object.assign(createMockInput({ type: "text", form }), { isConnected: true });
    const list: ReturnType<typeof createMockInput>[] = [user, pw1];
    Object.assign(form, { elements: list, querySelectorAll: () => list });
    const doc = {
      activeElement: null as unknown,
      defaultView: { getComputedStyle: () => ({ opacity: "1" }) },
      querySelectorAll: (sel: string) => (sel === "input" ? list : []),
    } as unknown as Document;
    return { doc, list, form, user, pw1, pw2, otherText };
  }

  // 1. Origin mismatch and missing DOM fail closed
  const s0 = makeBoundDoc();
  assert.equal(preparePopupFillTarget({
    doc: s0.doc, currentOrigin: "https://other.example", expectedOrigin: "https://example.com", action: "login", dom: mockDom(s0.doc),
  }).ok, false);
  assert.equal(preparePopupFillTarget({
    doc: s0.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "login", dom: null,
  }).ok, false);

  // 2. Single password stable delivery + associated username focus remains allowed
  const s1 = makeBoundDoc();
  const prep1 = preparePopupFillTarget({
    doc: s1.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "login", dom: mockDom(s1.doc),
  });
  assert.equal(prep1.ok, true);
  if (!prep1.ok) return;
  const pending1: PendingContentFillState = {
    token: "login-tok-1", action: "login", input: prep1.input, initialActiveElement: prep1.initialActiveElement, invalidated: false,
  };
  assert.equal(shouldInvalidatePendingFillOnFocus(pending1, s1.user as unknown as Element, s1.doc, mockDom(s1.doc)), false);
  (s1.doc as unknown as { activeElement: unknown }).activeElement = s1.user;
  assert.equal(isPendingFillTargetValid(s1.doc, pending1, mockDom(s1.doc)), true);
  const opts1 = resolveContentInjectOptions({ requestToken: "login-tok-1", action: "login", pendingFill: pending1 });
  const msg1: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "login", username: "alice", secret: "pw-secret",
    maxUseTtlMs: 4000, issuedAtMs: 1000, expectedOrigin: "https://example.com", requestToken: "login-tok-1",
  };
  const ack1 = injectCredentialsIntoDom({
    doc: s1.doc, currentOrigin: "https://example.com", message: msg1,
    preferredTargetInput: opts1.preferredTargetInput, initialActiveElement: opts1.initialActiveElement,
    strictTargetBinding: opts1.strictTargetBinding, now: () => 1100, ctx: { EventCtor: MockEvent as unknown as typeof Event },
  });
  assert.equal(ack1.ok, true);
  assert.equal(s1.pw1.value, "pw-secret");
  assert.equal(s1.user.value, "alice");

  // 3. Multi-password ambiguity rejected without activePasswordInput, disambiguated with activePasswordInput
  const s2 = makeBoundDoc();
  s2.list.push(s2.pw2);
  const ambig = preparePopupFillTarget({
    doc: s2.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "login", dom: mockDom(s2.doc),
  });
  assert.equal(ambig.ok, false);
  if (!ambig.ok) assert.equal(ambig.errorCode, "AMBIGUOUS_TARGET");
  const disambig = preparePopupFillTarget({
    doc: s2.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "login",
    activePasswordInput: s2.pw1 as unknown as HTMLInputElement, dom: mockDom(s2.doc),
  });
  assert.equal(disambig.ok, true);
  // Stale activePasswordInput fails with TARGET_CHANGED rather than falling back to pw2
  s2.pw1.disabled = true;
  const stale = preparePopupFillTarget({
    doc: s2.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "login",
    activePasswordInput: s2.pw1 as unknown as HTMLInputElement, dom: mockDom(s2.doc),
  });
  assert.equal(stale.ok, false);
  if (!stale.ok) assert.equal(stale.errorCode, "TARGET_CHANGED");

  // 4. SPA DOM element replacement during approval -> zero writes to old or replacement element
  const s3 = makeBoundDoc();
  const prep3 = preparePopupFillTarget({
    doc: s3.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "login", dom: mockDom(s3.doc),
  });
  assert.equal(prep3.ok, true);
  if (!prep3.ok) return;
  const pending3: PendingContentFillState = {
    token: "login-tok-3", action: "login", input: prep3.input, initialActiveElement: prep3.initialActiveElement, invalidated: false,
  };
  const replacementPw = Object.assign(createMockInput({ type: "password", form: s3.form }), { isConnected: true });
  s3.pw1.isConnected = false;
  s3.list[1] = replacementPw;
  assert.equal(isPendingFillTargetValid(s3.doc, pending3, mockDom(s3.doc)), false);
  const opts3 = resolveContentInjectOptions({ requestToken: "login-tok-3", action: "login", pendingFill: pending3 });
  const msg3: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "login", username: "alice", secret: "spa-secret",
    maxUseTtlMs: 4000, issuedAtMs: 1000, expectedOrigin: "https://example.com", requestToken: "login-tok-3",
  };
  const ack3 = injectCredentialsIntoDom({
    doc: s3.doc, currentOrigin: "https://example.com", message: msg3,
    preferredTargetInput: opts3.preferredTargetInput, initialActiveElement: opts3.initialActiveElement,
    strictTargetBinding: opts3.strictTargetBinding, now: () => 1100,
  });
  assert.equal(ack3.ok, false);
  assert.equal(s3.pw1.value, "");
  assert.equal(replacementPw.value, "");
  assert.equal(s3.user.value, "");
  assert.equal(msg3.secret, "");

  // 5. Focus change to another eligible text input invalidates login pending fill
  const s4 = makeBoundDoc();
  s4.list.push(s4.otherText);
  const prep4 = preparePopupFillTarget({
    doc: s4.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "login", dom: mockDom(s4.doc),
  });
  assert.equal(prep4.ok, true);
  if (!prep4.ok) return;
  const pending4: PendingContentFillState = {
    token: "login-tok-4", action: "login", input: prep4.input, initialActiveElement: prep4.initialActiveElement, invalidated: false,
  };
  assert.equal(shouldInvalidatePendingFillOnFocus(pending4, s4.otherText as unknown as Element, s4.doc, mockDom(s4.doc)), true);
  (s4.doc as unknown as { activeElement: unknown }).activeElement = s4.otherText;
  assert.equal(isPendingFillTargetValid(s4.doc, pending4, mockDom(s4.doc)), false);
  const msg4: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "login", username: "alice", secret: "focus-secret",
    maxUseTtlMs: 4000, issuedAtMs: 1000, expectedOrigin: "https://example.com", requestToken: "login-tok-4",
  };
  const ack4 = injectCredentialsIntoDom({
    doc: s4.doc, currentOrigin: "https://example.com", message: msg4,
    preferredTargetInput: pending4.input, initialActiveElement: pending4.initialActiveElement,
    strictTargetBinding: true, now: () => 1100,
  });
  assert.equal(ack4.ok, false);
  assert.equal(s4.pw1.value, "");
  assert.equal(s4.otherText.value, "");
  assert.equal(msg4.secret, "");

  // 6. Visibility / readonly / hidden loss invalidates bound password
  for (const mutate of [
    (inp: ReturnType<typeof createMockInput>) => { inp.readOnly = true; },
    (inp: ReturnType<typeof createMockInput>) => { inp.disabled = true; },
    (inp: ReturnType<typeof createMockInput>) => { (inp as { hidden?: boolean }).hidden = true; },
    (inp: ReturnType<typeof createMockInput>) => { inp.ownerDocument = { defaultView: { getComputedStyle: () => ({ opacity: "0" }) } } as unknown as Document; },
  ]) {
    const s = makeBoundDoc();
    const prep = preparePopupFillTarget({
      doc: s.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "login", dom: mockDom(s.doc),
    });
    assert.equal(prep.ok, true);
    if (!prep.ok) continue;
    const pending: PendingContentFillState = {
      token: "vis-tok", action: "login", input: prep.input, initialActiveElement: prep.initialActiveElement, invalidated: false,
    };
    mutate(s.pw1);
    assert.equal(isPendingFillTargetValid(s.doc, pending, mockDom(s.doc)), false);
  }
});

test("popup TOTP pre-approval binding preserves pre-focused lure before click and blocks SPA replacement, ambiguity, and focus shift during approval", () => {
  function makeOtpDoc() {
    const lure = Object.assign(createMockInput({ type: "text" }), { isConnected: true });
    const otp1 = Object.assign(createMockInput({ type: "text", autocomplete: "one-time-code" }), { isConnected: true });
    const otp2 = Object.assign(createMockInput({ type: "text", autocomplete: "one-time-code" }), { isConnected: true });
    const list: ReturnType<typeof createMockInput>[] = [lure, otp1];
    const doc = {
      activeElement: lure as unknown,
      defaultView: { getComputedStyle: () => ({ opacity: "1" }) },
      querySelectorAll: (sel: string) => (sel === "input" ? list : []),
    } as unknown as Document;
    return { doc, list, lure, otp1, otp2 };
  }

  // 1. Pre-focused unrelated input does NOT block popup TOTP binding/delivery to otp1
  const s1 = makeOtpDoc();
  const prep1 = preparePopupFillTarget({
    doc: s1.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "totp", dom: mockDom(s1.doc),
  });
  assert.equal(prep1.ok, true);
  if (!prep1.ok) return;
  const pending1: PendingContentFillState = {
    token: "totp-tok-1", action: "totp", input: prep1.input, initialActiveElement: prep1.initialActiveElement, invalidated: false,
  };
  assert.equal(isPendingFillTargetValid(s1.doc, pending1, mockDom(s1.doc)), true);
  const opts1 = resolveContentInjectOptions({ requestToken: "totp-tok-1", action: "totp", pendingFill: pending1 });
  const msg1: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "totp", username: "", secret: "654321",
    maxUseTtlMs: 4000, issuedAtMs: 1000, expectedOrigin: "https://example.com", requestToken: "totp-tok-1",
  };
  const ack1 = injectCredentialsIntoDom({
    doc: s1.doc, currentOrigin: "https://example.com", message: msg1,
    preferredTargetInput: opts1.preferredTargetInput, initialActiveElement: opts1.initialActiveElement,
    strictTargetBinding: opts1.strictTargetBinding, now: () => 1100, ctx: { EventCtor: MockEvent as unknown as typeof Event },
  });
  assert.equal(ack1.ok, true);
  assert.equal(s1.otp1.value, "654321");
  assert.equal(s1.lure.value, "");

  // 2. Missing and ambiguous OTP fail pre-approval
  const emptyDoc = createMockDoc([createMockInput({ type: "password" })]);
  const missing = preparePopupFillTarget({
    doc: emptyDoc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "totp", dom: mockDom(emptyDoc),
  });
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.equal(missing.errorCode, "NO_TARGET_FIELD");

  const sAmbig = makeOtpDoc();
  sAmbig.list.push(sAmbig.otp2);
  const ambig = preparePopupFillTarget({
    doc: sAmbig.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "totp", dom: mockDom(sAmbig.doc),
  });
  assert.equal(ambig.ok, false);
  if (!ambig.ok) assert.equal(ambig.errorCode, "AMBIGUOUS_TARGET");

  // 3. SPA DOM replacement during approval -> zero writes to old or replacement OTP
  const sSpa = makeOtpDoc();
  const prepSpa = preparePopupFillTarget({
    doc: sSpa.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "totp", dom: mockDom(sSpa.doc),
  });
  assert.equal(prepSpa.ok, true);
  if (!prepSpa.ok) return;
  const pendingSpa: PendingContentFillState = {
    token: "totp-tok-spa", action: "totp", input: prepSpa.input, initialActiveElement: prepSpa.initialActiveElement, invalidated: false,
  };
  sSpa.otp1.isConnected = false;
  sSpa.list[1] = sSpa.otp2;
  assert.equal(isPendingFillTargetValid(sSpa.doc, pendingSpa, mockDom(sSpa.doc)), false);
  const msgSpa: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "totp", username: "", secret: "112233",
    maxUseTtlMs: 4000, issuedAtMs: 1000, expectedOrigin: "https://example.com", requestToken: "totp-tok-spa",
  };
  const ackSpa = injectCredentialsIntoDom({
    doc: sSpa.doc, currentOrigin: "https://example.com", message: msgSpa,
    preferredTargetInput: pendingSpa.input, initialActiveElement: pendingSpa.initialActiveElement,
    strictTargetBinding: true, now: () => 1100,
  });
  assert.equal(ackSpa.ok, false);
  assert.equal(sSpa.otp1.value, "");
  assert.equal(sSpa.otp2.value, "");
  assert.equal(msgSpa.secret, "");

  // 4. Second OTP injected during approval invalidates binding
  const sSecond = makeOtpDoc();
  const prepSecond = preparePopupFillTarget({
    doc: sSecond.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "totp", dom: mockDom(sSecond.doc),
  });
  assert.equal(prepSecond.ok, true);
  if (!prepSecond.ok) return;
  const pendingSecond: PendingContentFillState = {
    token: "totp-tok-2", action: "totp", input: prepSecond.input, initialActiveElement: prepSecond.initialActiveElement, invalidated: false,
  };
  sSecond.list.push(sSecond.otp2);
  assert.equal(isPendingFillTargetValid(sSecond.doc, pendingSecond, mockDom(sSecond.doc)), false);

  // 5. Focus shift to another eligible field during approval invalidates TOTP binding and blocks write
  const sFocus = makeOtpDoc();
  (sFocus.doc as unknown as { activeElement: unknown }).activeElement = sFocus.otp1;
  const prepFocus = preparePopupFillTarget({
    doc: sFocus.doc, currentOrigin: "https://example.com", expectedOrigin: "https://example.com", action: "totp", dom: mockDom(sFocus.doc),
  });
  assert.equal(prepFocus.ok, true);
  if (!prepFocus.ok) return;
  const pendingFocus: PendingContentFillState = {
    token: "totp-tok-focus", action: "totp", input: prepFocus.input, initialActiveElement: prepFocus.initialActiveElement, invalidated: false,
  };
  assert.equal(shouldInvalidatePendingFillOnFocus(pendingFocus, sFocus.lure as unknown as Element, sFocus.doc, mockDom(sFocus.doc)), true);
  (sFocus.doc as unknown as { activeElement: unknown }).activeElement = sFocus.lure;
  assert.equal(isPendingFillTargetValid(sFocus.doc, pendingFocus, mockDom(sFocus.doc)), false);
  const msgFocus: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS", action: "totp", username: "", secret: "998877",
    maxUseTtlMs: 4000, issuedAtMs: 1000, expectedOrigin: "https://example.com", requestToken: "totp-tok-focus",
  };
  const ackFocus = injectCredentialsIntoDom({
    doc: sFocus.doc, currentOrigin: "https://example.com", message: msgFocus,
    preferredTargetInput: pendingFocus.input, initialActiveElement: pendingFocus.initialActiveElement,
    strictTargetBinding: true, now: () => 1100,
  });
  assert.equal(ackFocus.ok, false);
  assert.equal(sFocus.otp1.value, "");
  assert.equal(sFocus.lure.value, "");
  assert.equal(msgFocus.secret, "");
});

test("property: strict popup login and TOTP target binding guarantees zero writes on every mutation across 240 trials", () => {
  let seed = 0x100b1d;
  const rng = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const modes = [
    "stable",
    "disconnect",
    "spaReplace",
    "hideOrDisable",
    "focusShift",
    "tokenMismatch",
    "missingToken",
    "actionMismatch",
  ] as const;

  for (let trial = 0; trial < 240; trial++) {
    const action: "login" | "totp" = rng() < 0.5 ? "login" : "totp";
    const mode = modes[trial % modes.length]!;
    const form: Record<string, unknown> = {};
    const user = Object.assign(createMockInput({ type: "email", autocomplete: "username", form }), { isConnected: true });
    const bound = Object.assign(
      createMockInput(action === "login" ? { type: "password", form } : { type: "text", autocomplete: "one-time-code", form }),
      { isConnected: true }
    );
    const replacement = Object.assign(
      createMockInput(action === "login" ? { type: "password", form } : { type: "text", autocomplete: "one-time-code", form }),
      { isConnected: true }
    );
    const lure = Object.assign(createMockInput({ type: action === "login" ? "password" : "text", form }), { isConnected: true });
    const list: ReturnType<typeof createMockInput>[] = action === "login" ? [user, bound] : [lure, bound];
    Object.assign(form, { elements: list, querySelectorAll: () => list });
    const doc = {
      activeElement: action === "login" ? bound : lure,
      defaultView: { getComputedStyle: () => ({ opacity: "1" }) },
      querySelectorAll: (sel: string) => (sel === "input" ? list : []),
    } as unknown as Document;

    const prep = preparePopupFillTarget({
      doc,
      currentOrigin: "https://example.com",
      expectedOrigin: "https://example.com",
      action,
      activePasswordInput: action === "login" ? (bound as unknown as HTMLInputElement) : null,
      dom: mockDom(doc),
    });
    assert.equal(prep.ok, true, `trial ${trial}`);
    if (!prep.ok) continue;

    const token = `prop-tok-${trial}`;
    const pending: PendingContentFillState = {
      token,
      action,
      input: prep.input,
      initialActiveElement: prep.initialActiveElement,
      invalidated: false,
    };

    if (mode === "disconnect") {
      bound.isConnected = false;
      list.splice(list.indexOf(bound), 1);
    } else if (mode === "spaReplace") {
      bound.isConnected = false;
      list[list.indexOf(bound)] = replacement;
    } else if (mode === "hideOrDisable") {
      if (trial % 2 === 0) bound.disabled = true;
      else bound.readOnly = true;
    } else if (mode === "focusShift") {
      const otherField = action === "login" ? lure : replacement;
      if (!list.includes(otherField)) list.push(otherField);
      (doc as unknown as { activeElement: unknown }).activeElement = otherField;
      if (action === "totp") {
        // Focus shift onto non-OTP text field so ambiguity isn't the only reason
        list.splice(list.indexOf(replacement), 1);
        const otherText = Object.assign(createMockInput({ type: "text", form }), { isConnected: true });
        list.push(otherText);
        (doc as unknown as { activeElement: unknown }).activeElement = otherText;
      }
    }

    const reqToken =
      mode === "missingToken" ? undefined : mode === "tokenMismatch" ? `${token}-bad` : token;
    const msgAction: "login" | "totp" =
      mode === "actionMismatch" ? (action === "login" ? "totp" : "login") : action;

    const injectOpts = resolveContentInjectOptions({
      requestToken: reqToken,
      action: msgAction,
      pendingFill: pending,
    });
    const secret = action === "login" ? `pw-${trial}` : String(100000 + (trial % 899999));
    const msg: InjectCredentialsMessage = {
      type: "LOCALPASS_INJECT_CREDENTIALS",
      action: msgAction,
      username: msgAction === "login" ? `u-${trial}` : "",
      secret,
      maxUseTtlMs: 4000,
      issuedAtMs: 1000,
      expectedOrigin: "https://example.com",
      ...(reqToken !== undefined ? { requestToken: reqToken } : {}),
    };
    const ack = injectCredentialsIntoDom({
      doc,
      currentOrigin: "https://example.com",
      message: msg,
      preferredTargetInput: injectOpts.preferredTargetInput,
      initialActiveElement: injectOpts.initialActiveElement,
      strictTargetBinding: injectOpts.strictTargetBinding,
      now: () => 1100,
      ctx: { EventCtor: MockEvent as unknown as typeof Event },
    });

    assert.equal(msg.secret, "", `trial ${trial} (${mode}): secret must be scrubbed`);
    assert.equal(msg.username, "", `trial ${trial} (${mode}): username must be scrubbed`);
    if (mode === "stable") {
      assert.equal(ack.ok, true, `trial ${trial}`);
      assert.equal(bound.value, secret, `trial ${trial}`);
      assert.equal(replacement.value, "", `trial ${trial}`);
      assert.equal(lure.value, "", `trial ${trial}`);
      if (action === "login") assert.equal(user.value, `u-${trial}`, `trial ${trial}`);
    } else {
      assert.equal(ack.ok, false, `trial ${trial} (${mode} ${action})`);
      assert.equal(bound.value, "", `trial ${trial} (${mode} ${action})`);
      assert.equal(replacement.value, "", `trial ${trial} (${mode} ${action})`);
      assert.equal(lure.value, "", `trial ${trial} (${mode} ${action})`);
      assert.equal(user.value, "", `trial ${trial} (${mode} ${action})`);
    }
  }
});
