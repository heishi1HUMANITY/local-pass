import { mockDom } from "./dom-adapter.js";
import assert from "node:assert/strict";
import test from "node:test";
import {
  findAssociatedUsernameInput as nativeFindAssociatedUsernameInput,
  findPasswordInputs as nativeFindPasswordInputs,
  injectCredentialsIntoDom as nativeInjectCredentialsIntoDom,
  prepareInlineFillTarget as nativePrepareInlineFillTarget,
  resolveContentInjectOptions,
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

test("resolveContentInjectOptions preserves popup activePasswordInput so disabling it discards instead of falling back to lure", () => {
  const loginPw = createMockInput({ type: "password" });
  const lurePw = createMockInput({ type: "password" });
  const doc = createMockDoc([loginPw, lurePw]);

  // User focused loginPw, then popup fill was triggered; page disables loginPw leaving only lurePw fillable.
  loginPw.disabled = true;
  const opts = resolveContentInjectOptions({
    pendingFill: null,
    activePasswordInput: loginPw as unknown as HTMLInputElement,
  });
  assert.equal(opts.preferredPasswordInput, loginPw as unknown as HTMLInputElement);
  assert.equal(opts.strictTargetBinding, false);

  const msg: InjectCredentialsMessage = {
    type: "LOCALPASS_INJECT_CREDENTIALS",
    action: "login",
    username: "alice",
    secret: "popup-secret",
    maxUseTtlMs: 4000,
    issuedAtMs: 1000,
    expectedOrigin: "https://example.com",
  };
  const ack = injectCredentialsIntoDom({
    doc,
    currentOrigin: "https://example.com",
    message: msg,
    preferredPasswordInput: opts.preferredPasswordInput,
    strictTargetBinding: opts.strictTargetBinding,
    now: () => 1100,
  });
  assert.equal(ack.ok, false);
  assert.equal(lurePw.getMetrics().rawValue, "");
  assert.equal(msg.secret, "");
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
