import assert from "node:assert/strict";
import test from "node:test";
import {
  findAssociatedUsernameInput,
  findPasswordInputs,
  injectCredentialsIntoDom,
} from "../src/content-core.js";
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
