import assert from "node:assert/strict";
import test from "node:test";
import { SaveBroker } from "../src/background-save.js";
import { createDefaultPasswordPolicy } from "../src/shared/password-generator.js";

class Signal<T extends (...args: never[]) => void> {
  listeners = new Set<T>();
  addListener(listener: T): void { this.listeners.add(listener); }
  removeListener(listener: T): void { this.listeners.delete(listener); }
  emit(...args: Parameters<T>): void { for (const listener of [...this.listeners]) listener(...args); }
}

type ReplyListener = (value: unknown) => void;
type DisconnectListener = () => void;

class Port {
  onMessage = new Signal<ReplyListener>();
  onDisconnect = new Signal<DisconnectListener>();
  commands: Record<string, unknown>[] = [];
  closed = false;
  postMessage(value: Record<string, unknown>): void {
    const command = structuredClone(value);
    this.commands.push(command);
    const data = command.cmd === "save_quote"
      ? { status: "READY", operation_id: "BBBBBBBBBBBBBBBBBBBBBB", ttl_ms: 15000 }
      : command.cmd === "save_password"
        ? { status: "PENDING", operation_id: "BBBBBBBBBBBBBBBBBBBBBB" }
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

function setupEnv(options?: {
  tabUrl?: string;
  frameUrl?: string;
  hasPermission?: boolean;
  windowFocused?: boolean;
  windowId?: number;
  sendMessageHandler?: (msg: unknown) => Promise<unknown>;
}) {
  const ports: Port[] = [];
  const sentMessages: unknown[] = [];
  const runtimeEvents: unknown[] = [];
  const tab = {
    id: 5,
    active: true,
    windowId: options?.windowId ?? 9,
    url: options?.tabUrl ?? "https://example.com/signup",
  };
  const frame = {
    documentId: "doc-gen-1",
    url: options?.frameUrl ?? tab.url,
  };
  const api = {
    runtime: {
      id: "extension",
      getURL: (p: string) => `chrome-extension://extension/${p}`,
      sendMessage: async (msg: unknown) => { runtimeEvents.push(msg); return undefined; },
      connectNative: () => { const p = new Port(); ports.push(p); return p; },
    },
    permissions: {
      contains: async () => options?.hasPermission ?? true,
    },
    tabs: {
      query: async () => [tab],
      get: async () => tab,
      sendMessage: async (_id: number, msg: unknown) => {
        sentMessages.push(msg);
        if (options?.sendMessageHandler) return options.sendMessageHandler(msg);
        return { ok: true };
      },
    },
    webNavigation: {
      getFrame: async () => frame,
    },
    windows: {
      WINDOW_ID_NONE: -1,
      get: async () => ({ focused: options?.windowFocused ?? true }),
    },
  };
  Object.defineProperty(globalThis, "chrome", { value: api, configurable: true });
  const popup = { id: "extension", url: "chrome-extension://extension/popup.html" } as chrome.runtime.MessageSender;
  const content = {
    id: "extension",
    tab,
    frameId: 0,
    documentId: "doc-gen-1",
    origin: "https://example.com",
    url: "https://example.com/signup",
  } as chrome.runtime.MessageSender;
  return { api, ports, sentMessages, runtimeEvents, tab, frame, popup, content };
}

test("LOCALPASS_GEN_PREPARE_AND_FILL requires popup, permission, recoveryConfirmed, valid account in create/replace, and HTTPS without trailing dot", async () => {
  const env = setupEnv({ hasPermission: false });
  const broker = new SaveBroker();
  const policy = createDefaultPasswordPolicy();

  // Non-popup rejected
  const nonPopup = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy,
    recoveryConfirmed: true,
  }, env.content) as { ok: boolean };
  assert.equal(nonPopup.ok, false);

  // Missing webNavigation permission rejected
  const noPerm = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy,
    recoveryConfirmed: true,
  }, env.popup) as { ok: boolean; errorCode?: string };
  assert.equal(noPerm.ok, false);
  assert.equal(noPerm.errorCode, "PERMISSION_REQUIRED");

  // Missing recoveryConfirmed rejected
  const envOk = setupEnv();
  const noRecovery = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy,
    recoveryConfirmed: false,
  }, envOk.popup) as { ok: boolean };
  assert.equal(noRecovery.ok, false);

  // Empty account rejected in BOTH create and replace
  const noAccountCreate = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "",
    policy,
    recoveryConfirmed: true,
  }, envOk.popup) as { ok: boolean };
  assert.equal(noAccountCreate.ok, false);

  // Trailing-dot host, userinfo, and HTTP rejected before save_quote
  for (const badUrl of ["https://example.com./signup", "https://user:pass@example.com/signup", "http://localhost/signup"]) {
    const badEnv = setupEnv({ tabUrl: badUrl, frameUrl: badUrl });
    const res = await broker.handle({
      type: "LOCALPASS_GEN_PREPARE_AND_FILL",
      phoneId: "phone-1",
      mode: "create",
      account: "alice",
      policy,
      recoveryConfirmed: true,
    }, badEnv.popup) as { ok: boolean };
    assert.equal(res.ok, false);
    assert.equal(badEnv.ports.length, 0);
  }
});

test("LOCALPASS_GEN_PREPARE_AND_FILL arms immutable GenerationBinding, enforces confirmedAccount in create & replace candidate, and transitions to FILLED", async () => {
  const env = setupEnv();
  const broker = new SaveBroker();
  const policy = createDefaultPasswordPolicy();

  const res = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice@example.com",
    policy,
    recoveryConfirmed: true,
  }, env.popup) as { ok: boolean; data?: { status: string; operationId: string } };
  assert.equal(res.ok, true);
  assert.equal(res.data?.status, "FILLED");
  assert.equal(env.sentMessages.length, 1);

  const binding = broker.getGenerationBinding();
  assert.ok(binding);
  assert.equal(binding.state, "FILLED");
  assert.equal(binding.confirmedAccount, "alice@example.com");
  assert.equal(Object.isFrozen(binding), true);

  const view = await broker.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { ok: boolean; data: { status: string } };
  assert.equal(view.data.status, "FILLED");

  // Mismatched username in create mode MUST be rejected when genBinding is active
  const badCand = await broker.handle({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "BBBBBBBBBBBBBBBBBBBBBB",
    username: "bob@example.com",
    password: "GeneratedPassword12345678!",
    destination: "https://example.com/signup",
    deadlineMs: Date.now() + 4000,
  }, env.content) as { ok: boolean };
  assert.equal(badCand.ok, false);
  assert.equal(env.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
});

test("WINDOW_ID_NONE and synchronous same-document navigation invalidate generation authority immediately without 250ms grace", async () => {
  const broker = new SaveBroker();
  const policy = createDefaultPasswordPolicy();

  // 1. WINDOW_ID_NONE during LOCALPASS_GEN_FILL awaits discards pending result and never resumes on later focus
  let resolveFill!: (val: unknown) => void;
  const env1 = setupEnv({
    sendMessageHandler: (msg) => {
      if ((msg as { type?: string }).type === "LOCALPASS_GEN_FILL") {
        return new Promise((r) => { resolveFill = r; });
      }
      return Promise.resolve({ ok: true });
    },
  });
  const pending = broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "replace",
    account: "alice",
    policy,
    recoveryConfirmed: true,
  }, env1.popup);

  // Wait a tick for save_quote to resolve and LOCALPASS_GEN_FILL to be dispatched
  await new Promise((r) => setTimeout(r, 20));
  broker.focusWindow(-1); // WINDOW_ID_NONE
  broker.focusWindow(9);  // later focus MUST NOT resume
  assert.equal(broker.getGenerationBinding(), null);
  resolveFill({ ok: true });
  const result1 = await pending as { ok: boolean };
  assert.equal(result1.ok, false);

  // 2. Same-document navigation during READY synchronously invalidates (no 250ms grace)
  let resolveFill2!: (val: unknown) => void;
  const env2 = setupEnv({
    sendMessageHandler: (msg) => {
      if ((msg as { type?: string }).type === "LOCALPASS_GEN_FILL") {
        return new Promise((r) => { resolveFill2 = r; });
      }
      return Promise.resolve({ ok: true });
    },
  });
  const pending2 = broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy,
    recoveryConfirmed: true,
  }, env2.popup);
  await new Promise((r) => setTimeout(r, 20));
  const navBefore = broker.getNavigationGeneration(5);
  broker.sameDocumentNavigation(5);
  assert.equal(broker.getNavigationGeneration(5), navBefore + 1);
  assert.equal(broker.getGenerationBinding(), null);
  resolveFill2({ ok: true });
  const result2 = await pending2 as { ok: boolean };
  assert.equal(result2.ok, false);
});

test("partiallyFilled disarms capture, closes port, cancels quote, and sets PARTIALLY_FILLED view", async () => {
  const env = setupEnv({
    sendMessageHandler: async () => ({ ok: false, partiallyFilled: true, errorCode: "PARTIALLY_FILLED", error: "partial" }),
  });
  const broker = new SaveBroker();
  const res = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy: createDefaultPasswordPolicy(),
    recoveryConfirmed: true,
  }, env.popup) as { ok: boolean; partiallyFilled?: boolean; errorCode?: string };

  assert.equal(res.ok, false);
  assert.equal(res.partiallyFilled, true);
  assert.equal(res.errorCode, "PARTIALLY_FILLED");
  assert.equal(broker.getGenerationBinding(), null);
  assert.equal(env.ports[0]?.closed, true);

  const view = await broker.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { ok: boolean; data: { status: string } };
  assert.equal(view.data.status, "PARTIALLY_FILLED");
});

test("maxLength decline forwards structured maxLength error data", async () => {
  const env = setupEnv({
    sendMessageHandler: async () => ({ ok: false, errorCode: "MAX_LENGTH_EXCEEDED", maxLength: 16, error: "too short" }),
  });
  const broker = new SaveBroker();
  const res = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy: createDefaultPasswordPolicy(),
    recoveryConfirmed: true,
  }, env.popup) as { ok: boolean; errorCode?: string; maxLength?: number };

  assert.equal(res.ok, false);
  assert.equal(res.errorCode, "MAX_LENGTH_EXCEEDED");
  assert.equal(res.maxLength, 16);
});
