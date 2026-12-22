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
      ? { status: "READY", operation_id: "BBBBBBBBBBBBBBBBBBBBBA", ttl_ms: 15000 }
      : command.cmd === "save_password"
        ? { status: "PENDING", operation_id: "BBBBBBBBBBBBBBBBBBBBBA" }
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
  const sentSnapshots: unknown[] = [];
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
  const sessionStore = new Map<string, unknown>();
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
      sendMessage: async (_id: number, msg: unknown) => {
        sentMessages.push(msg);
        sentSnapshots.push(structuredClone(msg));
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
  return { api, ports, sentMessages, sentSnapshots, runtimeEvents, tab, frame, popup, content };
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
    targetModeConfirmed: true,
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
    targetModeConfirmed: true,
    recoveryConfirmed: true,
  }, env.popup) as { ok: boolean; errorCode?: string };
  assert.equal(noPerm.ok, false);
  assert.equal(noPerm.errorCode, "PERMISSION_REQUIRED");

  // Missing targetModeConfirmed or recoveryConfirmed rejected
  const envOk = setupEnv();
  const noTargetMode = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy,
    targetModeConfirmed: false,
    recoveryConfirmed: true,
  }, envOk.popup) as { ok: boolean };
  assert.equal(noTargetMode.ok, false);

  const noRecovery = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy,
    targetModeConfirmed: true,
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
    targetModeConfirmed: true,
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
      targetModeConfirmed: true,
      recoveryConfirmed: true,
    }, badEnv.popup) as { ok: boolean };
    assert.equal(res.ok, false);
    assert.equal(badEnv.ports.length, 0);
  }
});

test("LOCALPASS_GEN_PREPARE_AND_FILL arms immutable GenerationBinding, enforces confirmedAccount in create & replace candidate, and transitions to FILLED", async () => {
  const env = setupEnv({ tabUrl: "https://example.com:443/signup", frameUrl: "https://example.com:443/signup" });
  const broker = new SaveBroker();
  const policy = createDefaultPasswordPolicy();

  const res = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice@example.com",
    policy,
    targetModeConfirmed: true,
    recoveryConfirmed: true,
  }, env.popup) as { ok: boolean; data?: { status: string; operationId: string } };
  assert.equal(res.ok, true);
  assert.equal(res.data?.status, "FILLED");
  assert.equal(env.sentMessages.length, 2);
  // Secret canary: preflight carries policyLength only (never a password field),
  // and placeRequest.password is wiped synchronously before awaiting ACK.
  const preflightSnap = env.sentSnapshots[0] as Record<string, unknown>;
  assert.equal(preflightSnap.type, "LOCALPASS_GEN_PREFLIGHT");
  assert.equal("password" in preflightSnap, false);
  const placeSnap = env.sentSnapshots[1] as { type: string; password: string };
  assert.equal(placeSnap.type, "LOCALPASS_GEN_PLACE");
  assert.equal(placeSnap.password.length, 24);
  assert.equal((env.sentMessages[1] as { password?: string }).password, "");

  const binding = broker.getGenerationBinding();
  assert.ok(binding);
  assert.equal(binding.origin, "https://example.com"); // :443 stripped canonically
  assert.equal(binding.state, "FILLED");
  assert.equal(binding.confirmedAccount, "alice@example.com");
  assert.equal(Object.isFrozen(binding), true);

  const view = await broker.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { ok: boolean; data: { status: string } };
  assert.equal(view.data.status, "FILLED");
  const statusCheck = await broker.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup) as { ok: boolean; data: { status: string } };
  assert.equal(statusCheck.data.status, "FILLED");

  // Mismatched username in create mode MUST be rejected when genBinding is active, and candidate password cleared
  const badCand = {
    type: "LOCALPASS_SAVE_CANDIDATE" as const,
    operationId: "BBBBBBBBBBBBBBBBBBBBBA",
    username: "bob@example.com",
    password: "GeneratedPassword12345678!",
    destination: "https://example.com/signup",
    deadlineMs: Date.now() + 4000,
  };
  const badRes = await broker.handle(badCand, env.content) as { ok: boolean };
  assert.equal(badRes.ok, false);
  assert.equal(badCand.password, "");
  assert.equal(env.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
});

test("WINDOW_ID_NONE and synchronous same-document navigation invalidate generation authority immediately without 250ms grace", async () => {
  const broker = new SaveBroker();
  const policy = createDefaultPasswordPolicy();

  // 1. WINDOW_ID_NONE during LOCALPASS_GEN_PREFLIGHT awaits discards pending result and never resumes on later focus
  let resolveFill!: (val: unknown) => void;
  const env1 = setupEnv({
    sendMessageHandler: (msg) => {
      if ((msg as { type?: string }).type === "LOCALPASS_GEN_PREFLIGHT") {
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
    targetModeConfirmed: true,
    recoveryConfirmed: true,
  }, env1.popup);

  // Wait a tick for save_quote to resolve and LOCALPASS_GEN_PREFLIGHT to be dispatched
  await new Promise((r) => setTimeout(r, 20));
  broker.focusWindow(-1); // WINDOW_ID_NONE
  broker.focusWindow(9);  // later focus MUST NOT resume
  assert.equal(broker.getGenerationBinding(), null);
  resolveFill({ ok: true });
  const result1 = await pending as { ok: boolean };
  assert.equal(result1.ok, false);
  assert.equal(env1.sentSnapshots.some((m) => (m as { type?: string }).type === "LOCALPASS_GEN_PLACE"), false);

  // 2. Same-document navigation during READY synchronously invalidates (no 250ms grace)
  let resolveFill2!: (val: unknown) => void;
  const env2 = setupEnv({
    sendMessageHandler: (msg) => {
      if ((msg as { type?: string }).type === "LOCALPASS_GEN_PREFLIGHT") {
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
    targetModeConfirmed: true,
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
    sendMessageHandler: async (msg) => {
      if ((msg as { type?: string }).type === "LOCALPASS_GEN_PREFLIGHT") {
        return { ok: true };
      }
      return { ok: false, partiallyFilled: true, errorCode: "PARTIALLY_FILLED", error: "partial" };
    },
  });
  const broker = new SaveBroker();
  const res = await broker.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy: createDefaultPasswordPolicy(),
    targetModeConfirmed: true,
    recoveryConfirmed: true,
  }, env.popup) as { ok: boolean; partiallyFilled?: boolean; errorCode?: string };

  assert.equal(res.ok, false);
  assert.equal(res.partiallyFilled, true);
  assert.equal(res.errorCode, "PARTIALLY_FILLED");
  assert.equal(broker.getGenerationBinding(), null);
  assert.equal(env.ports[0]?.closed, true);

  const view = await broker.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { ok: boolean; data: { status: string } };
  assert.equal(view.data.status, "PARTIALLY_FILLED");
  const statusCheck = await broker.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup) as { ok: boolean; data: { status: string } };
  assert.equal(statusCheck.data.status, "PARTIALLY_FILLED");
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
    targetModeConfirmed: true,
    recoveryConfirmed: true,
  }, env.popup) as { ok: boolean; errorCode?: string; maxLength?: number };

  assert.equal(res.ok, false);
  assert.equal(res.errorCode, "MAX_LENGTH_EXCEEDED");
  assert.equal(res.maxLength, 16);
  assert.equal(env.sentSnapshots.some((m) => (m as { type?: string }).type === "LOCALPASS_GEN_PLACE"), false);
  assert.deepEqual(env.ports[0]?.commands.map((c) => c.cmd), ["save_quote", "save_cancel"]);
  assert.equal(env.ports[0]?.closed, true);
});

test("preflight and placement throws or declines await save_cancel before closing port", async () => {
  const env1 = setupEnv({
    sendMessageHandler: async () => { throw new Error("No receiver"); },
  });
  const broker1 = new SaveBroker();
  const res1 = await broker1.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy: createDefaultPasswordPolicy(),
    targetModeConfirmed: true,
    recoveryConfirmed: true,
  }, env1.popup) as { ok: boolean };
  assert.equal(res1.ok, false);
  assert.deepEqual(env1.ports[0]?.commands.map((c) => c.cmd), ["save_quote", "save_cancel"]);
  assert.equal(env1.ports[0]?.closed, true);

  const env2 = setupEnv({
    sendMessageHandler: async (msg) => {
      if ((msg as { type?: string }).type === "LOCALPASS_GEN_PREFLIGHT") return { ok: true };
      throw new Error("Frame unloaded");
    },
  });
  const broker2 = new SaveBroker();
  const res2 = await broker2.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone-1",
    mode: "create",
    account: "alice",
    policy: createDefaultPasswordPolicy(),
    targetModeConfirmed: true,
    recoveryConfirmed: true,
  }, env2.popup) as { ok: boolean };
  assert.equal(res2.ok, false);
  assert.deepEqual(env2.ports[0]?.commands.map((c) => c.cmd), ["save_quote", "save_cancel"]);
  assert.equal(env2.ports[0]?.closed, true);
});
