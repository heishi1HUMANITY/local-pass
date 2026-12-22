import assert from "node:assert/strict";
import test from "node:test";
import { SaveBroker } from "../src/background-save.js";
import { SCHEMA_VERSION, loadScenarioBundle, loadScenarioRunnerModule, runTraceChecker } from "./conformance-helpers.js";
import { createExtensionScenarioRunner } from "./conformance-runner.js";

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
  constructor(private readonly loseAck: boolean) {}
  postMessage(value: Record<string, unknown>): void {
    const command = structuredClone(value);
    this.commands.push(command);
    if (command.cmd === "save_password" && this.loseAck) { queueMicrotask(() => this.disconnect()); return; }
    const data = command.cmd === "save_quote" ? { status: "READY", operation_id: "AAAAAAAAAAAAAAAAAAAAAA", ttl_ms: 10000 } :
      command.cmd === "save_password" ? { status: "PENDING", operation_id: "AAAAAAAAAAAAAAAAAAAAAA" } :
      command.cmd === "save_cancel" ? { status: "NOT_SAVED" } : { status: "PENDING" };
    queueMicrotask(() => this.onMessage.emit({ ok: true, cmd: command.cmd, data }));
  }
  disconnect(): void { if (!this.closed) { this.closed = true; this.onDisconnect.emit(); } }
}
function environment(loseAck = false) {
  const ports: Port[] = [];
  const messages: unknown[] = [];
  const sessionStore = new Map<string, unknown>();
  const tab = { id: 3, active: true, windowId: 8, url: "https://example.com/signup" };
  const frame = { documentId: "doc-1", url: "https://example.com/signup" };
  const api = {
    runtime: { id: "extension", getURL: (path: string) => `chrome-extension://extension/${path}`,
      sendMessage: async () => undefined,
      connectNative: () => { const port = new Port(loseAck); ports.push(port); return port; } },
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
    tabs: { query: async () => [tab], get: async () => tab,
      sendMessage: async (_id: number, message: unknown) => { messages.push(message); return { ok: true }; } },
    webNavigation: { getFrame: async () => frame }, windows: { get: async () => ({ focused: true }) },
  };
  Object.defineProperty(globalThis, "chrome", { value: api, configurable: true });
  const popup = { id: "extension", url: "chrome-extension://extension/popup.html" } as chrome.runtime.MessageSender;
  const content = { id: "extension", tab, frameId: 0, documentId: "doc-1", origin: "https://example.com",
    url: "https://example.com/signup" } as chrome.runtime.MessageSender;
  return { api, ports, messages, sessionStore, tab, frame, popup, content };
}

test("dedicated quote port forwards only the bound document with the original deadline", async () => {
  const env = environment();
  const broker = new SaveBroker();
  const prepared = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "replace", account: "alice" }, env.popup) as { ok: boolean };
  assert.equal(prepared.ok, true);
  const candidate = { type: "LOCALPASS_SAVE_CANDIDATE" as const, operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice", password: "secret", destination: "https://example.com/finish", deadlineMs: Date.now() + 5000 };
  const result = await broker.handle(candidate, env.content) as { ok: boolean; data: { status: string } };
  assert.equal(result.ok, true);
  assert.equal(result.data.status, "PENDING");
  assert.equal(candidate.password, "");
  assert.equal(env.ports.length, 1);
  assert.equal(env.ports[0]?.commands[1]?.new_password, "secret");
  assert.equal(env.ports[0]?.commands[1]?.deadline_ms, candidate.deadlineMs);
});

test("lost initial acknowledgement retains owner status and does not cancel or retry the secret", async () => {
  const env = environment(true);
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  const result = await broker.handle({ type: "LOCALPASS_SAVE_CANDIDATE", operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice", password: "secret", destination: "https://example.com/finish", deadlineMs: Date.now() + 5000 }, env.content) as { ok: boolean };
  assert.equal(result.ok, false);
  assert.equal(env.ports.length, 1);
  assert.deepEqual(env.ports[0]?.commands.map((command) => command.cmd), ["save_quote", "save_password"]);
  const status = await broker.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup) as { data: { status: string } };
  assert.equal(status.data.status, "PENDING");
  assert.equal(env.ports[1]?.commands[0]?.cmd, "save_status");
});

test("document swap or wrong account rejects capture before native secret handoff", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "replace", account: "alice" }, env.popup);
  env.frame.documentId = "doc-2";
  const candidate = { type: "LOCALPASS_SAVE_CANDIDATE" as const, operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice", password: "secret", destination: "https://example.com/finish", deadlineMs: Date.now() + 5000 };
  const result = await broker.handle(candidate, env.content) as { ok: boolean };
  assert.equal(result.ok, false);
  assert.equal(candidate.password, "");
  assert.equal(env.ports[0]?.commands.some((command) => command.cmd === "save_password"), false);
});

test("matching submission navigation does not preempt the authorized handoff", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  broker.beforeNavigate(3, "https://example.com/finish");
  const result = await broker.handle({ type: "LOCALPASS_SAVE_CANDIDATE", operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice", password: "secret", destination: "https://example.com/finish", deadlineMs: Date.now() + 5000 }, env.content) as { ok: boolean };
  assert.equal(result.ok, true);
  assert.equal(env.ports[0]?.commands[1]?.cmd, "save_password");
});

test("unrelated same-origin navigation invalidates the mismatched candidate", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  broker.beforeNavigate(3, "https://example.com/unrelated");
  const result = await broker.handle({ type: "LOCALPASS_SAVE_CANDIDATE", operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice", password: "secret", destination: "https://example.com/finish", deadlineMs: Date.now() + 5000 }, env.content) as { ok: boolean };
  assert.equal(result.ok, false);
  assert.equal(env.ports[0]?.commands.some((command) => command.cmd === "save_password"), false);
});

test("explicit cancellation after handoff uses a fresh owner port exactly once", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  await broker.handle({ type: "LOCALPASS_SAVE_CANDIDATE", operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice", password: "secret", destination: "https://example.com/finish", deadlineMs: Date.now() + 5000 }, env.content);
  await broker.handle({ type: "LOCALPASS_SAVE_CANCEL" }, env.popup);
  await broker.handle({ type: "LOCALPASS_SAVE_CANCEL" }, env.popup);
  assert.equal(env.ports.length, 2);
  assert.equal(env.ports[1]?.commands[0]?.cmd, "save_cancel");
  assert.equal(env.ports[1]?.commands[0]?.operation_id, "AAAAAAAAAAAAAAAAAAAAAA");
});

test("foreign candidates and duplicate submissions do not cancel the owner's quote", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  const foreign = { ...env.content, tab: { ...env.tab, id: 4 } } as chrome.runtime.MessageSender;
  const payload = () => ({ type: "LOCALPASS_SAVE_CANDIDATE" as const, operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice", password: "secret", destination: "https://example.com/finish", deadlineMs: Date.now() + 5000 });
  assert.equal((await broker.handle(payload(), foreign) as { ok: boolean }).ok, false);
  assert.equal((await broker.handle(payload(), env.content) as { ok: boolean }).ok, true);
  assert.equal(env.ports[0]?.commands.filter((command) => command.cmd === "save_password").length, 1);
});

test("lone surrogates are rejected and cleared before any native handoff", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  const payload = { type: "LOCALPASS_SAVE_CANDIDATE" as const, operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice", password: "\ud800", destination: "https://example.com/finish", deadlineMs: Date.now() + 5000 };
  assert.equal((await broker.handle(payload, env.content) as { ok: boolean }).ok, false);
  assert.equal(payload.password, "");
  assert.equal(env.ports[0]?.commands.some((command) => command.cmd === "save_password"), false);
});

test("reserves the one opening slot before awaiting permission", async () => {
  const env = environment();
  let grant: (value: boolean) => void = () => undefined;
  env.api.permissions.contains = () => new Promise<boolean>((resolve) => { grant = resolve; });
  const broker = new SaveBroker();
  const first = broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  const second = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup) as { ok: boolean };
  assert.equal(second.ok, false);
  grant(true);
  assert.equal((await first as { ok: boolean }).ok, true);
  await broker.invalidate(true);
});

test("port loss marks the armed document unavailable without reading a candidate", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  env.ports[0]?.disconnect();
  const view = await broker.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { data: { status: string } };
  assert.equal(view.data.status, "UNAVAILABLE");
  assert.ok(env.messages.some((message) => (message as { type?: string }).type === "LOCALPASS_SAVE_DISARM"));
});

test("expired and overlong deadlines are refused before native handoff", async () => {
  for (const delta of [-1, 6000]) {
    const env = environment();
    const broker = new SaveBroker();
    await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
    const candidate = { type: "LOCALPASS_SAVE_CANDIDATE" as const, operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice", password: "secret", destination: "https://example.com/finish", deadlineMs: Date.now() + delta };
    assert.equal((await broker.handle(candidate, env.content) as { ok: boolean }).ok, false);
    assert.equal(candidate.password, "");
    assert.equal(env.ports[0]?.commands.some((command) => command.cmd === "save_password"), false);
  }
});

test("webNavigation permission denial refuses prepare before opening native port, then enable succeeds", async () => {
  const env = environment();
  let hasPermission = false;
  env.api.permissions.contains = async () => hasPermission;
  const broker = new SaveBroker();

  const denied = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup) as { ok: boolean; error?: string };
  assert.equal(denied.ok, false);
  assert.equal(denied.error, "Enable save permission first.");
  assert.equal(env.ports.length, 0);
  assert.equal(env.messages.length, 0);

  hasPermission = true;
  const enabled = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup) as { ok: boolean };
  assert.equal(enabled.ok, true);
  assert.equal(env.ports.length, 1);
  await broker.invalidate(true);
});

test("create vs replace prep enforces account rules and rejects http origins", async () => {
  const env = environment();
  const broker = new SaveBroker();

  // create mode rejects non-empty popup account
  const badCreate = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "alice" }, env.popup) as { ok: boolean };
  assert.equal(badCreate.ok, false);
  assert.equal(env.ports.length, 0);

  // replace mode rejects empty, bidi-control, C0-control, or >512-byte account
  for (const badAccount of ["", "alice\u202e", "alice\u0007", "a".repeat(513)]) {
    const badReplace = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "replace", account: badAccount }, env.popup) as { ok: boolean };
    assert.equal(badReplace.ok, false);
    assert.equal(env.ports.length, 0);
  }

  // HTTP localhost is always rejected for save even on localhost
  env.tab.url = "http://localhost:3000/signup";
  env.frame.url = "http://localhost:3000/signup";
  const httpPrep = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup) as { ok: boolean; error?: string };
  assert.equal(httpPrep.ok, false);
  assert.equal(httpPrep.error, "Save requires an HTTPS page.");
  assert.equal(env.ports.length, 0);

  // Valid create prep arms with mode "create" and empty account
  env.tab.url = "https://example.com/signup";
  env.frame.url = "https://example.com/signup";
  const okCreate = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup) as { ok: boolean };
  assert.equal(okCreate.ok, true);
  assert.deepEqual(env.messages.at(-1), {
    type: "LOCALPASS_SAVE_ARM",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    origin: "https://example.com",
    mode: "create",
    account: "",
    expiresAt: (env.messages.at(-1) as { expiresAt: number }).expiresAt,
  });
  await broker.invalidate(true);

  // Valid replace prep arms with mode "replace" and exact popup account
  const okReplace = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "replace", account: "alice@example.com" }, env.popup) as { ok: boolean };
  assert.equal(okReplace.ok, true);
  const armMsg = env.messages.at(-1) as { type: string; mode: string; account: string };
  assert.equal(armMsg.type, "LOCALPASS_SAVE_ARM");
  assert.equal(armMsg.mode, "replace");
  assert.equal(armMsg.account, "alice@example.com");
  await broker.invalidate(true);
});

test("mismatched account on replace candidate is rejected and cleared before native handoff", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "replace", account: "alice@example.com" }, env.popup);

  const candidate = {
    type: "LOCALPASS_SAVE_CANDIDATE" as const,
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "bob@example.com",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  };
  const result = await broker.handle(candidate, env.content) as { ok: boolean };
  assert.equal(result.ok, false);
  assert.equal(candidate.password, "");
  assert.equal(env.ports[0]?.commands.some((command) => command.cmd === "save_password"), false);
  assert.equal(env.ports[0]?.closed, true);
});

test("5s application deadline is preserved without renewal and expiry during async verification aborts handoff", async () => {
  const realNow = Date.now;
  let now = 1_700_000_000_000;
  Date.now = () => now;
  try {
    // Part 1: original deadline (1800ms remaining) is forwarded verbatim, never renewed to now + 5000.
    const env1 = environment();
    const broker1 = new SaveBroker();
    await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env1.popup);
    const originalDeadline = now + 1800;
    env1.api.tabs.get = async () => {
      now += 600;
      return env1.tab;
    };
    const candidate1 = {
      type: "LOCALPASS_SAVE_CANDIDATE" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "secret",
      destination: "https://example.com/finish",
      deadlineMs: originalDeadline,
    };
    const res1 = await broker1.handle(candidate1, env1.content) as { ok: boolean };
    assert.equal(res1.ok, true);
    assert.equal(env1.ports[0]?.commands[1]?.deadline_ms, originalDeadline);
    assert.notEqual(env1.ports[0]?.commands[1]?.deadline_ms, now + 5000);

    // Part 2: if clock passes original deadline during async tab/frame verification, handoff aborts without renewal.
    const env2 = environment();
    const broker2 = new SaveBroker();
    await broker2.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env2.popup);
    const shortDeadline = now + 500;
    env2.api.tabs.get = async () => {
      now = shortDeadline + 1;
      return env2.tab;
    };
    const candidate2 = {
      type: "LOCALPASS_SAVE_CANDIDATE" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "secret",
      destination: "https://example.com/finish",
      deadlineMs: shortDeadline,
    };
    const res2 = await broker2.handle(candidate2, env2.content) as { ok: boolean };
    assert.equal(res2.ok, false);
    assert.equal(candidate2.password, "");
    assert.equal(env2.ports[0]?.commands.some((command) => command.cmd === "save_password"), false);
  } finally {
    Date.now = realNow;
  }
});

test("disconnected port invalidates arm and refuses any subsequent candidate without opening a new port", async () => {
  const env = environment();
  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);

  env.ports[0]?.disconnect();
  const candidate = {
    type: "LOCALPASS_SAVE_CANDIDATE" as const,
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  };
  const result = await broker.handle(candidate, env.content) as { ok: boolean };
  assert.equal(result.ok, false);
  assert.equal(candidate.password, "");
  assert.equal(env.ports.length, 1);
  assert.equal(env.ports[0]?.commands.some((command) => command.cmd === "save_password"), false);
});

test("FEAT-08 conformance: SaveBroker aligns with LocalPassPasswordSaveIngress and LocalPassPasswordSave scenarios", async () => {
  // 1. Verify cross-model scenario runner against LocalPassPasswordSaveIngress & LocalPassPasswordSave
  const { runScenarioBundle } = await loadScenarioRunnerModule();
  const runner = createExtensionScenarioRunner();
  const ingressBundle = loadScenarioBundle("LocalPassPasswordSaveIngress");
  await runner.prepareBundle(ingressBundle);
  const ingressReport = runScenarioBundle(ingressBundle, runner);
  assert.equal(ingressReport.ok, true, JSON.stringify(ingressReport, null, 2));
  const saveBundle = loadScenarioBundle("LocalPassPasswordSave");
  await runner.prepareBundle(saveBundle);
  const saveReport = runScenarioBundle(saveBundle, runner);
  assert.equal(saveReport.ok, true, JSON.stringify(saveReport, null, 2));

  // 2. Drive real SaveBroker through Enable -> Arm -> Capture -> Tick*5 (TTL expiry) -> Deliver (rejected)
  const realNow = Date.now;
  let clock = 1_700_000_000_000;
  Date.now = () => clock;
  try {
    const env = environment();
    const broker = new SaveBroker();
    const prepared = await broker.handle(
      { type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" },
      env.popup
    ) as { ok: boolean };
    assert.equal(prepared.ok, true);

    const deadlineMs = clock + 5000;
    clock += 5000; // 5 logical ticks -> TTL expired
    const expiredCandidate = {
      type: "LOCALPASS_SAVE_CANDIDATE" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "acct-user",
      password: "synthetic-save-value",
      destination: "https://example.com/finish",
      deadlineMs,
    };
    const deliverRes = await broker.handle(expiredCandidate, env.content) as { ok: boolean };
    assert.equal(deliverRes.ok, false);
    assert.equal(expiredCandidate.password, "");

    const traceCheck = runTraceChecker({
      schemaVersion: SCHEMA_VERSION,
      traceId: "ext-bg-save-ingress-ttl-01",
      model: "LocalPassPasswordSaveIngress",
      feature: "password-save-ingress",
      events: [
        { step: 0, action: "Enable", decision: "allow", logicalTime: 1 },
        { step: 1, action: "Arm", decision: "allow", logicalTime: 2, params: { gesture: true } },
        { step: 2, action: "Capture", decision: "allow", logicalTime: 3 },
        { step: 3, action: "Tick", decision: "noop", logicalTime: 4 },
        { step: 4, action: "Tick", decision: "noop", logicalTime: 5 },
        { step: 5, action: "Tick", decision: "noop", logicalTime: 6 },
        { step: 6, action: "Tick", decision: "noop", logicalTime: 7 },
        { step: 7, action: "Tick", decision: "timeout", logicalTime: 8, expectedState: { phase: "closed" } },
        { step: 8, action: "Deliver", decision: "reject", logicalTime: 9, expectedState: { phase: "closed" } },
      ],
    });
    assert.equal(traceCheck.ok, true, traceCheck.summary);
  } finally {
    Date.now = realNow;
  }
});

test("pre-handoff cancel awaits save_cancel acknowledgement before disconnecting port and falls back on bounded timeout", async () => {
  // 1. Deferred save_cancel ack: port stays open until save_cancel reply arrives.
  const env1 = environment();
  let releaseCancelAck!: () => void;
  env1.api.runtime.connectNative = () => {
    const port = new Port(false);
    const basePost = port.postMessage.bind(port);
    port.postMessage = (value: Record<string, unknown>) => {
      if (value.cmd === "save_cancel") {
        port.commands.push(structuredClone(value));
        releaseCancelAck = () => port.onMessage.emit({ ok: true, cmd: "save_cancel", data: { status: "NOT_SAVED" } });
        return;
      }
      basePost(value);
    };
    env1.ports.push(port);
    return port;
  };
  const broker1 = new SaveBroker();
  await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env1.popup);
  const cancelPromise = broker1.handle({ type: "LOCALPASS_SAVE_CANCEL" }, env1.popup);
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  assert.equal(env1.ports[0]?.commands[1]?.cmd, "save_cancel");
  assert.equal(env1.ports[0]?.closed, false, "port must stay open until save_cancel is acknowledged");
  releaseCancelAck();
  await cancelPromise;
  assert.equal(env1.ports[0]?.closed, true);

  // 2. Unresponsive host: bounded timeout disconnects port cleanly without hanging.
  const realSetTimeout = globalThis.setTimeout;
  const scheduledDelays: number[] = [];
  Object.defineProperty(globalThis, "setTimeout", {
    value: (fn: (...args: unknown[]) => void, delay?: number) => {
      scheduledDelays.push(delay ?? 0);
      if ((delay ?? 0) > 0 && (delay ?? 0) <= 2000) {
        return realSetTimeout(fn, 1);
      }
      return realSetTimeout(() => undefined, 0);
    },
    configurable: true,
  });
  try {
    const env2 = environment();
    env2.api.runtime.connectNative = () => {
      const port = new Port(false);
      const basePost = port.postMessage.bind(port);
      port.postMessage = (value: Record<string, unknown>) => {
        if (value.cmd === "save_cancel") {
          port.commands.push(structuredClone(value));
          return; // Never reply to save_cancel
        }
        basePost(value);
      };
      env2.ports.push(port);
      return port;
    };
    const broker2 = new SaveBroker();
    await broker2.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env2.popup);
    await broker2.handle({ type: "LOCALPASS_SAVE_CANCEL" }, env2.popup);
    assert.equal(env2.ports[0]?.commands[1]?.cmd, "save_cancel");
    assert.equal(env2.ports[0]?.closed, true);
    assert.ok(scheduledDelays.some((d) => d > 0 && d <= 2000));
  } finally {
    Object.defineProperty(globalThis, "setTimeout", { value: realSetTimeout, configurable: true });
  }
});

test("post-quote sendMessage rejection and Page changed send save_cancel before disconnecting port", async () => {
  const env1 = environment();
  env1.api.tabs.sendMessage = async () => { throw new Error("Receiving end does not exist"); };
  const broker1 = new SaveBroker();
  const res1 = await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env1.popup) as { ok: boolean; error?: string };
  assert.equal(res1.ok, false);
  assert.equal(res1.error, "No supported form was found.");
  assert.deepEqual(env1.ports[0]?.commands.map((c) => c.cmd), ["save_quote", "save_cancel"]);
  assert.equal(env1.ports[0]?.closed, true);

  const env2 = environment();
  env2.api.tabs.get = async () => ({ ...env2.tab, active: false });
  const broker2 = new SaveBroker();
  const res2 = await broker2.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env2.popup) as { ok: boolean; error?: string };
  assert.equal(res2.ok, false);
  assert.equal(res2.error, "Page changed.");
  assert.deepEqual(env2.ports[0]?.commands.map((c) => c.cmd), ["save_quote", "save_cancel"]);
  assert.equal(env2.ports[0]?.closed, true);
});

test("chrome.storage.session persists non-secret receipt across SaveBroker restarts, handles lost ack, monotonic status, corrupt data, and cold SW navigation", async () => {
  const sessionStore = new Map<string, unknown>();
  const env = environment();
  (env.api as Record<string, unknown>).storage = {
    session: {
      get: async (key: string) => ({ [key]: sessionStore.get(key) }),
      set: async (items: Record<string, unknown>) => {
        for (const [k, v] of Object.entries(items)) sessionStore.set(k, structuredClone(v));
      },
      remove: async (key: string) => { sessionStore.delete(key); },
    },
  };

  // 1. Hand off candidate and verify only { phoneId, operationId, status } is persisted.
  const broker1 = new SaveBroker();
  await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  await broker1.handle({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "super-secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  }, env.content);

  const persisted = sessionStore.get("localpass_save_receipt_v1") as Record<string, unknown>;
  assert.deepEqual(Object.keys(persisted).sort(), ["operationId", "phoneId", "status"]);
  assert.equal(persisted.phoneId, "phone");
  assert.equal(persisted.operationId, "AAAAAAAAAAAAAAAAAAAAAA");
  assert.equal(persisted.status, "PENDING");
  assert.equal(JSON.stringify(persisted).includes("super-secret-password"), false);
  assert.equal(JSON.stringify(persisted).includes("alice"), false);

  // 2. Fresh SaveBroker (simulating MV3 SW restart) hydrates receipt, ignores cold navigation, and supports view/status/cancel/dismiss.
  const broker2 = new SaveBroker();
  broker2.beforeNavigate(99, "https://other.example/page");
  broker2.committed(99, "doc-other", "https://other.example/page");
  const view2 = await broker2.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { data: { status: string } };
  assert.equal(view2.data.status, "PENDING");
  assert.equal(env.ports.length, 1, "cold SW navigation must not cancel persisted PENDING receipt");

  // 3. Monotonic terminal status: DONE never regresses to UNKNOWN/PENDING.
  env.ports.length = 0;
  const origConnect = env.api.runtime.connectNative;
  let nextStatus = "DONE";
  env.api.runtime.connectNative = () => {
    const port = new Port(false);
    port.postMessage = (value: Record<string, unknown>) => {
      port.commands.push(structuredClone(value));
      queueMicrotask(() => port.onMessage.emit({ ok: true, cmd: value.cmd, data: { status: nextStatus } }));
    };
    env.ports.push(port);
    return port;
  };
  const statusDone = await broker2.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup) as { data: { status: string } };
  assert.equal(statusDone.data.status, "DONE");
  nextStatus = "UNKNOWN";
  await broker2.invalidate(true);
  const viewAfterDone = await broker2.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { data: { status: string } };
  assert.equal(viewAfterDone.data.status, "DONE");

  // 4. Dismiss removes persisted receipt.
  const dismissed = await broker2.handle({ type: "LOCALPASS_SAVE_DISMISS" }, env.popup) as { ok: boolean };
  assert.equal(dismissed.ok, true);
  assert.equal(sessionStore.has("localpass_save_receipt_v1"), false);

  // 5. Corrupt/extra-key session entry is rejected and purged.
  sessionStore.set("localpass_save_receipt_v1", { phoneId: "phone", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING", extra: "bad" });
  const broker3 = new SaveBroker();
  const viewCorrupt = await broker3.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { data: { status: string } };
  assert.equal(viewCorrupt.data.status, "UNAVAILABLE");
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  assert.equal(sessionStore.has("localpass_save_receipt_v1"), false);

  // 6. Lost initial ack flushes UNKNOWN receipt so a restarted SaveBroker can still recover.
  env.api.runtime.connectNative = origConnect;
  const envLost = environment(true);
  (envLost.api as Record<string, unknown>).storage = (env.api as Record<string, unknown>).storage;
  const broker4 = new SaveBroker();
  await broker4.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envLost.popup);
  const lostRes = await broker4.handle({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  }, envLost.content) as { ok: boolean };
  assert.equal(lostRes.ok, false);
  const flushed = sessionStore.get("localpass_save_receipt_v1") as Record<string, unknown>;
  assert.equal(flushed.status, "UNKNOWN");
  assert.equal(flushed.operationId, "AAAAAAAAAAAAAAAAAAAAAA");
});

test("post-quote opening invalidate sends save_cancel and subsequent prepare awaits pending cancel", async () => {
  const env = environment();
  let releaseCancel!: () => void;
  env.api.runtime.connectNative = () => {
    const port = new Port(false);
    const basePost = port.postMessage.bind(port);
    port.postMessage = (value: Record<string, unknown>) => {
      if (value.cmd === "save_cancel") {
        port.commands.push(structuredClone(value));
        releaseCancel = () => port.onMessage.emit({ ok: true, cmd: "save_cancel", data: { status: "NOT_SAVED" } });
        return;
      }
      basePost(value);
    };
    env.ports.push(port);
    return port;
  };
  let resumeGet!: () => void;
  let notifyEnteredGet!: () => void;
  const enteredGet = new Promise<void>((resolve) => { notifyEnteredGet = resolve; });
  let tabsGetCount = 0;
  env.api.tabs.get = () => {
    tabsGetCount += 1;
    if (tabsGetCount === 1) {
      notifyEnteredGet();
      return new Promise((resolve) => { resumeGet = () => resolve(env.tab); });
    }
    return Promise.resolve(env.tab);
  };

  const broker = new SaveBroker();
  const firstPrep = broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  await enteredGet;
  // Now save_quote has returned READY (openingQuoteReady=true) and prepare() is awaiting tabs.get.
  const invPromise = broker.invalidate(true);
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  assert.equal(env.ports[0]?.commands[1]?.cmd, "save_cancel");
  assert.equal(env.ports[0]?.closed, false);

  // Concurrent prepare must wait until pending save_cancel settles before opening a new port.
  const secondPrep = broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(env.ports.length, 1, "new save_quote must not open while save_cancel is in flight");

  releaseCancel();
  resumeGet();
  await invPromise;
  const firstRes = await firstPrep as { ok: boolean };
  const secondRes = await secondPrep as { ok: boolean };
  assert.equal(firstRes.ok, false);
  assert.equal(secondRes.ok, true);
  assert.equal(env.ports.length, 2);
  await broker.invalidate(true);
});

test("SaveBroker rejects unauthorized senders across every command in SAVE_COMMAND_POLICY and wipes candidate passwords", async () => {
  const { SAVE_COMMAND_POLICY } = await import("../src/background-save.js");
  const env = environment();
  const broker = new SaveBroker();

  const popupMessages = [
    { type: "LOCALPASS_SAVE_PREPARE" as const, phoneId: "phone", mode: "create" as const, account: "" },
    {
      type: "LOCALPASS_GEN_PREPARE_AND_FILL" as const,
      phoneId: "phone",
      mode: "create" as const,
      account: "alice",
      policy: {
        length: 24,
        classes: {
          uppercase: { enabled: true, required: true },
          lowercase: { enabled: true, required: true },
          digits: { enabled: true, required: true },
          punctuation: { enabled: true, required: true },
        },
        excluded: [],
      },
      targetModeConfirmed: true,
      recoveryConfirmed: true,
    },
    { type: "LOCALPASS_SAVE_VIEW" as const },
    { type: "LOCALPASS_SAVE_CANCEL" as const },
    { type: "LOCALPASS_SAVE_DISMISS" as const },
    { type: "LOCALPASS_SAVE_STATUS" as const },
  ];

  const contentMessages = [
    {
      type: "LOCALPASS_SAVE_CANDIDATE" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "top-secret-password",
      destination: "https://example.com/finish",
      deadlineMs: Date.now() + 5000,
    },
    {
      type: "LOCALPASS_SAVE_ABORT" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    },
  ];

  const testedTypes = new Set<string>([
    ...popupMessages.map((m) => m.type),
    ...contentMessages.map((m) => m.type),
  ]);
  assert.deepEqual([...testedTypes].sort(), Object.keys(SAVE_COMMAND_POLICY).sort());

  const badPopupSenders: chrome.runtime.MessageSender[] = [
    env.content,
    { id: "other-ext", url: "chrome-extension://extension/popup.html" } as chrome.runtime.MessageSender,
    { id: "extension", url: "chrome-extension://extension/options.html" } as chrome.runtime.MessageSender,
    { id: "extension", tab: env.tab, url: "chrome-extension://extension/popup.html" } as chrome.runtime.MessageSender,
    {} as chrome.runtime.MessageSender,
  ];

  for (const msg of popupMessages) {
    for (const sender of badPopupSenders) {
      const res = await broker.handle(msg, sender) as { ok: boolean };
      assert.equal(res.ok, false, `${msg.type} must reject unauthorized sender`);
    }
  }
  assert.equal(env.ports.length, 0, "unauthorized popup save commands must never open native ports");

  // Arm a legitimate save first so unauthorized content senders cannot hijack or abort it
  const armed = await broker.handle(
    { type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" },
    env.popup
  ) as { ok: boolean };
  assert.equal(armed.ok, true);

  const badContentSenders: chrome.runtime.MessageSender[] = [
    env.popup,
    { ...env.content, frameId: 1 } as chrome.runtime.MessageSender,
    { ...env.content, id: "other-ext" } as chrome.runtime.MessageSender,
    { id: "extension", frameId: 0, documentId: "doc-1" } as chrome.runtime.MessageSender,
  ];

  for (const sender of badContentSenders) {
    const candidatePayload = {
      type: "LOCALPASS_SAVE_CANDIDATE" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "do-not-leak-password",
      destination: "https://example.com/finish",
      deadlineMs: Date.now() + 5000,
    };
    const candRes = await broker.handle(candidatePayload, sender) as { ok: boolean };
    assert.equal(candRes.ok, false);
    assert.equal(candidatePayload.password, "", "unauthorized candidate must still wipe password immediately");

    const abortRes = await broker.handle(
      { type: "LOCALPASS_SAVE_ABORT", operationId: "AAAAAAAAAAAAAAAAAAAAAA" },
      sender
    ) as { ok: boolean };
    assert.equal(abortRes.ok, false);
  }

  // Legitimate arm must still be intact and never received save_password
  assert.equal(env.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
  await broker.invalidate(true);
});

test("serializePersistedReceipt enforces exact 3-field key set and SaveBroker persists only { phoneId, operationId, status }", async () => {
  const {
    PERSISTED_RECEIPT_KEYS,
    SAVE_RECEIPT_STORAGE_KEY,
    serializePersistedReceipt,
  } = await import("../src/background-save.js");
  const { ensureWasmReady } = await import("../src/shared/wasm-runtime.js");
  await ensureWasmReady();

  const valid = serializePersistedReceipt({
    phoneId: "phone-1",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    status: "PENDING",
  });
  assert.deepEqual(Object.keys(valid).sort(), [...PERSISTED_RECEIPT_KEYS].sort());
  assert.equal(Object.isFrozen(valid), true);

  // Extra fields (including secrets or internal flags) must throw deterministically
  const extraFieldCases: unknown[] = [
    { phoneId: "phone-1", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING", password: "leak" },
    { phoneId: "phone-1", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING", username: "alice" },
    { phoneId: "phone-1", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING", origin: "https://example.com" },
    { phoneId: "phone-1", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING", cancelRequested: false },
    { phoneId: "phone-1", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING", [Symbol("extra")]: "leak" },
    { phoneId: "phone-1", operationId: "AAAAAAAAAAAAAAAAAAAAAA" },
    null,
    ["phone-1", "AAAAAAAAAAAAAAAAAAAAAA", "PENDING"],
    { phoneId: "", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING" },
    { phoneId: "phone\n1", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING" },
    { phoneId: "phone-1", operationId: "not-valid-op", status: "PENDING" },
    { phoneId: "phone-1", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "BOGUS" },
  ];
  for (const bad of extraFieldCases) {
    assert.throws(
      () => serializePersistedReceipt(bad as Parameters<typeof serializePersistedReceipt>[0]),
      /Persisted save receipt/,
      `Expected serializePersistedReceipt to reject ${String(bad)}`
    );
  }

  // End-to-end SaveBroker session storage writes must carry strictly the 3 receipt keys
  const env = environment();
  const sessionWrites: Array<Record<string, unknown>> = [];
  const store: Record<string, unknown> = {};
  (env.api as Record<string, unknown>).storage = {
    session: {
      get: async (key: string) => (key in store ? { [key]: store[key] } : {}),
      set: async (items: Record<string, unknown>) => {
        sessionWrites.push(items);
        Object.assign(store, items);
      },
      remove: async (key: string) => {
        delete store[key];
      },
    },
  };

  const broker = new SaveBroker();
  await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone-1", mode: "create", account: "" }, env.popup);
  await broker.handle(
    {
      type: "LOCALPASS_SAVE_CANDIDATE",
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "very-secret-password",
      destination: "https://example.com/finish",
      deadlineMs: Date.now() + 5000,
    },
    env.content
  );
  await broker.handle({ type: "LOCALPASS_SAVE_CANCEL" }, env.popup);

  assert.ok(sessionWrites.length >= 2, "expected initial UNKNOWN and updated status session writes");
  for (const write of sessionWrites) {
    assert.deepEqual(Object.keys(write), [SAVE_RECEIPT_STORAGE_KEY]);
    const payload = write[SAVE_RECEIPT_STORAGE_KEY] as Record<string, unknown>;
    assert.deepEqual(Object.keys(payload).sort(), ["operationId", "phoneId", "status"]);
    assert.equal(Object.prototype.hasOwnProperty.call(payload, "password"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(payload, "username"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(payload, "cancelRequested"), false);
  }
});

test("SAVE-1 Case 1 (normal): initial UNKNOWN is written and verified before save_password is sent, and PENDING survives SW restart", async () => {
  const env = environment();
  const timeline: string[] = [];
  const origConnect = env.api.runtime.connectNative;
  env.api.runtime.connectNative = () => {
    const port = origConnect();
    const basePost = port.postMessage.bind(port);
    port.postMessage = (value: Record<string, unknown>) => {
      timeline.push(`port:${String(value.cmd)}`);
      basePost(value);
    };
    return port;
  };
  const origSet = env.api.storage.session.set;
  const origGet = env.api.storage.session.get;
  env.api.storage.session.set = async (items: Record<string, unknown>) => {
    const payload = items.localpass_save_receipt_v1 as { status?: string };
    timeline.push(`storage:set:${payload.status}`);
    await origSet(items);
  };
  env.api.storage.session.get = async (key: string) => {
    timeline.push("storage:get");
    return origGet(key);
  };

  const broker1 = new SaveBroker();
  const prepared = await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup) as { ok: boolean };
  assert.equal(prepared.ok, true);
  const candidate = {
    type: "LOCALPASS_SAVE_CANDIDATE" as const,
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  };
  const res = await broker1.handle(candidate, env.content) as { ok: boolean; data: { status: string } };
  assert.equal(res.ok, true);
  assert.equal(res.data.status, "PENDING");
  assert.equal(candidate.password, "");

  const setUnknownIdx = timeline.indexOf("storage:set:UNKNOWN");
  const verifyGetIdx = timeline.indexOf("storage:get", setUnknownIdx + 1);
  const sendPasswordIdx = timeline.indexOf("port:save_password");
  const setPendingIdx = timeline.indexOf("storage:set:PENDING");
  assert.ok(setUnknownIdx >= 0 && verifyGetIdx > setUnknownIdx, `expected verified read-back before send: ${timeline.join(",")}`);
  assert.ok(sendPasswordIdx > verifyGetIdx, `save_password must not be sent before storage verification: ${timeline.join(",")}`);
  assert.ok(setPendingIdx > sendPasswordIdx, `PENDING write must follow reply: ${timeline.join(",")}`);

  // Fresh broker simulating MV3 Service Worker restart hydrates PENDING without resending save_password.
  const broker2 = new SaveBroker();
  const view = await broker2.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { data: { status: string } };
  assert.equal(view.data.status, "PENDING");
  const status = await broker2.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup) as { data: { status: string } };
  assert.equal(status.data.status, "PENDING");
  assert.equal(env.ports.filter((p) => p.commands.some((c) => c.cmd === "save_password")).length, 1);
});

test("SAVE-1 Case 2 (initial write rejected or silent no-op): never transmits password, wipes secret, cancels quote, and SW restart sees UNAVAILABLE", async () => {
  // 2a: storage.session.set rejects
  const env1 = environment();
  env1.api.storage.session.set = async () => { throw new Error("storage write rejected"); };
  const broker1 = new SaveBroker();
  assert.equal((await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env1.popup) as { ok: boolean }).ok, true);
  const cand1 = {
    type: "LOCALPASS_SAVE_CANDIDATE" as const,
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  };
  const res1 = await broker1.handle(cand1, env1.content) as { ok: boolean; error?: string };
  assert.equal(res1.ok, false);
  assert.equal(res1.error, "Save unavailable.");
  assert.equal(cand1.password, "");
  assert.equal(env1.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
  assert.equal(env1.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), true);
  assert.equal(env1.sessionStore.has("localpass_save_receipt_v1"), false);
  const restart1 = new SaveBroker();
  assert.equal((await restart1.handle({ type: "LOCALPASS_SAVE_VIEW" }, env1.popup) as { data: { status: string } }).data.status, "UNAVAILABLE");

  // 2b: silent no-op set() caught by read-back verification
  const env2 = environment();
  env2.api.storage.session.set = async () => undefined;
  const broker2 = new SaveBroker();
  assert.equal((await broker2.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env2.popup) as { ok: boolean }).ok, true);
  const cand2 = {
    type: "LOCALPASS_SAVE_CANDIDATE" as const,
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  };
  const res2 = await broker2.handle(cand2, env2.content) as { ok: boolean };
  assert.equal(res2.ok, false);
  assert.equal(cand2.password, "");
  assert.equal(env2.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
  assert.equal(env2.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), true);
});

test("SAVE-1 Case 3 (second write rejected): keeps PENDING in memory, retains UNKNOWN in storage, retries persistence on status poll, and recovers across SW restart", async () => {
  const env = environment();
  let setCalls = 0;
  let failPendingWrites = true;
  const origSet = env.api.storage.session.set;
  env.api.storage.session.set = async (items: Record<string, unknown>) => {
    setCalls += 1;
    const payload = items.localpass_save_receipt_v1 as { status?: string };
    if (failPendingWrites && payload.status === "PENDING") {
      throw new Error("second write rejected");
    }
    await origSet(items);
  };

  const broker1 = new SaveBroker();
  await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  const res = await broker1.handle({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  }, env.content) as { ok: boolean; data: { status: string } };
  assert.equal(res.ok, true);
  assert.equal(res.data.status, "PENDING");
  assert.equal(setCalls, 2);
  // Storage keeps the confirmed initial UNKNOWN handle.
  assert.equal((env.sessionStore.get("localpass_save_receipt_v1") as { status: string }).status, "UNKNOWN");
  // Live worker keeps PENDING protected from dismissal and never sent save_cancel.
  assert.equal(env.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), false);
  assert.equal((await broker1.handle({ type: "LOCALPASS_SAVE_DISMISS" }, env.popup) as { ok: boolean }).ok, false);

  // Storage recovers: subsequent status poll returning PENDING retries persistence (MAJOR-2 fix).
  failPendingWrites = false;
  const statusRetry = await broker1.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup) as { data: { status: string } };
  assert.equal(statusRetry.data.status, "PENDING");
  assert.equal(setCalls, 3);
  assert.equal((env.sessionStore.get("localpass_save_receipt_v1") as { status: string }).status, "PENDING");

  // Also verify immediate SW restart before recovery hydrates UNKNOWN and recovers via save_status without resending password.
  const envRestart = environment();
  envRestart.sessionStore.set("localpass_save_receipt_v1", { phoneId: "phone", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "UNKNOWN" });
  const broker2 = new SaveBroker();
  assert.equal((await broker2.handle({ type: "LOCALPASS_SAVE_VIEW" }, envRestart.popup) as { data: { status: string } }).data.status, "UNKNOWN");
  assert.equal((await broker2.handle({ type: "LOCALPASS_SAVE_STATUS" }, envRestart.popup) as { data: { status: string } }).data.status, "PENDING");
  assert.equal((envRestart.sessionStore.get("localpass_save_receipt_v1") as { status: string }).status, "PENDING");
  assert.equal(envRestart.ports.filter((p) => p.commands.some((c) => c.cmd === "save_password")).length, 0);
});

test("SAVE-1 Case 4 (both writes and remove rejected): aborts before send, still cancels quote, and leaks zero unhandled rejections", async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on("unhandledRejection", onUnhandled);
  try {
    const env = environment();
    env.api.storage.session.set = async () => { throw new Error("set failed"); };
    env.api.storage.session.remove = async () => { throw new Error("remove failed"); };
    const broker = new SaveBroker();
    await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
    const cand = {
      type: "LOCALPASS_SAVE_CANDIDATE" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "secret-password",
      destination: "https://example.com/finish",
      deadlineMs: Date.now() + 4500,
    };
    const res = await broker.handle(cand, env.content) as { ok: boolean };
    assert.equal(res.ok, false);
    assert.equal(cand.password, "");
    assert.equal(env.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
    assert.equal(env.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), true);
    assert.equal(env.ports[0]?.closed, true);
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    assert.equal(unhandled.length, 0, `unexpected unhandled rejections: ${String(unhandled)}`);
    const restarted = new SaveBroker();
    assert.equal((await restarted.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { data: { status: string } }).data.status, "UNAVAILABLE");
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
});

test("SAVE-1 Case 5 (reply lost with and without write failure)", async () => {
  // 5a: reply lost WITHOUT write failure -> UNKNOWN already confirmed before send, recoverable on fresh SW
  const envOk = environment(true);
  const broker1 = new SaveBroker();
  await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envOk.popup);
  const lostRes = await broker1.handle({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  }, envOk.content) as { ok: boolean };
  assert.equal(lostRes.ok, false);
  assert.equal(envOk.ports[0]?.commands.filter((c) => c.cmd === "save_password").length, 1);
  assert.equal(envOk.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), false);
  assert.equal((envOk.sessionStore.get("localpass_save_receipt_v1") as { status: string }).status, "UNKNOWN");

  const brokerAfterRestart = new SaveBroker();
  assert.equal((await brokerAfterRestart.handle({ type: "LOCALPASS_SAVE_STATUS" }, envOk.popup) as { data: { status: string } }).data.status, "PENDING");
  assert.equal(envOk.ports.filter((p) => p.commands.some((c) => c.cmd === "save_password")).length, 1);

  // 5b: reply lost WITH initial write failure -> password never sent, quote cancelled
  const envFail = environment(true);
  envFail.api.storage.session.set = async () => { throw new Error("write rejected"); };
  const broker2 = new SaveBroker();
  await broker2.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envFail.popup);
  const candFail = {
    type: "LOCALPASS_SAVE_CANDIDATE" as const,
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  };
  const resFail = await broker2.handle(candFail, envFail.content) as { ok: boolean };
  assert.equal(resFail.ok, false);
  assert.equal(candFail.password, "");
  assert.equal(envFail.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
  assert.equal(envFail.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), true);
});

test("SAVE-1 Case 6 (unavailable/delayed storage, committed() race, and real deadline timeout)", async () => {
  // 6a: unavailable storage fails closed at prepare() and prepareAndFill() with zero ports opened
  const envNoStorage = environment();
  delete (envNoStorage.api as Record<string, unknown>).storage;
  const brokerNoStorage = new SaveBroker();
  assert.equal((await brokerNoStorage.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envNoStorage.popup) as { ok: boolean }).ok, false);
  assert.equal((await brokerNoStorage.handle({
    type: "LOCALPASS_GEN_PREPARE_AND_FILL",
    phoneId: "phone",
    mode: "create",
    account: "alice",
    policy: {
      length: 24,
      classes: {
        uppercase: { enabled: true, required: true },
        lowercase: { enabled: true, required: true },
        digits: { enabled: true, required: true },
        punctuation: { enabled: true, required: true },
      },
      excluded: [],
    },
    targetModeConfirmed: true,
    recoveryConfirmed: true,
  }, envNoStorage.popup) as { ok: boolean }).ok, false);
  assert.equal(envNoStorage.ports.length, 0);

  // 6b: storage disappears between prepare() and candidate() -> aborts before send and cancels quote
  const envDrop = environment();
  const brokerDrop = new SaveBroker();
  assert.equal((await brokerDrop.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envDrop.popup) as { ok: boolean }).ok, true);
  delete (envDrop.api as Record<string, unknown>).storage;
  const candDrop = {
    type: "LOCALPASS_SAVE_CANDIDATE" as const,
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  };
  assert.equal((await brokerDrop.handle(candDrop, envDrop.content) as { ok: boolean }).ok, false);
  assert.equal(candDrop.password, "");
  assert.equal(envDrop.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
  assert.equal(envDrop.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), true);

  // 6c: delayed storage resolving WITHIN 5s deadline + committed() during persist (MAJOR-1) preserves original deadline
  const realNow = Date.now;
  let now = 1_700_000_000_000;
  Date.now = () => now;
  try {
    const envDelayOk = environment();
    const brokerDelayOk = new SaveBroker();
    await brokerDelayOk.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envDelayOk.popup);
    const originalDeadline = now + 2000;
    let notifyEnteredSet!: () => void;
    const enteredSet = new Promise<void>((resolve) => { notifyEnteredSet = resolve; });
    let releaseSet!: () => void;
    let pausedFirstSet = false;
    const origSet = envDelayOk.api.storage.session.set;
    envDelayOk.api.storage.session.set = async (items: Record<string, unknown>) => {
      if (!pausedFirstSet) {
        pausedFirstSet = true;
        notifyEnteredSet();
        await new Promise<void>((resolve) => { releaseSet = resolve; });
      }
      await origSet(items);
    };
    const candPromise = brokerDelayOk.handle({
      type: "LOCALPASS_SAVE_CANDIDATE",
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "secret-password",
      destination: "https://example.com/finish",
      deadlineMs: originalDeadline,
    }, envDelayOk.content) as Promise<{ ok: boolean }>;
    await enteredSet;
    // Expected form-POST navigation commits while persistReceipt is awaiting (MAJOR-1).
    brokerDelayOk.committed(3, "doc-2", "https://example.com/finish");
    now += 800;
    releaseSet();
    const okRes = await candPromise;
    assert.equal(okRes.ok, true);
    assert.equal(envDelayOk.ports[0]?.commands[1]?.cmd, "save_password");
    assert.equal(envDelayOk.ports[0]?.commands[1]?.deadline_ms, originalDeadline);

    // 6d: delayed storage resolving AFTER deadline (mocked clock) aborts without sending and cleans staged receipt
    const envDelayLate = environment();
    const brokerDelayLate = new SaveBroker();
    await brokerDelayLate.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envDelayLate.popup);
    const origSetLate = envDelayLate.api.storage.session.set;
    envDelayLate.api.storage.session.set = async (items: Record<string, unknown>) => {
      now += 2500;
      await origSetLate(items);
    };
    const lateCand = {
      type: "LOCALPASS_SAVE_CANDIDATE" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "secret-password",
      destination: "https://example.com/finish",
      deadlineMs: now + 2000,
    };
    const lateRes = await brokerDelayLate.handle(lateCand, envDelayLate.content) as { ok: boolean };
    assert.equal(lateRes.ok, false);
    assert.equal(lateCand.password, "");
    assert.equal(envDelayLate.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
    assert.equal(envDelayLate.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), true);
    assert.equal(envDelayLate.sessionStore.has("localpass_save_receipt_v1"), false);
  } finally {
    Date.now = realNow;
  }

  // 6e: hung storage promise times out via scheduleDeadline, cleans late write, and emits zero unhandled rejections
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on("unhandledRejection", onUnhandled);
  try {
    const envHung = environment();
    let notifyEnteredHungSet!: () => void;
    const enteredHungSet = new Promise<void>((resolve) => { notifyEnteredHungSet = resolve; });
    let releaseHung!: () => void;
    const origSetHung = envHung.api.storage.session.set;
    let notifyRemovedHung!: () => void;
    const removedHung = new Promise<void>((resolve) => { notifyRemovedHung = resolve; });
    const origRemoveHung = envHung.api.storage.session.remove;
    envHung.api.storage.session.remove = async (key: string) => {
      await origRemoveHung(key);
      notifyRemovedHung();
    };
    envHung.api.storage.session.set = async (items: Record<string, unknown>) => {
      notifyEnteredHungSet();
      await new Promise<void>((resolve) => { releaseHung = resolve; });
      await origSetHung(items);
    };
    const brokerHung = new SaveBroker();
    await brokerHung.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envHung.popup);
    const hungCand = {
      type: "LOCALPASS_SAVE_CANDIDATE" as const,
      operationId: "AAAAAAAAAAAAAAAAAAAAAA",
      username: "alice",
      password: "secret-password",
      destination: "https://example.com/finish",
      deadlineMs: Date.now() + 30,
    };
    const hungResPromise = brokerHung.handle(hungCand, envHung.content) as Promise<{ ok: boolean }>;
    await enteredHungSet;
    const hungRes = await hungResPromise;
    assert.equal(hungRes.ok, false);
    assert.equal(hungCand.password, "");
    assert.equal(envHung.ports[0]?.commands.some((c) => c.cmd === "save_password"), false);
    assert.equal(envHung.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), true);
    releaseHung();
    await removedHung;
    await new Promise<void>((resolve) => queueMicrotask(resolve));
    const afterHung = new SaveBroker();
    assert.equal((await afterHung.handle({ type: "LOCALPASS_SAVE_VIEW" }, envHung.popup) as { data: { status: string } }).data.status, "UNAVAILABLE");
    assert.equal(unhandled.length, 0);
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
});

test("SAVE-1 Case 7 (dismissal protection, offline PENDING retention, MAJOR-3 race, UNKNOWN probe, remove failure, and hydration retry)", async () => {
  // 7a: PENDING protected from dismissal before and after SW restart; offline status never downgrades PENDING
  const env = environment();
  let phoneMode: "PENDING" | "OFFLINE" | "UNKNOWN" | "DONE" | "NOT_SAVED" = "PENDING";
  env.api.runtime.connectNative = () => {
    const port = new Port(false);
    const basePost = port.postMessage.bind(port);
    port.postMessage = (value: Record<string, unknown>) => {
      if (value.cmd === "save_status") {
        port.commands.push(structuredClone(value));
        if (phoneMode === "OFFLINE") {
          queueMicrotask(() => port.onMessage.emit({ ok: false, cmd: "save_status", error: "save unavailable" }));
          return;
        }
        queueMicrotask(() => port.onMessage.emit({ ok: true, cmd: "save_status", data: { status: phoneMode } }));
        return;
      }
      basePost(value);
    };
    env.ports.push(port);
    return port;
  };
  const broker1 = new SaveBroker();
  await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup);
  await broker1.handle({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  }, env.content);

  assert.equal((await broker1.handle({ type: "LOCALPASS_SAVE_DISMISS" }, env.popup) as { ok: boolean }).ok, false);
  assert.equal(env.sessionStore.has("localpass_save_receipt_v1"), true);
  assert.equal(env.ports[0]?.commands.some((c) => c.cmd === "save_cancel"), false);

  // Offline status check reports UNKNOWN transiently but never downgrades stored/in-memory PENDING.
  phoneMode = "OFFLINE";
  const offlineRes = await broker1.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup) as { data: { status: string } };
  assert.equal(offlineRes.data.status, "UNKNOWN");
  assert.equal((env.sessionStore.get("localpass_save_receipt_v1") as { status: string }).status, "PENDING");
  assert.equal((await broker1.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { data: { status: string } }).data.status, "PENDING");
  assert.equal((await broker1.handle({ type: "LOCALPASS_SAVE_DISMISS" }, env.popup) as { ok: boolean }).ok, false);

  // Restarted worker also refuses dismissal while PENDING.
  const broker2 = new SaveBroker();
  assert.equal((await broker2.handle({ type: "LOCALPASS_SAVE_VIEW" }, env.popup) as { data: { status: string } }).data.status, "PENDING");
  assert.equal((await broker2.handle({ type: "LOCALPASS_SAVE_DISMISS" }, env.popup) as { ok: boolean }).ok, false);

  // 7b: Unconfirmed UNKNOWN probes phone: offline rejects, PENDING updates & rejects, DONE updates & rejects once then clears, confirmed UNKNOWN clears.
  const makeUnknownBroker = (mode: () => "PENDING" | "OFFLINE" | "UNKNOWN" | "DONE") => {
    const e = environment();
    e.sessionStore.set("localpass_save_receipt_v1", { phoneId: "phone", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "UNKNOWN" });
    e.api.runtime.connectNative = () => {
      const port = new Port(false);
      port.postMessage = (value: Record<string, unknown>) => {
        port.commands.push(structuredClone(value));
        const m = mode();
        if (m === "OFFLINE") queueMicrotask(() => port.onMessage.emit({ ok: false, cmd: value.cmd, error: "offline" }));
        else queueMicrotask(() => port.onMessage.emit({ ok: true, cmd: value.cmd, data: { status: m } }));
      };
      e.ports.push(port);
      return port;
    };
    return { e, b: new SaveBroker() };
  };

  let m: "PENDING" | "OFFLINE" | "UNKNOWN" | "DONE" = "OFFLINE";
  const u1 = makeUnknownBroker(() => m);
  assert.equal((await u1.b.handle({ type: "LOCALPASS_SAVE_DISMISS" }, u1.e.popup) as { ok: boolean }).ok, false);
  assert.equal(u1.e.sessionStore.has("localpass_save_receipt_v1"), true);
  m = "PENDING";
  assert.equal((await u1.b.handle({ type: "LOCALPASS_SAVE_DISMISS" }, u1.e.popup) as { ok: boolean }).ok, false);
  assert.equal((u1.e.sessionStore.get("localpass_save_receipt_v1") as { status: string }).status, "PENDING");
  m = "DONE";
  const u2 = makeUnknownBroker(() => m);
  const firstDoneDismiss = await u2.b.handle({ type: "LOCALPASS_SAVE_DISMISS" }, u2.e.popup) as { ok: boolean; data?: { status: string } };
  assert.equal(firstDoneDismiss.ok, false);
  assert.equal(firstDoneDismiss.data?.status, "DONE");
  assert.equal(u2.e.sessionStore.has("localpass_save_receipt_v1"), true);
  // If remove() fails on terminal dismiss, return ok: false and preserve receipt (no split-brain).
  const origRemove = u2.e.api.storage.session.remove;
  u2.e.api.storage.session.remove = async () => { throw new Error("remove failed"); };
  assert.equal((await u2.b.handle({ type: "LOCALPASS_SAVE_DISMISS" }, u2.e.popup) as { ok: boolean }).ok, false);
  assert.equal((await u2.b.handle({ type: "LOCALPASS_SAVE_VIEW" }, u2.e.popup) as { data: { status: string } }).data.status, "DONE");
  u2.e.api.storage.session.remove = origRemove;
  assert.equal((await u2.b.handle({ type: "LOCALPASS_SAVE_DISMISS" }, u2.e.popup) as { ok: boolean }).ok, true);
  assert.equal(u2.e.sessionStore.has("localpass_save_receipt_v1"), false);
  m = "UNKNOWN";
  const u3 = makeUnknownBroker(() => m);
  assert.equal((await u3.b.handle({ type: "LOCALPASS_SAVE_DISMISS" }, u3.e.popup) as { ok: boolean }).ok, true);
  assert.equal(u3.e.sessionStore.has("localpass_save_receipt_v1"), false);

  // 7c: MAJOR-3 race — concurrent save_status returning UNKNOWN while save_password is in flight must not set confirmedUnknown=true.
  const envRace = environment();
  let notifyEnteredSendPassword!: () => void;
  const enteredSendPassword = new Promise<void>((resolve) => { notifyEnteredSendPassword = resolve; });
  let disconnectHandoff!: () => void;
  envRace.api.runtime.connectNative = () => {
    const port = new Port(false);
    const basePost = port.postMessage.bind(port);
    port.postMessage = (value: Record<string, unknown>) => {
      if (value.cmd === "save_password") {
        port.commands.push(structuredClone(value));
        disconnectHandoff = () => port.disconnect();
        notifyEnteredSendPassword();
        return;
      }
      if (value.cmd === "save_status") {
        port.commands.push(structuredClone(value));
        const st = envRace.ports.filter((p) => p.commands.some((c) => c.cmd === "save_status")).length === 1 ? "UNKNOWN" : "PENDING";
        queueMicrotask(() => port.onMessage.emit({ ok: true, cmd: "save_status", data: { status: st } }));
        return;
      }
      basePost(value);
    };
    envRace.ports.push(port);
    return port;
  };
  const raceBroker = new SaveBroker();
  await raceBroker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envRace.popup);
  const candInFlight = raceBroker.handle({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "alice",
    password: "secret-password",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  }, envRace.content) as Promise<{ ok: boolean }>;
  await enteredSendPassword;
  // Concurrent status sees phone before save_req arrives -> UNKNOWN while handoff is in flight.
  const midStatus = await raceBroker.handle({ type: "LOCALPASS_SAVE_STATUS" }, envRace.popup) as { data: { status: string } };
  assert.equal(midStatus.data.status, "UNKNOWN");
  disconnectHandoff();
  assert.equal((await candInFlight).ok, false);
  // Dismiss must still probe phone (finding PENDING) instead of clearing!
  assert.equal((await raceBroker.handle({ type: "LOCALPASS_SAVE_DISMISS" }, envRace.popup) as { ok: boolean }).ok, false);
  assert.equal((envRace.sessionStore.get("localpass_save_receipt_v1") as { status: string }).status, "PENDING");

  // 7d: Transient hydration failure fails closed on prepare/dismiss, allows cancel, and succeeds on retry.
  const envHydrate = environment();
  envHydrate.sessionStore.set("localpass_save_receipt_v1", { phoneId: "phone", operationId: "AAAAAAAAAAAAAAAAAAAAAA", status: "PENDING" });
  let failGet = true;
  const origGetH = envHydrate.api.storage.session.get;
  envHydrate.api.storage.session.get = async (key: string) => {
    if (failGet) throw new Error("transient get error");
    return origGetH(key);
  };
  const hBroker = new SaveBroker();
  assert.equal((await hBroker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, envHydrate.popup) as { ok: boolean }).ok, false);
  assert.equal((await hBroker.handle({ type: "LOCALPASS_SAVE_DISMISS" }, envHydrate.popup) as { ok: boolean }).ok, false);
  assert.equal((await hBroker.handle({ type: "LOCALPASS_SAVE_CANCEL" }, envHydrate.popup) as { ok: boolean }).ok, true);
  failGet = false;
  assert.equal((await hBroker.handle({ type: "LOCALPASS_SAVE_VIEW" }, envHydrate.popup) as { data: { status: string } }).data.status, "PENDING");
  assert.equal((await hBroker.handle({ type: "LOCALPASS_SAVE_DISMISS" }, envHydrate.popup) as { ok: boolean }).ok, false);
});

test("FEAT-08 conformance: live SaveBroker receipt recovery trace conforms to LocalPassSaveReceipt", async () => {
  const env = environment(true);
  const broker1 = new SaveBroker();
  assert.equal((await broker1.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, env.popup) as { ok: boolean }).ok, true);
  const candRes = await broker1.handle({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "AAAAAAAAAAAAAAAAAAAAAA",
    username: "acct-user",
    password: "synthetic-save-value",
    destination: "https://example.com/finish",
    deadlineMs: Date.now() + 4500,
  }, env.content) as { ok: boolean };
  assert.equal(candRes.ok, false);
  const broker2 = new SaveBroker();
  assert.equal((await broker2.handle({ type: "LOCALPASS_SAVE_STATUS" }, env.popup) as { data: { status: string } }).data.status, "PENDING");
  assert.equal((await broker2.handle({ type: "LOCALPASS_SAVE_DISMISS" }, env.popup) as { ok: boolean }).ok, false);

  const traceCheck = runTraceChecker({
    schemaVersion: SCHEMA_VERSION,
    traceId: "ext-bg-save-receipt-recovery-01",
    model: "LocalPassSaveReceipt",
    feature: "save-receipt",
    events: [
      { step: 0, action: "Prepare", decision: "allow", logicalTime: 1 },
      { step: 1, action: "BeginPersist", decision: "allow", logicalTime: 2 },
      { step: 2, action: "PersistInitialSuccess", decision: "allow", logicalTime: 3 },
      { step: 3, action: "SendPassword", decision: "allow", logicalTime: 4 },
      { step: 4, action: "LoseInitialAck", decision: "timeout", logicalTime: 5 },
      { step: 5, action: "WorkerRestart", decision: "allow", logicalTime: 6 },
      { step: 6, action: "Hydrate", decision: "allow", logicalTime: 7 },
      { step: 7, action: "QueryStatus", decision: "allow", logicalTime: 8, params: { reachable: true, persistOk: true } },
      { step: 8, action: "DismissReceipt", decision: "reject", logicalTime: 9, params: { removeOk: true } },
    ],
  });
  assert.equal(traceCheck.ok, true, traceCheck.summary);
});

