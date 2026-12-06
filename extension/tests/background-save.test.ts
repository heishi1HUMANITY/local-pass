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
  const tab = { id: 3, active: true, windowId: 8, url: "https://example.com/signup" };
  const frame = { documentId: "doc-1", url: "https://example.com/signup" };
  const api = {
    runtime: { id: "extension", getURL: (path: string) => `chrome-extension://extension/${path}`,
      sendMessage: async () => undefined,
      connectNative: () => { const port = new Port(loseAck); ports.push(port); return port; } },
    permissions: { contains: async () => true },
    tabs: { query: async () => [tab], get: async () => tab,
      sendMessage: async (_id: number, message: unknown) => { messages.push(message); return { ok: true }; } },
    webNavigation: { getFrame: async () => frame }, windows: { get: async () => ({ focused: true }) },
  };
  Object.defineProperty(globalThis, "chrome", { value: api, configurable: true });
  const popup = { id: "extension", url: "chrome-extension://extension/popup.html" } as chrome.runtime.MessageSender;
  const content = { id: "extension", tab, frameId: 0, documentId: "doc-1", origin: "https://example.com",
    url: "https://example.com/signup" } as chrome.runtime.MessageSender;
  return { api, ports, messages, tab, frame, popup, content };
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
  broker.invalidate(true);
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
  broker.invalidate(true);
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
  broker.invalidate(true);

  // Valid replace prep arms with mode "replace" and exact popup account
  const okReplace = await broker.handle({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "replace", account: "alice@example.com" }, env.popup) as { ok: boolean };
  assert.equal(okReplace.ok, true);
  const armMsg = env.messages.at(-1) as { type: string; mode: string; account: string };
  assert.equal(armMsg.type, "LOCALPASS_SAVE_ARM");
  assert.equal(armMsg.mode, "replace");
  assert.equal(armMsg.account, "alice@example.com");
  broker.invalidate(true);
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
