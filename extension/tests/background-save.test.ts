import assert from "node:assert/strict";
import test from "node:test";
import { SaveBroker } from "../src/background-save.js";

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
