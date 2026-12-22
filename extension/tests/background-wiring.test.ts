import assert from "node:assert/strict";
import test from "node:test";

class Signal<T extends (...args: never[]) => void> {
  listeners = new Set<T>();
  addListener(listener: T): void { this.listeners.add(listener); }
  removeListener(listener: T): void { this.listeners.delete(listener); }
  emit(...args: Parameters<T>): void { for (const listener of [...this.listeners]) listener(...args); }
}

type ReplyListener = (value: unknown) => void;
type DisconnectListener = () => void;

class MockPort {
  onMessage = new Signal<ReplyListener>();
  onDisconnect = new Signal<DisconnectListener>();
  commands: Record<string, unknown>[] = [];
  closed = false;
  postMessage(value: Record<string, unknown>): void {
    const command = structuredClone(value);
    this.commands.push(command);
    const data = command.cmd === "save_quote"
      ? { status: "READY", operation_id: "BBBBBBBBBBBBBBBBBBBBBA", ttl_ms: 10000 }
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

test("background webNavigation optional permission enable, denial, and revocation lifecycle", async () => {
  const ports: MockPort[] = [];
  const tabMessages: unknown[] = [];
  let hasWebNav = false;

  const tab = { id: 11, active: true, windowId: 2, url: "https://example.com/register" };
  const frame = { documentId: "doc-wire-1", url: "https://example.com/register" };

  const onMessage = new Signal<(msg: unknown, sender: chrome.runtime.MessageSender, sendResponse: (res: unknown) => void) => boolean>();
  const onPermAdded = new Signal<(perms: chrome.permissions.Permissions) => void>();
  const onPermRemoved = new Signal<(perms: chrome.permissions.Permissions) => void>();
  const onTabRemoved = new Signal<(tabId: number) => void>();
  const onTabActivated = new Signal<(info: { tabId: number }) => void>();
  const onFocusChanged = new Signal<(windowId: number) => void>();

  const navSignals = {
    onBeforeNavigate: new Signal<(details: chrome.webNavigation.WebNavigationFramedCallbackDetails) => void>(),
    onCommitted: new Signal<(details: chrome.webNavigation.WebNavigationTransitionCallbackDetails) => void>(),
    onHistoryStateUpdated: new Signal<(details: chrome.webNavigation.WebNavigationTransitionCallbackDetails) => void>(),
    onReferenceFragmentUpdated: new Signal<(details: chrome.webNavigation.WebNavigationTransitionCallbackDetails) => void>(),
  };

  const sessionStore = new Map<string, unknown>();
  const chromeMock: Record<string, unknown> = {
    runtime: {
      id: "ext-wiring",
      getURL: (path: string) => `chrome-extension://ext-wiring/${path}`,
      onMessage,
      sendMessage: async () => undefined,
      connectNative: () => {
        const port = new MockPort();
        ports.push(port);
        return port;
      },
      sendNativeMessage: () => undefined,
      lastError: undefined,
    },
    permissions: {
      contains: async () => hasWebNav,
      onAdded: onPermAdded,
      onRemoved: onPermRemoved,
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
      sendMessage: async (_id: number, message: unknown) => {
        tabMessages.push(message);
        return { ok: true };
      },
      onRemoved: onTabRemoved,
      onActivated: onTabActivated,
    },
    windows: {
      get: async () => ({ focused: true }),
      onFocusChanged,
    },
    webNavigation: undefined,
  };
  Object.defineProperty(globalThis, "chrome", { value: chromeMock, configurable: true });

  await import("../src/background.js");

  const dispatch = (message: unknown, sender: chrome.runtime.MessageSender): Promise<Record<string, unknown>> =>
    new Promise((resolve) => {
      for (const listener of onMessage.listeners) {
        listener(message, sender, (res) => resolve(res as Record<string, unknown>));
      }
    });

  const popup = { id: "ext-wiring", url: "chrome-extension://ext-wiring/popup.html" } as chrome.runtime.MessageSender;
  const content = {
    id: "ext-wiring",
    tab,
    frameId: 0,
    documentId: "doc-wire-1",
    origin: "https://example.com",
    url: "https://example.com/register",
  } as chrome.runtime.MessageSender;

  // 1) Denied permission: no webNavigation listeners installed and prepare refuses before connectNative.
  assert.equal(navSignals.onBeforeNavigate.listeners.size, 0);
  const denied = await dispatch({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, popup);
  assert.equal(denied.ok, false);
  assert.equal(denied.error, "Enable save permission first.");
  assert.equal(ports.length, 0);

  // 2) Enable optional webNavigation permission: installs navigation listeners and allows prepare.
  hasWebNav = true;
  chromeMock.webNavigation = {
    getFrame: async () => frame,
    ...navSignals,
  };
  onPermAdded.emit({ permissions: ["webNavigation"] });
  assert.equal(navSignals.onBeforeNavigate.listeners.size, 1);
  assert.equal(navSignals.onCommitted.listeners.size, 1);
  assert.equal(navSignals.onHistoryStateUpdated.listeners.size, 1);
  assert.equal(navSignals.onReferenceFragmentUpdated.listeners.size, 1);

  const armed = await dispatch({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, popup);
  assert.equal(armed.ok, true);
  assert.equal(ports.length, 1);
  assert.equal(ports[0]?.closed, false);

  // 3) Revoke webNavigation while armed: sends save_cancel, disconnects quote port, disarms tab, removes nav listeners.
  hasWebNav = false;
  onPermRemoved.emit({ permissions: ["webNavigation"] });
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  assert.equal(ports[0]?.commands[1]?.cmd, "save_cancel");
  assert.equal(ports[0]?.closed, true);
  assert.ok(tabMessages.some((m) => (m as { type?: string }).type === "LOCALPASS_SAVE_DISARM"));
  assert.equal(navSignals.onBeforeNavigate.listeners.size, 0);
  assert.equal(navSignals.onCommitted.listeners.size, 0);
  assert.equal(navSignals.onHistoryStateUpdated.listeners.size, 0);
  assert.equal(navSignals.onReferenceFragmentUpdated.listeners.size, 0);
  const viewAfterRevoke = await dispatch({ type: "LOCALPASS_SAVE_VIEW" }, popup) as { data: { status: string } };
  assert.equal(viewAfterRevoke.data.status, "UNAVAILABLE");

  // 4) Re-enable, prepare, hand off candidate, then revoke webNavigation -> sends authenticated save_cancel on a fresh port.
  hasWebNav = true;
  onPermAdded.emit({ permissions: ["webNavigation"] });
  assert.equal(navSignals.onBeforeNavigate.listeners.size, 1);

  const armed2 = await dispatch({ type: "LOCALPASS_SAVE_PREPARE", phoneId: "phone", mode: "create", account: "" }, popup);
  assert.equal(armed2.ok, true);
  const handedOff = await dispatch({
    type: "LOCALPASS_SAVE_CANDIDATE",
    operationId: "BBBBBBBBBBBBBBBBBBBBBA",
    username: "alice@example.com",
    password: "new-secret-value",
    destination: "https://example.com/register",
    deadlineMs: Date.now() + 4500,
  }, content);
  assert.equal(handedOff.ok, true);
  assert.equal(ports.length, 2);

  hasWebNav = false;
  onPermRemoved.emit({ permissions: ["webNavigation"] });
  // Flush microtasks so cancel control port sends save_cancel and closes.
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  assert.equal(ports.length, 3);
  assert.equal(ports[2]?.commands[0]?.cmd, "save_cancel");
  assert.equal(ports[2]?.commands[0]?.operation_id, "BBBBBBBBBBBBBBBBBBBBBA");
  assert.equal(ports[2]?.closed, true);
  assert.equal(navSignals.onBeforeNavigate.listeners.size, 0);

  // 5) Fill wiring: forwards tab/window/documentId metadata and cancels active fill on tab activation change.
  const fillWaiters: Array<(v: unknown) => void> = [];
  (chromeMock.runtime as { sendNativeMessage: unknown }).sendNativeMessage = (
    _host: string,
    _msg: unknown,
    cb: (res: unknown) => void
  ) => {
    fillWaiters.push(cb);
  };
  const fillPromise = dispatch(
    { type: "LOCALPASS_REQUEST_FILL", action: "login" },
    { ...content, tab: { ...tab, active: true }, documentId: "doc-wire-1" } as chrome.runtime.MessageSender
  );
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  onTabActivated.emit({ tabId: 999 });
  const fillRes = await fillPromise;
  assert.equal(fillRes.ok, false);
  assert.equal(fillRes.errorCode, "TARGET_CHANGED");
  fillWaiters[0]?.({ ok: true, cmd: "fill", data: { status: "DENIED" }, error: null });
});
