import assert from "node:assert/strict";
import test from "node:test";

test("loopback BFCache restore requests fresh admission without save listeners", async () => {
  type Listener = (event: never) => void;
  const docListeners = new Map<string, Set<Listener>>();
  const winListeners = new Map<string, Set<Listener>>();
  const add = (map: Map<string, Set<Listener>>, name: string, listener: Listener) => {
    const set = map.get(name) ?? new Set<Listener>(); set.add(listener); map.set(name, set);
  };
  const remove = (map: Map<string, Set<Listener>>, name: string, listener: Listener) => map.get(name)?.delete(listener);
  class MockNode {}
  class MockElement extends MockNode {}
  class MockHTMLElement extends MockElement {}
  class MockInput extends MockHTMLElement {}
  class MockButton extends MockHTMLElement {}
  class MockForm extends MockHTMLElement {}
  class MockDocument { hasFocus(): boolean { return true; } }
  class MockSubmitEvent {}
  class MockObserver { observe(): void {} disconnect(): void {} }
  const documentMock = {
    readyState: "loading", documentElement: {}, body: null,
    addEventListener: (name: string, listener: Listener) => add(docListeners, name, listener),
    removeEventListener: (name: string, listener: Listener) => remove(docListeners, name, listener),
  };
  const windowMock = {
    location: { protocol: "http:", hostname: "localhost", origin: "http://localhost" },
    addEventListener: (name: string, listener: Listener) => add(winListeners, name, listener),
    removeEventListener: (name: string, listener: Listener) => remove(winListeners, name, listener),
    requestAnimationFrame: () => 1, cancelAnimationFrame: () => undefined,
  };
  type RuntimeListener = (message: unknown, sender: chrome.runtime.MessageSender, reply: (value?: unknown) => void) => boolean;
  const runtimeListeners = new Set<RuntimeListener>();
  let admissionCount = 0;
  const chromeMock = { runtime: { id: "extension", getURL: (path: string) => `chrome-extension://extension/${path}`,
    onMessage: { addListener: (listener: RuntimeListener) => runtimeListeners.add(listener), removeListener: (listener: RuntimeListener) => runtimeListeners.delete(listener) },
    sendMessage: async () => { admissionCount++; return { ok: true, data: { admitted: true } }; } } };
  const globals: Record<string, unknown> = { Node: MockNode, Element: MockElement, HTMLElement: MockHTMLElement,
    HTMLInputElement: MockInput, HTMLButtonElement: MockButton, HTMLFormElement: MockForm, Document: MockDocument,
    SubmitEvent: MockSubmitEvent, MutationObserver: MockObserver, document: documentMock, window: windowMock, chrome: chromeMock };
  for (const [name, value] of Object.entries(globals)) Object.defineProperty(globalThis, name, { value, configurable: true });
  await import("../src/content.js");
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  assert.equal(admissionCount, 1);
  assert.equal(docListeners.get("click")?.size ?? 0, 0);
  const sender = { id: "extension" } as chrome.runtime.MessageSender;
  const replies = (message: unknown, from: chrome.runtime.MessageSender) => {
    const out: unknown[] = [];
    for (const listener of [...runtimeListeners]) listener(message, from, (value) => out.push(value));
    return out;
  };
  const emit = (name: string, event: object) => { for (const listener of [...(winListeners.get(name) ?? [])]) listener(event as never); };
  assert.deepEqual(replies({ type: "LOCALPASS_RECEIVER_CHECK" }, sender), [{ ready: true }]);
  assert.deepEqual(replies({ type: "LOCALPASS_RECEIVER_CHECK" }, { id: "extension", url: "chrome-extension://extension/background.js" } as chrome.runtime.MessageSender), [{ ready: true }]);
  assert.deepEqual(replies({ type: "LOCALPASS_RECEIVER_CHECK" }, { id: "extension", url: "chrome-extension://extension/popup.html" } as chrome.runtime.MessageSender), []);
  assert.deepEqual(replies({ type: "LOCALPASS_RECEIVER_CHECK" }, { id: "other" } as chrome.runtime.MessageSender), []);
  assert.deepEqual(replies({ type: "LOCALPASS_RECEIVER_CHECK" }, { id: "extension", tab: { id: 1 } } as chrome.runtime.MessageSender), []);
  assert.deepEqual(replies({ type: "LOCALPASS_SAVE_DISARM" }, { id: "other" } as chrome.runtime.MessageSender), []);
  assert.deepEqual(replies({ type: "LOCALPASS_SAVE_DISARM" }, { id: "extension", tab: { id: 1 } } as chrome.runtime.MessageSender), []);
  assert.deepEqual(replies({ type: "LOCALPASS_SAVE_DISARM" }, sender), []);
  emit("beforeunload", {});
  assert.deepEqual(replies({ type: "LOCALPASS_RECEIVER_CHECK" }, sender), [{ ready: true }]);
  emit("pagehide", { persisted: true });
  assert.deepEqual(replies({ type: "LOCALPASS_RECEIVER_CHECK" }, sender), [{ ready: false }]);
  assert.equal(docListeners.get("focusin")?.size ?? 0, 0);
  emit("pageshow", { persisted: true });
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  assert.equal(admissionCount, 2);
  assert.deepEqual(replies({ type: "LOCALPASS_RECEIVER_CHECK" }, sender), [{ ready: true }]);
  assert.equal(docListeners.get("focusin")?.size, 1);
  emit("pagehide", { persisted: false });
  assert.equal(runtimeListeners.size, 0);
});
