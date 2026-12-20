import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { BackgroundController, type TabInfo } from "../src/background-core.js";
import type {
  InjectCredentialsAck,
  InjectCredentialsMessage,
  NativeCommand,
  NativeResponse,
  PrepareFillTargetAck,
  PrepareFillTargetMessage,
  ReleaseFillTargetMessage,
} from "../src/shared/protocol.js";

function createHarness(overrides?: {
  activeTab?: TabInfo | null;
  getTab?: (tabId: number) => Promise<TabInfo | null>;
  getFrame?: (tabId: number, frameId: number) => Promise<{ url?: string; documentId?: string } | null | undefined>;
  sendNativeMessage?: (
    hostName: string,
    msg: NativeCommand
  ) => Promise<NativeResponse<unknown>>;
  prepareFillTarget?: (
    tabId: number,
    msg: PrepareFillTargetMessage,
    options: { frameId: number; documentId?: string }
  ) => Promise<PrepareFillTargetAck | undefined>;
  releaseFillTarget?: (
    tabId: number,
    msg: ReleaseFillTargetMessage,
    options: { frameId: number; documentId?: string }
  ) => Promise<void>;
  sendTabMessage?: (
    tabId: number,
    msg: InjectCredentialsMessage,
    options: { frameId: number }
  ) => Promise<InjectCredentialsAck | undefined>;
  now?: () => number;
  fillTimeoutMs?: number;
  checkTabReceiver?: (tabId: number, options: { frameId: number; documentId?: string }) => Promise<boolean>;
}) {
  let allowDevLocalhost = false;
  let tokenSeq = 1;
  const nativeCalls: NativeCommand[] = [];
  const preparedTargets: Array<{
    tabId: number;
    msg: PrepareFillTargetMessage;
    options: { frameId: number; documentId?: string };
  }> = [];
  const releasedTokens: Array<{
    tabId: number;
    msg: ReleaseFillTargetMessage;
    options: { frameId: number; documentId?: string };
  }> = [];
  const deliveredMessages: Array<{
    tabId: number;
    frameId: number;
    capturedSecret: string;
    msgRef: InjectCredentialsMessage;
  }> = [];

  const controller = new BackgroundController({
    sendNativeMessage: async <T>(hostName: string, msg: NativeCommand) => {
      assert.equal(hostName, "com.localpass.helper");
      nativeCalls.push(msg);
      if (overrides?.sendNativeMessage) {
        return (await overrides.sendNativeMessage(hostName, msg)) as NativeResponse<T>;
      }
      if (msg.cmd === "set_preferences") allowDevLocalhost = msg.allow_dev_localhost;
      if (msg.cmd === "status" || msg.cmd === "set_preferences") {
        return { ok: true, cmd: msg.cmd, data: { allow_dev_localhost: allowDevLocalhost } as T, error: null };
      }
      return {
        ok: true,
        cmd: msg.cmd,
        data: {
          status: "APPROVED",
          username: "alice",
          secret: "s3cr3t-pass",
          max_use_ttl_ms: 4000,
          origin: msg.cmd === "fill" ? msg.origin : "https://example.com",
        } as unknown as T,
        error: null,
      };
    },
    queryActiveTab: async () =>
      overrides?.activeTab !== undefined
        ? overrides.activeTab
        : { id: 42, url: "https://example.com/login" },
    getTab: async (tabId: number) => {
      if (overrides?.getTab) return overrides.getTab(tabId);
      return { id: tabId, url: "https://example.com/login" };
    },
    ...(overrides?.getFrame ? { getFrame: overrides.getFrame } : {}),
    prepareFillTarget: async (tabId, msg, options) => {
      preparedTargets.push({ tabId, msg, options });
      if (overrides?.prepareFillTarget) {
        return overrides.prepareFillTarget(tabId, msg, options);
      }
      return { ok: true, requestToken: `popup-tok-${tokenSeq++}` };
    },
    releaseFillTarget: async (tabId, msg, options) => {
      releasedTokens.push({ tabId, msg, options });
      if (overrides?.releaseFillTarget) {
        await overrides.releaseFillTarget(tabId, msg, options);
      }
    },
    sendTabMessage: async (tabId, msg, options) => {
      deliveredMessages.push({
        tabId,
        frameId: options.frameId,
        capturedSecret: msg.secret,
        msgRef: msg,
      });
      if (overrides?.sendTabMessage) {
        return overrides.sendTabMessage(tabId, msg, options);
      }
      return { ok: true, filledFields: 2 };
    },
    now: overrides?.now ?? (() => 1_700_000_000_000),
    ...(overrides?.fillTimeoutMs !== undefined ? { fillTimeoutMs: overrides.fillTimeoutMs } : {}),
    checkTabReceiver: overrides?.checkTabReceiver,
  });

  return { controller, nativeCalls, preparedTargets, releasedTokens, deliveredMessages };
}

test("manifest.json restricts permissions and localhost hosts", () => {
  const manifestPath = path.resolve(process.cwd(), "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
    manifest_version: number;
    permissions: string[];
    optional_permissions?: string[];
    host_permissions?: string[];
    optional_host_permissions?: string[];
    web_accessible_resources?: unknown;
    content_security_policy?: { extension_pages?: string };
  };
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ["nativeMessaging", "activeTab", "tabs", "storage", "scripting"]);
  assert.deepEqual(manifest.optional_permissions, ["webNavigation"]);
  assert.deepEqual(manifest.host_permissions, ["http://localhost/*", "http://127.0.0.1/*"]);
  assert.equal(manifest.optional_host_permissions, undefined);
  assert.equal(manifest.web_accessible_resources, undefined);
  assert.deepEqual(manifest.content_security_policy, {
    extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
  });
});

test("extension source code never references navigator.clipboard or chrome.storage", () => {
  for (const rel of [
    "src/background.ts",
    "src/background-core.ts",
    "src/background-sender.ts",
    "src/content.ts",
    "src/content-core.ts",
    "src/popup/popup.ts",
    "src/shared/origin.ts",
    "src/shared/protocol.ts",
    "src/shared/wasm-runtime.ts",
    "src/shared/wasm-loader.browser.ts",
    "src/shared/wasm-loader.node.ts",
    "src/shared/generated/native-protocol.ts",
  ]) {
    const src = readFileSync(path.resolve(process.cwd(), rel), "utf8");
    assert.equal(src.includes("clipboard"), false, `${rel} must not touch clipboard`);
    assert.equal(src.includes("chrome.storage"), false, `${rel} must not use chrome.storage`);
  }
  const bgSaveSrc = readFileSync(path.resolve(process.cwd(), "src/background-save.ts"), "utf8");
  assert.equal(bgSaveSrc.includes("clipboard"), false, "src/background-save.ts must not touch clipboard");
  assert.equal(/\bchrome\s*\??\.\s*storage(?!\s*\??\.\s*session\b)/.test(bgSaveSrc), false, "src/background-save.ts may only use chrome.storage.session");
  assert.equal(/\bsetAccessLevel\b/.test(bgSaveSrc), false, "src/background-save.ts must not call setAccessLevel");
});

test("derives trusted origin from sender.tab.url & sender.origin, ignoring forged message fields", async () => {
  const { controller, nativeCalls, deliveredMessages } = createHarness();

  const forgedRequest = {
    type: "LOCALPASS_REQUEST_FILL",
    action: "login",
    origin: "https://bank.attacker.com",
    topLevelOrigin: "https://bank.attacker.com",
  } as unknown as Parameters<BackgroundController["handleMessage"]>[0];

  const res = await controller.handleMessage(forgedRequest, {
    isPopupContext: false,
    tab: { id: 10, url: "https://example.com:443/signin?ref=1" },
    frameId: 0,
    origin: "https://example.com",
  });

  assert.equal(res.ok, true);
  assert.equal(nativeCalls.length, 1);
  assert.deepEqual(nativeCalls[0], {
    cmd: "fill",
    origin: "https://example.com",
    top_level_origin: "https://example.com",
    action: "login",
  });
  assert.equal(deliveredMessages.length, 1);
  assert.equal(deliveredMessages[0]?.capturedSecret, "s3cr3t-pass");
  // Secret cleared from message object immediately after delivery.
  assert.equal(deliveredMessages[0]?.msgRef.secret, "");
  assert.equal(deliveredMessages[0]?.msgRef.username, "");
});

test("rejects cross-origin and sandboxed opaque iframes before calling native host", async () => {
  const { controller, nativeCalls, deliveredMessages } = createHarness();

  const crossRes = await controller.handleMessage(
    { type: "LOCALPASS_REQUEST_FILL", action: "login" },
    {
      isPopupContext: false,
    tab: { id: 10, url: "https://example.com/page" },
      frameId: 3,
      origin: "https://thirdparty.example",
    }
  );
  assert.equal(crossRes.ok, false);
  assert.equal(crossRes.errorCode, "ORIGIN_MISMATCH");

  const opaqueRes = await controller.handleMessage(
    { type: "LOCALPASS_REQUEST_FILL", action: "login" },
    {
      isPopupContext: false,
    tab: { id: 10, url: "https://example.com/page" },
      frameId: 4,
      origin: "null",
    }
  );
  assert.equal(opaqueRes.ok, false);
  assert.equal(opaqueRes.errorCode, "ORIGIN_MISMATCH");
  assert.equal(nativeCalls.length, 0);
  assert.equal(deliveredMessages.length, 0);
});

test("enforces max_use_ttl_ms <= 5000 and aborts if invalid", async () => {
  const { controller, deliveredMessages } = createHarness({
    sendNativeMessage: async (_h, msg) => ({
      ok: true,
      cmd: msg.cmd,
      data: {
        status: "APPROVED",
        username: "alice",
        secret: "should-not-deliver",
        max_use_ttl_ms: 5001,
        origin: "https://example.com",
      },
      error: null,
    }),
  });

  const res = await controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(res.ok, false);
  assert.equal(res.errorCode, "INVALID_TTL");
  assert.equal(deliveredMessages.length, 0);
});

test("re-checks tab URL before delivery and aborts if tab navigated away", async () => {
  let getTabCalls = 0;
  const { controller, deliveredMessages } = createHarness({
    activeTab: { id: 77, url: "https://example.com/login" },
    getTab: async (tabId) => {
      getTabCalls += 1;
      return { id: tabId, url: "https://phishing.example/steal" };
    },
  });

  const res = await controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );

  assert.equal(getTabCalls, 1);
  assert.equal(res.ok, false);
  assert.equal(res.errorCode, "ORIGIN_MISMATCH");
  assert.equal(deliveredMessages.length, 0);
});

test("dev-localhost toggle uses the native helper and enables http://localhost active tab fill", async () => {
  const { controller, deliveredMessages } = createHarness({
    activeTab: { id: 55, url: "http://localhost:8080/login-test.html" },
    getTab: async (tabId) => ({
      id: tabId,
      url: "http://localhost:8080/login-test.html",
    }),
  });

  const blocked = await controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB" },
    { isPopupContext: true }
  );
  assert.equal(blocked.ok, false);
  assert.equal(blocked.errorCode, "INSECURE_SCHEME");

  await controller.handleMessage(
    { type: "LOCALPASS_SET_PREFERENCES", allowDevLocalhost: true },
    { isPopupContext: true }
  );

  const allowed = await controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB" },
    { isPopupContext: true }
  );
  assert.equal(allowed.ok, true);
  assert.equal(deliveredMessages.length, 1);
  assert.equal(deliveredMessages[0]?.frameId, 0);
});

test("privileged commands require the popup and return only display fields for pairing", async () => {
  const { controller, nativeCalls } = createHarness({
    sendNativeMessage: async () => ({
      ok: true,
      cmd: "start_pair",
      data: {
        qr_payload: "raw payload",
        qr_svg: "<svg/>",
        session_id: "session",
        expires_at: 1,
        listen_addr: "127.0.0.1:1",
      },
      error: null,
    }),
  });

  const command = { type: "LOCALPASS_START_PAIR" } as const;
  const denied = await controller.handleMessage(command, { isPopupContext: false });
  assert.equal(denied.errorCode, "FORBIDDEN_SENDER");
  assert.deepEqual(nativeCalls, []);

  const result = await controller.handleMessage(command, { isPopupContext: true });
  assert.deepEqual(result.data, {
    qr_svg: "<svg/>", session_id: "session", expires_at: 1, listen_addr: "127.0.0.1:1",
  });
});

test("enforces single-flight mutex across concurrent content/popup fills and releases on settle", async () => {
  let resolveNative!: (res: NativeResponse<unknown>) => void;
  let nativeCalls = 0;
  let delivered = 0;
  const controller = new BackgroundController({
    sendNativeMessage: async <T>(_h: string, msg: NativeCommand) => {
      nativeCalls += 1;
      return new Promise<NativeResponse<T>>((resolve) => {
        resolveNative = resolve as (res: NativeResponse<unknown>) => void;
        void msg;
      });
    },
    queryActiveTab: async () => ({ id: 42, url: "https://example.com/login", active: true, windowId: 1 }),
    getTab: async (tabId) => ({ id: tabId, url: "https://example.com/login", active: true, windowId: 1 }),
    getWindow: async (windowId) => ({ id: windowId, focused: true }),
    getFrame: async () => ({ url: "https://example.com/login", documentId: "doc-1" }),
    prepareFillTarget: async () => ({ ok: true, requestToken: "popup-tok" }),
    releaseFillTarget: async () => undefined,
    sendTabMessage: async () => {
      delivered += 1;
      return { ok: true, filledFields: 2 };
    },
    now: () => 1_700_000_000_000,
  });

  const first = controller.handleMessage(
    { type: "LOCALPASS_REQUEST_FILL", action: "login", requestToken: "tok-1" },
    {
      isPopupContext: false,
      tab: { id: 42, url: "https://example.com/login", active: true, windowId: 1 },
      frameId: 0,
      documentId: "doc-1",
      origin: "https://example.com",
    }
  );
  assert.notEqual(controller.getActiveFillId(), 0);

  const secondContent = await controller.handleMessage(
    { type: "LOCALPASS_REQUEST_FILL", action: "login", requestToken: "tok-2" },
    {
      isPopupContext: false,
      tab: { id: 42, url: "https://example.com/login", active: true, windowId: 1 },
      frameId: 0,
      documentId: "doc-1",
      origin: "https://example.com",
    }
  );
  assert.equal(secondContent.ok, false);
  assert.equal(secondContent.errorCode, "FILL_IN_PROGRESS");

  const secondPopup = await controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(secondPopup.ok, false);
  assert.equal(secondPopup.errorCode, "FILL_IN_PROGRESS");
  assert.equal(nativeCalls, 1);

  resolveNative({
    ok: true,
    cmd: "fill",
    data: {
      status: "APPROVED",
      username: "alice",
      secret: "s3cr3t",
      max_use_ttl_ms: 4000,
      received_at_ms: 1_700_000_000_000,
      origin: "https://example.com",
    },
    error: null,
  });

  const firstRes = await first;
  assert.equal(firstRes.ok, true);
  assert.equal(delivered, 1);
  assert.equal(controller.getActiveFillId(), 0);
});

test("rejects inactive tab, unfocused window, moved window, and frame/documentId changes", async () => {
  const cases: Array<{
    name: string;
    tabAfter?: TabInfo | null;
    focused?: boolean;
    frameAfter?: { url?: string; documentId?: string } | null;
    sendTabThrows?: boolean;
    expectedCode: string;
  }> = [
    { name: "tab inactive", tabAfter: { id: 10, url: "https://example.com", active: false, windowId: 2 }, expectedCode: "TAB_INACTIVE" },
    { name: "window unfocused", focused: false, expectedCode: "WINDOW_UNFOCUSED" },
    { name: "tab moved to another window", tabAfter: { id: 10, url: "https://example.com", active: true, windowId: 99 }, expectedCode: "TARGET_CHANGED" },
    { name: "frame removed", frameAfter: null, expectedCode: "FRAME_CHANGED" },
    { name: "documentId changed", frameAfter: { url: "https://example.com", documentId: "doc-new" }, expectedCode: "FRAME_CHANGED" },
    { name: "sendTabMessage throws on navigated frame", sendTabThrows: true, expectedCode: "FRAME_CHANGED" },
  ];

  for (const tc of cases) {
    let sent = 0;
    const controller = new BackgroundController({
      sendNativeMessage: (async (_h: string, msg: NativeCommand) => ({
        ok: true,
        cmd: msg.cmd,
        data: {
          status: "APPROVED",
          username: "alice",
          secret: "s3cr3t",
          max_use_ttl_ms: 4000,
          origin: "https://example.com",
        },
        error: null,
      })) as unknown as BackgroundController extends never ? never : <T>(h: string, m: NativeCommand) => Promise<NativeResponse<T>>,
      queryActiveTab: async () => ({ id: 10, url: "https://example.com", active: true, windowId: 2 }),
      getTab: async () => tc.tabAfter ?? { id: 10, url: "https://example.com", active: true, windowId: 2 },
      getWindow: async (id) => ({ id, focused: tc.focused ?? true }),
      getFrame: async () => tc.frameAfter !== undefined ? tc.frameAfter : { url: "https://example.com", documentId: "doc-1" },
      prepareFillTarget: async () => ({ ok: true, requestToken: "popup-tok" }),
      releaseFillTarget: async () => undefined,
      sendTabMessage: async () => {
        sent += 1;
        if (tc.sendTabThrows) throw new Error("Frame navigated");
        return { ok: true, filledFields: 2 };
      },
      now: () => 1_700_000_000_000,
    });

    const res = await controller.handleMessage(
      { type: "LOCALPASS_REQUEST_FILL", action: "login" },
      {
        isPopupContext: false,
        tab: { id: 10, url: "https://example.com", active: true, windowId: 2 },
        frameId: 0,
        documentId: "doc-1",
        origin: "https://example.com",
      }
    );
    assert.equal(res.ok, false, tc.name);
    assert.equal(res.errorCode, tc.expectedCode, tc.name);
    if (!tc.sendTabThrows) assert.equal(sent, 0, tc.name);
  }
});

test("cancellation discards and scrubs late native response without blocking next fill", async () => {
  let resolveFirst!: (res: NativeResponse<unknown>) => void;
  let callIndex = 0;
  let delivered = 0;

  const controller = new BackgroundController({
    sendNativeMessage: async <T>() => {
      callIndex += 1;
      if (callIndex === 1) {
        return new Promise<NativeResponse<T>>((resolve) => {
          resolveFirst = resolve as (res: NativeResponse<unknown>) => void;
        });
      }
      return {
        ok: true,
        cmd: "fill",
        data: {
          status: "APPROVED",
          username: "alice",
          secret: "fresh-secret",
          max_use_ttl_ms: 4000,
          origin: "https://example.com",
        } as unknown as T,
        error: null,
      };
    },
    queryActiveTab: async () => ({ id: 10, url: "https://example.com", active: true, windowId: 1 }),
    getTab: async (tabId) => ({ id: tabId, url: "https://example.com", active: true, windowId: 1 }),
    prepareFillTarget: async () => ({ ok: true, requestToken: "popup-tok" }),
    releaseFillTarget: async () => undefined,
    sendTabMessage: async () => {
      delivered += 1;
      return { ok: true, filledFields: 2 };
    },
    now: () => 1_700_000_000_000,
  });

  const first = controller.handleMessage(
    { type: "LOCALPASS_REQUEST_FILL", action: "login" },
    { isPopupContext: false, tab: { id: 10, url: "https://example.com", active: true, windowId: 1 }, frameId: 0, origin: "https://example.com" }
  );

  // Cross-tab/frame cancel is forbidden
  const badCancel = await controller.handleMessage(
    { type: "LOCALPASS_CANCEL_FILL" },
    { isPopupContext: false, tab: { id: 99, url: "https://other.example" }, frameId: 0 }
  );
  assert.equal(badCancel.ok, false);
  assert.equal(badCancel.errorCode, "FORBIDDEN_SENDER");

  // Same-frame cancel succeeds
  const goodCancel = await controller.handleMessage(
    { type: "LOCALPASS_CANCEL_FILL" },
    { isPopupContext: false, tab: { id: 10, url: "https://example.com" }, frameId: 0 }
  );
  assert.equal(goodCancel.ok, true);
  const firstRes = await first;
  assert.equal(firstRes.ok, false);
  assert.equal(firstRes.errorCode, "CANCELLED");
  assert.equal(controller.getActiveFillId(), 0);

  // Second fill succeeds while first native call is still pending, then late first response is scrubbed
  const secondRes = await controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  assert.equal(secondRes.ok, true);
  assert.equal(delivered, 1);

  const lateData: Record<string, unknown> = {
    status: "APPROVED",
    username: "late-user",
    secret: "late-secret",
    max_use_ttl_ms: 4000,
    origin: "https://example.com",
  };
  resolveFirst({ ok: true, cmd: "fill", data: lateData, error: null });
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(lateData.secret, "");
  assert.equal(lateData.username, "");
  assert.equal(delivered, 1);
});

test("ignores unrelated child subframe navigation and tab title noise, but cancels on target frame navigation", async () => {
  let resolveNative!: (res: NativeResponse<unknown>) => void;
  const controller = new BackgroundController({
    sendNativeMessage: async <T>() =>
      new Promise<NativeResponse<T>>((resolve) => {
        resolveNative = resolve as (res: NativeResponse<unknown>) => void;
      }),
    queryActiveTab: async () => ({ id: 10, url: "https://example.com", active: true, windowId: 1 }),
    getTab: async (tabId) => ({ id: tabId, url: "https://example.com", active: true, windowId: 1 }),
    prepareFillTarget: async () => ({ ok: true, requestToken: "popup-tok" }),
    releaseFillTarget: async () => undefined,
    sendTabMessage: async () => ({ ok: true, filledFields: 2 }),
    now: () => 1_700_000_000_000,
  });

  const fill = controller.handleMessage(
    { type: "LOCALPASS_REQUEST_FILL", action: "login" },
    { isPopupContext: false, tab: { id: 10, url: "https://example.com", active: true, windowId: 1 }, frameId: 0, origin: "https://example.com" }
  );
  assert.notEqual(controller.getActiveFillId(), 0);
  await Promise.resolve();

  // Unrelated child subframe and title noise must not cancel top-level fill
  controller.onFrameNavigated(10, 5);
  controller.onTabUpdated(10, { status: "complete" });
  controller.onTabUpdated(10, {});
  assert.notEqual(controller.getActiveFillId(), 0);

  // Top-level frame navigation cancels
  controller.onFrameNavigated(10, 0);
  const res = await fill;
  assert.equal(res.ok, false);
  assert.equal(res.errorCode, "TARGET_CHANGED");
  resolveNative?.({ ok: true, cmd: "fill", data: { status: "DENIED" }, error: null });
});

test("validates helper received_at_ms against TTL, Windows skew tolerance, and OS clock rollback", async () => {
  const baseNow = 1_700_000_000_000;
  const makeCtrl = (receivedAtMs: unknown) =>
    new BackgroundController({
      sendNativeMessage: (async () => ({
        ok: true,
        cmd: "fill",
        data: {
          status: "APPROVED",
          username: "alice",
          secret: "s3cr3t",
          max_use_ttl_ms: 4000,
          received_at_ms: receivedAtMs,
          origin: "https://example.com",
        },
        error: null,
      })) as unknown as <T>(h: string, m: NativeCommand) => Promise<NativeResponse<T>>,
      queryActiveTab: async () => ({ id: 1, url: "https://example.com", active: true, windowId: 1 }),
      getTab: async () => ({ id: 1, url: "https://example.com", active: true, windowId: 1 }),
      prepareFillTarget: async () => ({ ok: true, requestToken: "popup-tok" }),
      releaseFillTarget: async () => undefined,
      sendTabMessage: async (_tabId, msg) => {
        assert.ok(msg.issuedAtMs <= baseNow);
        return { ok: true, filledFields: 2 };
      },
      now: () => baseNow,
    });

  // 4500ms old at helper receipt -> exceeds 4000ms TTL
  const aged = await makeCtrl(baseNow - 4500).handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB" }, { isPopupContext: true });
  assert.equal(aged.ok, false);
  assert.equal(aged.errorCode, "EXPIRED");

  // +20ms ahead (Windows timer tick skew) -> clamped to baseNow and succeeds
  const skewOk = await makeCtrl(baseNow + 20).handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB" }, { isPopupContext: true });
  assert.equal(skewOk.ok, true);

  // +500ms ahead (rollback/forged future) -> rejected
  const rollback = await makeCtrl(baseNow + 500).handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB" }, { isPopupContext: true });
  assert.equal(rollback.ok, false);
  assert.equal(rollback.errorCode, "EXPIRED");

  // Non-integer received_at_ms -> INVALID_TTL
  const badTs = await makeCtrl(baseNow + 0.5).handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB" }, { isPopupContext: true });
  assert.equal(badTs.ok, false);
  assert.equal(badTs.errorCode, "INVALID_TTL");
});

test("onWindowFocusChanged(-1) cancels active fill even when targetWindowId is undefined", async () => {
  let resolveNative!: (res: NativeResponse<unknown>) => void;
  const controller = new BackgroundController({
    sendNativeMessage: async <T>() =>
      new Promise<NativeResponse<T>>((resolve) => {
        resolveNative = resolve as (res: NativeResponse<unknown>) => void;
      }),
    queryActiveTab: async () => ({ id: 10, url: "https://example.com", active: true }),
    getTab: async (tabId) => ({ id: tabId, url: "https://example.com", active: true }),
    prepareFillTarget: async () => ({ ok: true, requestToken: "popup-tok" }),
    releaseFillTarget: async () => undefined,
    sendTabMessage: async () => ({ ok: true, filledFields: 2 }),
    now: () => 1_700_000_000_000,
  });

  const fill = controller.handleMessage(
    { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
    { isPopupContext: true }
  );
  await Promise.resolve();
  await Promise.resolve();
  assert.notEqual(controller.getActiveFillId(), 0);

  controller.onWindowFocusChanged(-1);
  const res = await fill;
  assert.equal(res.ok, false);
  assert.equal(res.errorCode, "TARGET_CHANGED");
  resolveNative?.({ ok: true, cmd: "fill", data: { status: "DENIED" }, error: null });
});


test("localhost receiver preflight fails before phone approval when no receiver exists", async () => {
  const { controller, nativeCalls } = createHarness({
    activeTab: { id: 55, url: "http://localhost:8080/login" },
    checkTabReceiver: async () => false,
  });
  await controller.handleMessage({ type: "LOCALPASS_SET_PREFERENCES", allowDevLocalhost: true }, { isPopupContext: true });
  const response = await controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" }, { isPopupContext: true });
  assert.equal(response.errorCode, "NO_RECEIVER");
  assert.equal(nativeCalls.some((call) => call.cmd === "fill"), false);
});

test("localhost admission requires a browser content sender, native policy and exact loopback origin", async () => {
  const { controller } = createHarness({ getTab: async (id) => ({ id, url: "http://localhost:8080/login" }) });
  const sender = { isPopupContext: false, tab: { id: 55, url: "http://localhost:8080/login" }, frameId: 0,
    origin: "http://localhost:8080", url: "http://localhost:8080/login" };
  assert.equal((await controller.handleMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }, { isPopupContext: true })).errorCode, "FORBIDDEN_SENDER");
  assert.equal((await controller.handleMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }, { isPopupContext: false })).errorCode, "FORBIDDEN_SENDER");
  assert.equal((await controller.handleMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }, sender)).ok, false);
  await controller.handleMessage({ type: "LOCALPASS_SET_PREFERENCES", allowDevLocalhost: true }, { isPopupContext: true });
  assert.equal((await controller.handleMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }, sender)).ok, true);
  assert.equal((await controller.handleMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }, { ...sender, origin: "https://localhost:8080" })).ok, false);
  assert.equal((await controller.handleMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }, { ...sender, origin: "http://evil.example" })).ok, false);
});

test("registration queue serializes concurrent changes and rolls back rejected registration", async () => {
  const { LocalhostRegistrationController } = await import("../src/background-localhost.js");
  const events: string[] = [];
  let enabled = false;
  let registered = false;
  let failRegistration = false;
  const controller = new LocalhostRegistrationController({
    status: async () => { events.push("status"); return enabled; },
    setEnabled: async (value) => { events.push(`set:${value}`); enabled = value; return value; },
    registered: async () => { events.push("lookup"); return registered; },
    register: async () => { events.push("register"); if (failRegistration) throw new Error("denied"); registered = true; },
    unregister: async () => { events.push("unregister"); registered = false; },
    cancel: () => { events.push("cancel"); },
    notify: (kind) => { events.push(kind); },
  });
  assert.equal(await controller.setEnabled(true), true);
  assert.deepEqual(events.slice(0, 3), ["set:true", "status", "lookup"]);
  assert.equal(registered, true);
  events.length = 0;
  assert.equal(await controller.reconcileLocalhostRegistration("wake"), true);
  assert.deepEqual(events, ["status", "lookup"]);
  await controller.setEnabled(false);
  assert.equal(enabled, false);
  assert.equal(registered, false);
  failRegistration = true;
  assert.equal(await controller.setEnabled(true), false);
  assert.equal(enabled, false);
  assert.equal(registered, false);
  assert.ok(events.includes("suspend"));
});

test("localhost admission denies native status failures and stale frame metadata", async () => {
  const { controller } = createHarness({ sendNativeMessage: async () => { throw new Error("native unavailable"); } });
  const sender = { isPopupContext: false, tab: { id: 55, url: "http://127.0.0.1:8080/" }, frameId: 0, origin: "http://127.0.0.1:8080" };
  const result = await controller.handleMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }, sender);
  assert.equal(result.ok, false);
  assert.equal(result.errorCode, "LOCALHOST_DISABLED");
});

test("a disable supersedes a queued localhost enable", async () => {
  const { LocalhostRegistrationController } = await import("../src/background-localhost.js");
  let enabled = false;
  let registered = false;
  const notifications: string[] = [];
  const manager = new LocalhostRegistrationController({
    status: async () => enabled,
    setEnabled: async (value) => { enabled = value; return value; },
    registered: async () => registered,
    register: async () => { registered = true; },
    unregister: async () => { registered = false; },
    cancel: () => { notifications.push("cancel"); },
    notify: (value) => { notifications.push(value); },
  });
  const enable = manager.setEnabled(true);
  const disable = manager.setEnabled(false);
  assert.deepEqual(notifications, ["cancel", "suspend"]);
  assert.equal(await enable, false);
  assert.equal(await disable, true);
  assert.equal(enabled, false);
  assert.equal(registered, false);
});

test("disabling localhost invalidates an admission with a pending native status", async () => {
  let release!: (value: NativeResponse<unknown>) => void;
  const { controller } = createHarness({
    sendNativeMessage: async (_host, message) => message.cmd === "status"
      ? new Promise((resolve) => { release = resolve; })
      : { ok: true, cmd: message.cmd, data: { allow_dev_localhost: false }, error: null },
  });
  const admission = controller.handleMessage({ type: "LOCALPASS_ADMIT_LOCALHOST" }, {
    isPopupContext: false, tab: { id: 55, url: "http://localhost:8080" }, frameId: 0, origin: "http://localhost:8080",
  });
  const disabled = controller.handleMessage({ type: "LOCALPASS_SET_PREFERENCES", allowDevLocalhost: false }, { isPopupContext: true });
  release({ ok: true, cmd: "status", data: { allow_dev_localhost: true }, error: null });
  assert.equal((await disabled).ok, true);
  assert.equal((await admission).ok, false);
});

test("localhost cancellation does not abort an unrelated HTTPS preflight", async () => {
  let resolveTab!: (tab: TabInfo) => void;
  const tabPromise = new Promise<TabInfo>((resolve) => { resolveTab = resolve; });
  const controller = new BackgroundController({
    sendNativeMessage: async <T>(_host: string, command: NativeCommand) => ({ ok: true, cmd: command.cmd,
      data: { status: "APPROVED", username: "user", secret: "secret", max_use_ttl_ms: 4000, origin: "https://example.com" } as T, error: null }),
    queryActiveTab: () => tabPromise,
    getTab: async (id) => ({ id, url: "https://example.com/login" }),
    prepareFillTarget: async () => ({ ok: true, requestToken: "popup-tok" }),
    releaseFillTarget: async () => undefined,
    sendTabMessage: async () => ({ ok: true, filledFields: 1 }),
    now: () => 1_700_000_000_000,
  });
  const fill = controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB" }, { isPopupContext: true });
  assert.equal(controller.cancelLocalhostFill(), false);
  const { LocalhostRegistrationController } = await import("../src/background-localhost.js");
  const manager = new LocalhostRegistrationController({
    status: async () => false, setEnabled: async (enabled) => enabled,
    registered: async () => false, register: async () => undefined, unregister: async () => undefined,
    cancel: () => { controller.cancelLocalhostFill(); }, notify: () => undefined,
  });
  assert.equal(await manager.reconcileLocalhostRegistration("wake"), false);
  resolveTab({ id: 42, url: "https://example.com/login" });
  assert.equal((await fill).ok, true);
});

test("reconciliation reuses status and avoids repeated disabled broadcasts", async () => {
  const { LocalhostRegistrationController } = await import("../src/background-localhost.js");
  let statusCalls = 0, registered = false;
  const hints: string[] = [];
  const manager = new LocalhostRegistrationController({
    status: async () => { statusCalls++; return false; },
    setEnabled: async (value) => value,
    registered: async () => registered,
    register: async () => { registered = true; }, unregister: async () => { registered = false; },
    cancel: () => undefined, notify: (hint) => { hints.push(hint); },
  });
  await manager.reconcileLocalhostRegistration("status", false);
  await manager.reconcileLocalhostRegistration("status", false);
  assert.equal(statusCalls, 0);
  assert.deepEqual(hints, []);
  assert.equal(await manager.reconcileLocalhostRegistration("status", true), true);
  await manager.reconcileLocalhostRegistration("status", false);
  await manager.reconcileLocalhostRegistration("status", false);
  assert.deepEqual(hints, ["suspend"]);
  assert.equal(statusCalls, 0);
});

test("stale status cannot cross a localhost preference epoch", async () => {
  const { LocalhostRegistrationController } = await import("../src/background-localhost.js");
  let enabled = false, registered = false, registrations = 0, unregistrations = 0;
  const manager = new LocalhostRegistrationController({
    status: async () => enabled,
    setEnabled: async (value) => { enabled = value; return value; },
    registered: async () => registered,
    register: async () => { registrations++; registered = true; },
    unregister: async () => { unregistrations++; registered = false; },
    cancel: () => undefined, notify: () => undefined,
  });
  assert.equal(await manager.setEnabled(true), true);
  const preDisableEpoch = manager.currentEpoch();
  const disable = manager.setEnabled(false);
  const staleEnabled = manager.reconcileLocalhostRegistration("status", true, false, preDisableEpoch);
  assert.equal(await disable, true);
  const registerCount = registrations;
  assert.equal(await staleEnabled, false);
  assert.equal(registrations, registerCount);
  assert.equal(registered, false);
  assert.equal(manager.isAdmissionAllowed(), false);

  const preEnableEpoch = manager.currentEpoch();
  const enable = manager.setEnabled(true);
  const staleDisabled = manager.reconcileLocalhostRegistration("status", false, false, preEnableEpoch);
  assert.equal(await enable, true);
  const unregisterCount = unregistrations;
  assert.equal(await staleDisabled, false);
  assert.equal(unregistrations, unregisterCount);
  assert.equal(registered, true);
  assert.equal(manager.isAdmissionAllowed(), true);
});

test("BackgroundController rejects unauthorized senders across every privileged command in BACKGROUND_COMMAND_POLICY", async () => {
  const { BACKGROUND_COMMAND_POLICY } = await import("../src/background-core.js");
  const nativeCalls: NativeCommand[] = [];
  const controller = new BackgroundController({
    extensionId: "ext-trusted",
    sendNativeMessage: async <T>(_hostName: string, msg: NativeCommand) => {
      nativeCalls.push(msg);
      return { ok: true, cmd: msg.cmd, data: {} as T, error: null };
    },
    queryActiveTab: async () => ({ id: 42, url: "https://example.com/login" }),
    getTab: async (tabId: number) => ({ id: tabId, url: "https://example.com/login" }),
    prepareFillTarget: async () => ({ ok: true, requestToken: "popup-tok" }),
    releaseFillTarget: async () => undefined,
    sendTabMessage: async () => ({ ok: true, filledFields: 1 }),
  });

  const popupRequests = [
    { type: "LOCALPASS_GET_PREFERENCES" as const },
    { type: "LOCALPASS_SET_PREFERENCES" as const, allowDevLocalhost: true },
    { type: "LOCALPASS_GET_ACTIVE_TAB_INFO" as const },
    { type: "LOCALPASS_GET_STATUS" as const },
    { type: "LOCALPASS_START_PAIR" as const, pcName: "pc" },
    { type: "LOCALPASS_WAIT_PAIR" as const },
    { type: "LOCALPASS_GET_PAIR_STATUS" as const },
    { type: "LOCALPASS_CONFIRM_PAIR" as const, sessionId: "s1", confirmed: true },
    { type: "LOCALPASS_LIST_DEVICES" as const },
    { type: "LOCALPASS_REMOVE_DEVICE" as const, phoneId: "phone-1" },
    { type: "LOCALPASS_FILL_ACTIVE_TAB" as const, action: "login" as const },
  ];

  const contentRequests = [
    { type: "LOCALPASS_REQUEST_FILL" as const, action: "login" as const },
    { type: "LOCALPASS_ADMIT_LOCALHOST" as const },
  ];

  // Confirm test covers every single declared command in BACKGROUND_COMMAND_POLICY
  const testedTypes = new Set<string>([
    ...popupRequests.map((r) => r.type),
    ...contentRequests.map((r) => r.type),
    "LOCALPASS_CANCEL_FILL",
  ]);
  assert.deepEqual([...testedTypes].sort(), Object.keys(BACKGROUND_COMMAND_POLICY).sort());

  const badPopupSenders = [
    { id: "ext-trusted", isPopupContext: false, tab: { id: 10, url: "https://example.com" }, frameId: 0 },
    { id: "ext-trusted", isPopupContext: false },
    { id: "ext-trusted", isPopupContext: true, tab: { id: 10, url: "https://example.com" } },
    { id: "ext-foreign", isPopupContext: true },
  ];

  for (const req of popupRequests) {
    for (const sender of badPopupSenders) {
      const res = await controller.handleMessage(req, sender);
      assert.equal(res.ok, false, `${req.type} must reject unauthorized sender ${JSON.stringify(sender)}`);
      assert.equal(res.errorCode, "FORBIDDEN_SENDER", `${req.type} must return FORBIDDEN_SENDER`);
    }
  }

  const badContentSenders = [
    { id: "ext-trusted", isPopupContext: true },
    { id: "ext-trusted", isPopupContext: false },
    { id: "ext-foreign", isPopupContext: false, tab: { id: 10, url: "https://example.com" }, frameId: 0 },
    { id: "ext-trusted", isPopupContext: true, tab: { id: 10, url: "https://example.com" }, frameId: 0 },
  ];

  for (const req of contentRequests) {
    for (const sender of badContentSenders) {
      const res = await controller.handleMessage(req, sender);
      assert.equal(res.ok, false, `${req.type} must reject unauthorized sender ${JSON.stringify(sender)}`);
      assert.equal(res.errorCode, "FORBIDDEN_SENDER", `${req.type} must return FORBIDDEN_SENDER`);
    }
  }

  // LOCALPASS_CANCEL_FILL must reject empty, foreign-extension, and forged-hybrid senders
  for (const sender of [
    { id: "ext-trusted", isPopupContext: false },
    { id: "ext-foreign", isPopupContext: true },
    { id: "ext-foreign", isPopupContext: false, tab: { id: 10, url: "https://example.com" }, frameId: 0 },
    { id: "ext-trusted", isPopupContext: true, tab: { id: 10, url: "https://example.com" }, frameId: 0 },
  ]) {
    const res = await controller.handleMessage({ type: "LOCALPASS_CANCEL_FILL" }, sender);
    assert.equal(res.ok, false);
    assert.equal(res.errorCode, "FORBIDDEN_SENDER");
  }

  // Unknown message type fails closed with UNKNOWN_MESSAGE even from a verified popup sender
  const unknown = await controller.handleMessage(
    { type: "LOCALPASS_UNKNOWN_CMD" } as unknown as Parameters<BackgroundController["handleMessage"]>[0],
    { id: "ext-trusted", isPopupContext: true }
  );
  assert.equal(unknown.ok, false);
  assert.equal(unknown.errorCode, "UNKNOWN_MESSAGE");
  assert.equal(nativeCalls.length, 0, "unauthorized dispatch must never reach native messaging");
});

test("popup login and TOTP bind target via prepareFillTarget before phone approval and attach requestToken without release on ack", async () => {
  for (const action of ["login", "totp"] as const) {
    const order: string[] = [];
    const { controller, nativeCalls, preparedTargets, releasedTokens, deliveredMessages } = createHarness({
      activeTab: { id: 42, url: "https://example.com/login", active: true, windowId: 1 },
      getFrame: async () => ({ url: "https://example.com/login", documentId: "doc-42" }),
      prepareFillTarget: async () => {
        order.push("prepare");
        return { ok: true, requestToken: `bound-${action}-token` };
      },
      sendNativeMessage: async (_host: string, msg: NativeCommand) => {
        order.push(`native:${msg.cmd}`);
        if (msg.cmd === "status") {
          return { ok: true, cmd: "status", data: { allow_dev_localhost: false }, error: null };
        }
        return {
          ok: true,
          cmd: "fill",
          data: {
            status: "APPROVED",
            username: action === "login" ? "alice" : "",
            secret: action === "login" ? "s3cr3t-pass" : "123456",
            max_use_ttl_ms: 4000,
            origin: "https://example.com",
          },
          error: null,
        };
      },
      sendTabMessage: async () => {
        order.push("inject");
        return { ok: true, filledFields: action === "login" ? 2 : 1 };
      },
    });

    const res = await controller.handleMessage(
      { type: "LOCALPASS_FILL_ACTIVE_TAB", action },
      { isPopupContext: true }
    );
    assert.equal(res.ok, true, action);
    assert.deepEqual(order, ["prepare", "native:fill", "inject"], action);
    assert.equal(preparedTargets.length, 1, action);
    assert.deepEqual(preparedTargets[0]?.msg, {
      type: "LOCALPASS_PREPARE_FILL_TARGET",
      action,
      expectedOrigin: "https://example.com",
    });
    assert.deepEqual(preparedTargets[0]?.options, { frameId: 0, documentId: "doc-42" });
    assert.equal(nativeCalls.filter((c) => c.cmd === "fill").length, 1, action);
    assert.equal(deliveredMessages.length, 1, action);
    assert.equal(deliveredMessages[0]?.msgRef.requestToken, `bound-${action}-token`, action);
    assert.equal(releasedTokens.length, 0, `${action}: acknowledged delivery should not send releaseFillTarget`);
  }
});

test("popup pre-approval failures fail closed with zero native fill calls", async () => {
  const cases: Array<{
    name: string;
    prepareImpl: () => Promise<PrepareFillTargetAck | undefined>;
    expectedCode: string;
    expectRelease: boolean;
  }> = [
    {
      name: "no target field",
      prepareImpl: async () => ({ ok: false, errorCode: "NO_TARGET_FIELD", error: "none" }),
      expectedCode: "NO_TARGET_FIELD",
      expectRelease: false,
    },
    {
      name: "ambiguous target",
      prepareImpl: async () => ({ ok: false, errorCode: "AMBIGUOUS_TARGET", error: "many" }),
      expectedCode: "AMBIGUOUS_TARGET",
      expectRelease: false,
    },
    {
      name: "origin mismatch",
      prepareImpl: async () => ({ ok: false, errorCode: "ORIGIN_MISMATCH", error: "mismatch" }),
      expectedCode: "ORIGIN_MISMATCH",
      expectRelease: false,
    },
    {
      name: "prepare throws",
      prepareImpl: async () => {
        throw new Error("no content script");
      },
      expectedCode: "NO_RECEIVER",
      expectRelease: false,
    },
    {
      name: "missing token on ok ack",
      prepareImpl: async () => ({ ok: true }),
      expectedCode: "INVALID_REQUEST",
      expectRelease: false,
    },
    {
      name: "empty token on ok ack",
      prepareImpl: async () => ({ ok: true, requestToken: "" }),
      expectedCode: "INVALID_REQUEST",
      expectRelease: false,
    },
    {
      name: "oversized token on ok ack",
      prepareImpl: async () => ({ ok: true, requestToken: "a".repeat(129) }),
      expectedCode: "INVALID_REQUEST",
      expectRelease: false,
    },
  ];

  for (const tc of cases) {
    const { controller, nativeCalls, releasedTokens, deliveredMessages } = createHarness({
      prepareFillTarget: tc.prepareImpl,
    });
    const res = await controller.handleMessage(
      { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
      { isPopupContext: true }
    );
    assert.equal(res.ok, false, tc.name);
    assert.equal(res.errorCode, tc.expectedCode, tc.name);
    assert.equal(nativeCalls.filter((c) => c.cmd === "fill").length, 0, tc.name);
    assert.equal(deliveredMessages.length, 0, tc.name);
    assert.equal(releasedTokens.length > 0, tc.expectRelease, tc.name);
    assert.equal(controller.getActiveFillId(), 0, tc.name);
  }
});

test("popup fill deterministically releases bound token on abort paths and handles token-scoped / early cancels", async () => {
  // 1. Phone DENIED
  {
    const { controller, releasedTokens, deliveredMessages } = createHarness({
      getFrame: async () => ({ url: "https://example.com/login", documentId: "doc-deny" }),
      prepareFillTarget: async () => ({ ok: true, requestToken: "tok-deny" }),
      sendNativeMessage: async (_h, msg) => ({
        ok: true,
        cmd: msg.cmd,
        data: { status: "DENIED", origin: "https://example.com" },
        error: "denied",
      }),
    });
    const res = await controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "totp" }, { isPopupContext: true });
    assert.equal(res.ok, false);
    assert.equal(deliveredMessages.length, 0);
    assert.deepEqual(releasedTokens, [
      { tabId: 42, msg: { type: "LOCALPASS_RELEASE_FILL_TARGET", requestToken: "tok-deny" }, options: { frameId: 0, documentId: "doc-deny" } },
    ]);
  }

  // 2. Native disconnect
  {
    const { controller, releasedTokens } = createHarness({
      prepareFillTarget: async () => ({ ok: true, requestToken: "tok-disc" }),
      sendNativeMessage: async () => { throw new Error("helper crashed"); },
    });
    const res = await controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" }, { isPopupContext: true });
    assert.equal(res.ok, false);
    assert.equal(res.errorCode, "NATIVE_DISCONNECTED");
    assert.equal(releasedTokens.length, 1);
    assert.equal(releasedTokens[0]?.msg.requestToken, "tok-disc");
  }

  // 3. Timeout via expireActiveFillIfDue
  {
    let clock = 1000;
    let resolveNative!: (res: NativeResponse<unknown>) => void;
    const { controller, releasedTokens } = createHarness({
      now: () => clock,
      fillTimeoutMs: 5000,
      prepareFillTarget: async () => ({ ok: true, requestToken: "tok-timeout" }),
      sendNativeMessage: () => new Promise((resolve) => { resolveNative = resolve; }),
    });
    const p = controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" }, { isPopupContext: true });
    for (let i = 0; i < 6; i++) await Promise.resolve();
    clock += 6000;
    assert.equal(controller.expireActiveFillIfDue(), true);
    const res = await p;
    assert.equal(res.ok, false);
    assert.equal(res.errorCode, "EXPIRED");
    assert.equal(releasedTokens.length, 1);
    assert.equal(releasedTokens[0]?.msg.requestToken, "tok-timeout");
    resolveNative({ ok: true, cmd: "fill", data: { status: "DENIED" }, error: null });
  }

  // 4. Token-scoped cancel: mismatched token ignored, matching token cancels and releases
  {
    let resolveNative!: (res: NativeResponse<unknown>) => void;
    const { controller, releasedTokens } = createHarness({
      prepareFillTarget: async () => ({ ok: true, requestToken: "tok-active" }),
      sendNativeMessage: () => new Promise((resolve) => { resolveNative = resolve; }),
    });
    const p = controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" }, { isPopupContext: true });
    for (let i = 0; i < 6; i++) await Promise.resolve();
    const stale = await controller.handleMessage(
      { type: "LOCALPASS_CANCEL_FILL", requestToken: "tok-stale" },
      { isPopupContext: false, tab: { id: 42, url: "https://example.com/login" }, frameId: 0 }
    );
    assert.equal(stale.ok, true);
    assert.deepEqual(stale.data, { cancelled: false });
    assert.notEqual(controller.getActiveFillId(), 0);

    const matching = await controller.handleMessage(
      { type: "LOCALPASS_CANCEL_FILL", requestToken: "tok-active" },
      { isPopupContext: false, tab: { id: 42, url: "https://example.com/login" }, frameId: 0 }
    );
    assert.equal(matching.ok, true);
    assert.deepEqual(matching.data, { cancelled: true });
    const res = await p;
    assert.equal(res.ok, false);
    assert.equal(res.errorCode, "CANCELLED");
    assert.equal(releasedTokens.length, 1);
    assert.equal(releasedTokens[0]?.msg.requestToken, "tok-active");
    resolveNative({ ok: true, cmd: "fill", data: { status: "DENIED" }, error: null });
  }

  // 5. Early cancel racing during prepareFillTarget aborts before native fill and releases bound token
  {
    let resolvePrep!: (ack: PrepareFillTargetAck) => void;
    const { controller, nativeCalls, releasedTokens, deliveredMessages } = createHarness({
      prepareFillTarget: () => new Promise((resolve) => { resolvePrep = resolve; }),
    });
    const p = controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "totp" }, { isPopupContext: true });
    for (let i = 0; i < 4; i++) await Promise.resolve();
    const earlyCancel = await controller.handleMessage(
      { type: "LOCALPASS_CANCEL_FILL", requestToken: "tok-early" },
      { isPopupContext: false, tab: { id: 42, url: "https://example.com/login" }, frameId: 0 }
    );
    assert.equal(earlyCancel.ok, true);
    resolvePrep({ ok: true, requestToken: "tok-early" });
    const res = await p;
    assert.equal(res.ok, false);
    assert.equal(res.errorCode, "CANCELLED");
    assert.equal(nativeCalls.filter((c) => c.cmd === "fill").length, 0);
    assert.equal(deliveredMessages.length, 0);
    assert.equal(releasedTokens.length, 1);
    assert.equal(releasedTokens[0]?.msg.requestToken, "tok-early");
  }

  // 6. Mid-approval window blur & popup cancel
  {
    let resolveNative!: (res: NativeResponse<unknown>) => void;
    const { controller, releasedTokens } = createHarness({
      prepareFillTarget: async () => ({ ok: true, requestToken: "tok-blur" }),
      sendNativeMessage: () => new Promise((resolve) => { resolveNative = resolve; }),
    });
    const p = controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" }, { isPopupContext: true });
    for (let i = 0; i < 6; i++) await Promise.resolve();
    controller.onWindowFocusChanged(-1);
    assert.equal((await p).errorCode, "TARGET_CHANGED");
    assert.equal(releasedTokens.length, 1);
    assert.equal(releasedTokens[0]?.msg.requestToken, "tok-blur");
    resolveNative({ ok: true, cmd: "fill", data: { status: "DENIED" }, error: null });
  }

  // 7. Cancel while prepareFillTarget is in flight still releases returned token
  {
    let resolvePrep!: (ack: PrepareFillTargetAck) => void;
    const { controller, nativeCalls, releasedTokens } = createHarness({
      prepareFillTarget: () => new Promise((resolve) => { resolvePrep = resolve; }),
    });
    const p = controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" }, { isPopupContext: true });
    for (let i = 0; i < 4; i++) await Promise.resolve();
    await controller.handleMessage({ type: "LOCALPASS_CANCEL_FILL" }, { isPopupContext: true });
    resolvePrep({ ok: true, requestToken: "tok-late-prep" });
    const res = await p;
    assert.equal(res.ok, false);
    assert.equal(res.errorCode, "CANCELLED");
    assert.equal(nativeCalls.filter((c) => c.cmd === "fill").length, 0);
    assert.equal(releasedTokens.length, 1);
    assert.equal(releasedTokens[0]?.msg.requestToken, "tok-late-prep");
  }

  // 8. Mid-approval tab navigation / close aborts and releases bound token
  {
    const { controller, releasedTokens, deliveredMessages } = createHarness({
      prepareFillTarget: async () => ({ ok: true, requestToken: "tok-nav" }),
      getTab: async () => ({ id: 42, url: "https://evil.example/phish" }),
    });
    const res = await controller.handleMessage({ type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" }, { isPopupContext: true });
    assert.equal(res.ok, false);
    assert.equal(res.errorCode, "ORIGIN_MISMATCH");
    assert.equal(deliveredMessages.length, 0);
    assert.equal(releasedTokens.length, 1);
    assert.equal(releasedTokens[0]?.msg.requestToken, "tok-nav");
  }
});

