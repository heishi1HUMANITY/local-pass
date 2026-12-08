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
} from "../src/shared/protocol.js";

function createHarness(overrides?: {
  activeTab?: TabInfo | null;
  getTab?: (tabId: number) => Promise<TabInfo | null>;
  sendNativeMessage?: (
    hostName: string,
    msg: NativeCommand
  ) => Promise<NativeResponse<unknown>>;
  sendTabMessage?: (
    tabId: number,
    msg: InjectCredentialsMessage,
    options: { frameId: number }
  ) => Promise<InjectCredentialsAck | undefined>;
  now?: () => number;
}) {
  let allowDevLocalhost = false;
  const nativeCalls: NativeCommand[] = [];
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
  });

  return { controller, nativeCalls, deliveredMessages };
}

test("manifest.json permissions are strictly nativeMessaging, activeTab, tabs", () => {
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
  assert.deepEqual(manifest.permissions, ["nativeMessaging", "activeTab", "tabs"]);
  assert.deepEqual(manifest.optional_permissions, ["webNavigation"]);
  assert.equal(manifest.host_permissions, undefined);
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
