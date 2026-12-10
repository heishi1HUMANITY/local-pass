import { domainToASCII } from "node:url";
import assert from "node:assert/strict";
import test from "node:test";
import { BackgroundController } from "../src/background-core.js";
import {
  extractCanonicalOrigin,
  hasPunycodeIdn,
  validateFrameOrigin,
  validateOriginString,
} from "../src/shared/origin.js";
import { MAX_USE_TTL_MS } from "../src/shared/protocol.js";

/** Deterministic Mulberry32 PRNG for reproducible property-based tests. */
function makeRng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomLabel(rng: () => number, minLen = 3, maxLen = 10): string {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  const len = minLen + Math.floor(rng() * (maxLen - minLen + 1));
  let out = "";
  for (let i = 0; i < len; i++) {
    out += chars[Math.floor(rng() * chars.length)];
  }
  return out;
}

test("property: 250 randomized origin canonicalization & iframe invariants", () => {
  const rng = makeRng(0x10ca19a5);
  const tlds = ["com", "org", "jp", "io", "net"];
  const schemes = ["https", "http", "ftp", "javascript", "data"];

  for (let i = 0; i < 250; i++) {
    const scheme = schemes[Math.floor(rng() * schemes.length)]!;
    const isPunycode = rng() < 0.35;
    const baseLabel = `a${randomLabel(rng)}`;
    const label = isPunycode ? domainToASCII(`\u00fc${baseLabel}`) : baseLabel;
    const host = `${label}.${tlds[Math.floor(rng() * tlds.length)]!}`;
    const hasCustomPort = rng() < 0.4;
    const port = hasCustomPort ? 1024 + Math.floor(rng() * 60000) : null;
    const url =
      scheme === "javascript" || scheme === "data"
        ? `${scheme}:text/plain,hello`
        : `${scheme}://${host}${port ? `:${port}` : ""}/login?x=${i}#h`;

    const res = extractCanonicalOrigin(url, { allowDevLocalhost: false });
    if (scheme === "https") {
      assert.equal(res.ok, true, `expected https URL to succeed: ${url}`);
      if (res.ok) {
        assert.equal(res.idnWarning, isPunycode);
        assert.equal(hasPunycodeIdn(res.asciiHost), isPunycode);
        assert.equal(res.isDevLocalhost, false);

        // validateOriginString must reject paths/queries on the raw URL,
        // and accept the canonicalized origin.
        const rawCheck = validateOriginString(url, { allowDevLocalhost: false });
        assert.equal(rawCheck.ok, false);
        const canonCheck = validateOriginString(res.origin, { allowDevLocalhost: false });
        assert.equal(canonCheck.ok, true);

        // Same-origin iframe passes; distinct host fails with ORIGIN_MISMATCH.
        const sameFrame = validateFrameOrigin({
          frameUrlOrOrigin: url,
          topLevelUrlOrOrigin: res.origin,
        });
        assert.equal(sameFrame.ok, true);

        const otherHost = `https://other-${baseLabel}.com`;
        const crossFrame = validateFrameOrigin({
          frameUrlOrOrigin: url,
          topLevelUrlOrOrigin: otherHost,
        });
        assert.equal(crossFrame.ok, false);
        if (!crossFrame.ok) {
          assert.equal(crossFrame.errorCode, "ORIGIN_MISMATCH");
        }
      }
    } else {
      assert.equal(res.ok, false, `expected non-https URL to be rejected: ${url}`);
    }
  }
});

test("property: BackgroundController strictly enforces max_use_ttl_ms <= 5000 across 100 trials", async () => {
  const rng = makeRng(0xdeadbeef);

  for (let i = 0; i < 100; i++) {
    const ttl = Math.floor(rng() * 12000) - 500; // includes <= 0, valid 1..5000, and > 5000
    let deliveredCount = 0;

    const controller = new BackgroundController({
      sendNativeMessage: async <T>(_host: string, msg: { cmd: string }) => ({
        ok: true,
        cmd: msg.cmd,
        data: {
          status: "APPROVED",
          username: `user_${i}`,
          secret: `sec_${i}`,
          max_use_ttl_ms: ttl,
          origin: "https://example.com",
        } as unknown as T,
        error: null,
      }),
      queryActiveTab: async () => ({ id: 1, url: "https://example.com/login" }),
      getTab: async () => ({ id: 1, url: "https://example.com/login" }),
      sendTabMessage: async () => {
        deliveredCount++;
        return { ok: true, filledFields: 2 };
      },
      now: () => 1_700_000_000_000,
    });

    const res = await controller.handleMessage(
      { type: "LOCALPASS_REQUEST_FILL", action: "login" },
      { isPopupContext: false, tab: { id: 1, url: "https://example.com/login" }, frameId: 0, origin: "https://example.com" }
    );

    const expectedValid = ttl > 0 && ttl <= MAX_USE_TTL_MS;
    assert.equal(res.ok, expectedValid, `unexpected result for ttl=${ttl}`);
    assert.equal(deliveredCount, expectedValid ? 1 : 0);
  }
});

test("property: BackgroundController single-flight mutex and received_at_ms skew/rollback invariants across 80 trials", async () => {
  const rng = makeRng(0x62f11101);

  for (let i = 0; i < 80; i++) {
    const baseNow = 1_700_000_000_000 + i * 1000;
    const ttl = 1 + Math.floor(rng() * MAX_USE_TTL_MS);
    const skew = Math.floor(rng() * 10_000) - 5_500; // -5500ms (aged) .. +4499ms (future)
    const receivedAtMs = baseNow + skew;
    let deliveredCount = 0;

    let resolveFirst!: (res: unknown) => void;
    const controller = new BackgroundController({
      sendNativeMessage: async <T>(_host: string, msg: { cmd: string }) => {
        if (msg.cmd === "status") {
          return { ok: true, cmd: "status", data: { allow_dev_localhost: false } as T, error: null };
        }
        return new Promise<unknown>((resolve) => {
          resolveFirst = resolve;
        }) as unknown as Promise<never>;
      },
      queryActiveTab: async () => ({ id: 1, url: "https://example.com/login", active: true, windowId: 1 }),
      getTab: async () => ({ id: 1, url: "https://example.com/login", active: true, windowId: 1 }),
      sendTabMessage: async () => {
        deliveredCount += 1;
        return { ok: true, filledFields: 2 };
      },
      now: () => baseNow,
    });

    const first = controller.handleMessage(
      { type: "LOCALPASS_REQUEST_FILL", action: "login" },
      { isPopupContext: false, tab: { id: 1, url: "https://example.com/login", active: true, windowId: 1 }, frameId: 0, origin: "https://example.com" }
    );
    const concurrent = await controller.handleMessage(
      { type: "LOCALPASS_FILL_ACTIVE_TAB", action: "login" },
      { isPopupContext: true }
    );
    assert.equal(concurrent.ok, false);
    assert.equal(concurrent.errorCode, "FILL_IN_PROGRESS");

    const doCancel = rng() < 0.25;
    const payload = {
      status: "APPROVED",
      username: `u_${i}`,
      secret: `s_${i}`,
      max_use_ttl_ms: ttl,
      received_at_ms: receivedAtMs,
      origin: "https://example.com",
    };

    if (doCancel) {
      controller.cancelActiveFill("cancelled", "CANCELLED");
      const res = await first;
      assert.equal(res.ok, false);
      resolveFirst({ ok: true, cmd: "fill", data: payload, error: null });
      await Promise.resolve();
      await Promise.resolve();
      assert.equal(payload.secret, "");
      assert.equal(deliveredCount, 0);
    } else {
      resolveFirst({ ok: true, cmd: "fill", data: payload, error: null });
      const res = await first;
      const withinTtl = receivedAtMs <= baseNow ? baseNow - receivedAtMs <= ttl : receivedAtMs - baseNow <= 50;
      assert.equal(res.ok, withinTtl, `trial ${i}: skew=${skew}, ttl=${ttl}`);
      assert.equal(deliveredCount, withinTtl ? 1 : 0);
      assert.equal(payload.secret, "");
    }
    assert.equal(controller.getActiveFillId(), 0);
  }
});
