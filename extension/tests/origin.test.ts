import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import test from "node:test";
import {
  extractCanonicalOrigin,
  hasPunycodeIdn,
  validateFrameOrigin,
  validateOriginString,
} from "../src/shared/origin.js";

test("canonicalizes valid HTTPS URLs and strips default port & path", () => {
  const res = extractCanonicalOrigin("https://Example.COM:443/login?next=/home#top");
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.origin, "https://example.com");
    assert.equal(res.scheme, "https");
    assert.equal(res.asciiHost, "example.com");
    assert.equal(res.port, null);
    assert.equal(res.idnWarning, false);
    assert.equal(res.isDevLocalhost, false);
  }
});

test("preserves non-default HTTPS port", () => {
  const res = extractCanonicalOrigin("https://vault.example.com:8443/auth");
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.origin, "https://vault.example.com:8443");
    assert.equal(res.port, "8443");
  }
});

test("rejects HTTP by default and enforces localhost-only when allowDevLocalhost is true", () => {
  const deniedDefault = extractCanonicalOrigin("http://localhost:8080/login");
  assert.equal(deniedDefault.ok, false);
  if (!deniedDefault.ok) assert.equal(deniedDefault.errorCode, "INSECURE_SCHEME");

  const allowedLocalhost = extractCanonicalOrigin("http://localhost:8080/login", {
    allowDevLocalhost: true,
  });
  assert.equal(allowedLocalhost.ok, true);
  if (allowedLocalhost.ok) {
    assert.equal(allowedLocalhost.origin, "http://localhost:8080");
    assert.equal(allowedLocalhost.isDevLocalhost, true);
  }

  const allowedLoopback = extractCanonicalOrigin("http://127.0.0.1:80/demo", {
    allowDevLocalhost: true,
  });
  assert.equal(allowedLoopback.ok, true);
  if (allowedLoopback.ok) {
    assert.equal(allowedLoopback.origin, "http://127.0.0.1");
  }

  for (const forbidden of [
    "http://example.com",
    "http://192.168.1.20:8080",
    "http://0.0.0.0:8080",
    "http://sub.localhost:8080",
    "http://[::1]:8080",
  ]) {
    const r = extractCanonicalOrigin(forbidden, { allowDevLocalhost: true });
    assert.equal(r.ok, false, `Expected ${forbidden} to be rejected`);
  }
});

test("rejects userinfo, opaque origins, and unsupported schemes", () => {
  for (const bad of [
    "https://user:pass@example.com",
    "https://@example.com",
    "null",
    "",
    "file:///C:/demo/login.html",
    "javascript:alert(1)",
    "data:text/html,<h1>hi</h1>",
    "chrome://settings",
  ]) {
    const r = extractCanonicalOrigin(bad, { allowDevLocalhost: true });
    assert.equal(r.ok, false, `Expected ${bad} to be rejected`);
  }
});

test("validateOriginString rejects paths, queries, and fragments", () => {
  assert.equal(validateOriginString("https://example.com").ok, true);
  assert.equal(validateOriginString("https://example.com/").ok, true);
  assert.equal(validateOriginString("https://example.com/login").ok, false);
  assert.equal(validateOriginString("https://example.com?a=1").ok, false);
  assert.equal(validateOriginString("https://example.com#frag").ok, false);
});

test("detects Punycode / IDN xn-- labels", () => {
  assert.equal(hasPunycodeIdn("xn--80ak6aa92e.com"), true);
  assert.equal(hasPunycodeIdn("login.XN--bcher-kva.example"), true);
  assert.equal(hasPunycodeIdn("accounts.google.com"), false);

  const unicodeUrl = extractCanonicalOrigin("https://аррӏе.com/signin");
  assert.equal(unicodeUrl.ok, true);
  if (unicodeUrl.ok) {
    assert.equal(unicodeUrl.idnWarning, true);
    assert.match(unicodeUrl.asciiHost, /^xn--/);
  }
});

test("validateFrameOrigin allows same-origin and rejects cross-origin or opaque iframes", () => {
  const same = validateFrameOrigin({
    frameUrlOrOrigin: "https://app.example.com/iframe-login",
    topLevelUrlOrOrigin: "https://app.example.com/dashboard",
  });
  assert.equal(same.ok, true);

  const cross = validateFrameOrigin({
    frameUrlOrOrigin: "https://auth.attacker.example",
    topLevelUrlOrOrigin: "https://app.example.com/dashboard",
  });
  assert.equal(cross.ok, false);
  if (!cross.ok) assert.equal(cross.errorCode, "ORIGIN_MISMATCH");

  const opaque = validateFrameOrigin({
    frameUrlOrOrigin: "null",
    topLevelUrlOrOrigin: "http://localhost:8080/login-test.html",
    allowDevLocalhost: true,
  });
  assert.equal(opaque.ok, false);
  if (!opaque.ok) assert.equal(opaque.errorCode, "ORIGIN_MISMATCH");
});

test("validates shared origin normalization vectors", () => {
  const vectors = JSON.parse(readFileSync("../spec/test-vectors.json", "utf8")) as {
    origin_validation: {
      name: string;
      origin: string;
      top_level_origin: string;
      allow_dev_localhost: boolean;
      expected_valid: boolean;
      expected_canonical: string | null;
      expected_idn_warning: boolean;
    }[];
  };
  for (const vector of vectors.origin_validation) {
    const options = { allowDevLocalhost: vector.allow_dev_localhost };
    const origin = validateOriginString(vector.origin, options);
    const top = validateOriginString(vector.top_level_origin, options);
    const valid = origin.ok && top.ok && origin.origin === top.origin;
    assert.equal(valid, vector.expected_valid, vector.name);
    if (valid) {
      assert.equal(origin.origin, vector.expected_canonical, vector.name);
      assert.equal(origin.idnWarning, vector.expected_idn_warning, vector.name);
    }
  }
});
