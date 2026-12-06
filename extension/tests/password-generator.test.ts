import assert from "node:assert/strict";
import test from "node:test";
import {
  CANONICAL_ASCII_94,
  MIN_PASSWORD_SPACE,
  PASSWORD_CLASS_CHARSETS,
  buildSanitizedPolicy,
  countValidPasswords,
  createDefaultPasswordPolicy,
  floorBitStrength,
  generatePassword,
  mapByteToAlphabetIndex,
  minSatisfyingLength,
  validatePasswordPolicy,
  type PasswordPolicy,
} from "../src/shared/password-generator.js";

test("canonical 94 visible ASCII chars are ascending and partitioned into 4 disjoint classes", () => {
  assert.equal(CANONICAL_ASCII_94.length, 94);
  for (let i = 0; i < CANONICAL_ASCII_94.length; i++) {
    assert.equal(CANONICAL_ASCII_94[i]!.charCodeAt(0), 0x21 + i);
  }
  assert.equal(PASSWORD_CLASS_CHARSETS.uppercase.length, 26);
  assert.equal(PASSWORD_CLASS_CHARSETS.lowercase.length, 26);
  assert.equal(PASSWORD_CLASS_CHARSETS.digits.length, 10);
  assert.equal(PASSWORD_CLASS_CHARSETS.punctuation.length, 32);

  const union = new Set([
    ...PASSWORD_CLASS_CHARSETS.uppercase,
    ...PASSWORD_CLASS_CHARSETS.lowercase,
    ...PASSWORD_CLASS_CHARSETS.digits,
    ...PASSWORD_CLASS_CHARSETS.punctuation,
  ]);
  assert.equal(union.size, 94);
  assert.deepEqual(
    [...union].sort((a, b) => a.charCodeAt(0) - b.charCodeAt(0)),
    [...CANONICAL_ASCII_94]
  );
});

test("countValidPasswords computes exact BigInt inclusion-exclusion and R=empty is permitted", () => {
  const defaultPolicy = createDefaultPasswordPolicy();
  assert.equal(defaultPolicy.length, 24);
  const res = validatePasswordPolicy(defaultPolicy);
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.ok(res.spaceSize >= MIN_PASSWORD_SPACE);
    assert.ok(res.bitStrength >= 128);
  }

  // R = empty -> N = |A|^L
  const noReqPolicy: PasswordPolicy = {
    length: 20,
    classes: {
      uppercase: { enabled: true, required: false },
      lowercase: { enabled: true, required: false },
      digits: { enabled: true, required: false },
      punctuation: { enabled: false, required: false },
    },
    excluded: [],
  };
  const noReqCount = countValidPasswords(noReqPolicy);
  assert.equal(noReqCount, 62n ** 20n);
  const noReqVal = validatePasswordPolicy(noReqPolicy);
  assert.equal(noReqVal.ok, false);
  if (!noReqVal.ok) {
    assert.equal(noReqVal.errorCode, "INSUFFICIENT_STRENGTH");
    assert.equal(noReqVal.minLengthFor128Bits, 22); // 62^21 < 2^128 <= 62^22
  }
});

test("digits alone require length 39 for 128-bit strength", () => {
  const digits38: PasswordPolicy = {
    length: 38,
    classes: {
      uppercase: { enabled: false, required: false },
      lowercase: { enabled: false, required: false },
      digits: { enabled: true, required: true },
      punctuation: { enabled: false, required: false },
    },
    excluded: [],
  };
  const r38 = validatePasswordPolicy(digits38);
  assert.equal(r38.ok, false);
  if (!r38.ok) {
    assert.equal(r38.errorCode, "INSUFFICIENT_STRENGTH");
    assert.equal(r38.minLengthFor128Bits, 39);
    assert.match(r38.error, /39/);
  }

  const digits39: PasswordPolicy = { ...digits38, length: 39 };
  const r39 = validatePasswordPolicy(digits39);
  assert.equal(r39.ok, true);
  if (r39.ok) {
    assert.equal(r39.bitStrength, 129);
  }
  assert.equal(minSatisfyingLength({ classes: digits38.classes, excluded: [] }), 39);
  assert.equal(floorBitStrength(1n << 128n), 128);
  assert.equal(floorBitStrength((1n << 128n) - 1n), 127);
  assert.equal(floorBitStrength(0n), 0);
});

test("validatePasswordPolicy rejects malformed, duplicate exclusions, non-ASCII, disabled-required, empty class, and out-of-bounds length", () => {
  const base = createDefaultPasswordPolicy();

  assert.equal(validatePasswordPolicy(null).ok, false);
  assert.equal(validatePasswordPolicy({ ...base, extra: 1 }).ok, false);
  assert.equal(validatePasswordPolicy({ ...base, length: 15 }).ok, false);
  assert.equal(validatePasswordPolicy({ ...base, length: 129 }).ok, false);
  assert.equal(validatePasswordPolicy({ ...base, length: 24.5 }).ok, false);

  // Duplicate exclusions
  const dup = validatePasswordPolicy({ ...base, excluded: ["a", "a"] });
  assert.equal(dup.ok, false);
  if (!dup.ok) assert.equal(dup.errorCode, "DUPLICATE_EXCLUSION");

  // Non-ASCII / space exclusions
  for (const bad of [" ", "\n", "é", "ab", ""]) {
    const res = validatePasswordPolicy({ ...base, excluded: [bad] });
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.errorCode, "INVALID_EXCLUSION");
  }

  // Disabled-but-required
  const disReq = validatePasswordPolicy({
    ...base,
    classes: { ...base.classes, uppercase: { enabled: false, required: true } },
  });
  assert.equal(disReq.ok, false);
  if (!disReq.ok) assert.equal(disReq.errorCode, "DISABLED_REQUIRED_CLASS");

  // Enabled class with 0 chars left after exclusions
  const emptyDigits = validatePasswordPolicy({
    ...base,
    excluded: [...PASSWORD_CLASS_CHARSETS.digits],
  });
  assert.equal(emptyDigits.ok, false);
  if (!emptyDigits.ok) assert.equal(emptyDigits.errorCode, "EMPTY_CLASS");

  // Empty alphabet
  const emptyAlpha = validatePasswordPolicy({
    length: 24,
    classes: {
      uppercase: { enabled: false, required: false },
      lowercase: { enabled: false, required: false },
      digits: { enabled: false, required: false },
      punctuation: { enabled: false, required: false },
    },
    excluded: [],
  });
  assert.equal(emptyAlpha.ok, false);
  if (!emptyAlpha.ok) assert.equal(emptyAlpha.errorCode, "EMPTY_ALPHABET");
});

test("buildSanitizedPolicy deduplicates and filters non-ASCII/whitespace exclusions", () => {
  const sanitized = buildSanitizedPolicy({
    length: 24,
    classes: createDefaultPasswordPolicy().classes,
    excludedInput: "O0 O0 l1 é \t",
  });
  assert.deepEqual(sanitized.excluded, ["0", "1", "O", "l"]);
  assert.equal(validatePasswordPolicy(sanitized).ok, true);
});

test("mapByteToAlphabetIndex is strictly unbiased across 0..255", () => {
  for (const n of [10, 26, 52, 62, 94]) {
    const limit = 256 - (256 % n);
    const counts = new Array<number>(n).fill(0);
    for (let b = 0; b < 256; b++) {
      const idx = mapByteToAlphabetIndex(b, n);
      if (b < limit) {
        assert.notEqual(idx, null);
        counts[idx!]!++;
      } else {
        assert.equal(idx, null);
      }
    }
    const expectedPerBucket = limit / n;
    for (const c of counts) {
      assert.equal(c, expectedPerBucket);
    }
  }
});

test("generatePassword retries full word on missing required class without patching and enforces budgets/cancel/deadline", () => {
  const policy: PasswordPolicy = {
    length: 39,
    classes: {
      uppercase: { enabled: true, required: true },
      lowercase: { enabled: false, required: false },
      digits: { enabled: true, required: true },
      punctuation: { enabled: false, required: false },
    },
    excluded: [],
  };
  // Deterministic check: attempt 1 all digits (missing required uppercase), attempt 2 mixed digits + uppercase
  const originalCrypto = globalThis.crypto;
  let bytePos = 0;
  const seqCrypto = {
    getRandomValues(arr: Uint8Array): Uint8Array {
      for (let i = 0; i < arr.length; i++) {
        if (bytePos < 39) {
          arr[i] = 0; // attempt 1: all '0'
        } else {
          arr[i] = bytePos % 2 === 0 ? 0 : 10; // attempt 2: alternating '0' and 'A'
        }
        bytePos++;
      }
      return arr;
    },
  };
  Object.defineProperty(globalThis, "crypto", { value: seqCrypto, configurable: true });
  try {
    const pw = generatePassword(policy);
    assert.equal(pw.length, 39);
    assert.ok(/[0-9]/.test(pw));
    assert.ok(/[A-Z]/.test(pw));
  } finally {
    Object.defineProperty(globalThis, "crypto", { value: originalCrypto, configurable: true });
  }

  // Rejection budget exhaustion (255 always rejected for n=36 since limit=252)
  const rejectCrypto = {
    getRandomValues(arr: Uint8Array): Uint8Array {
      arr.fill(255);
      return arr;
    },
  };
  Object.defineProperty(globalThis, "crypto", { value: rejectCrypto, configurable: true });
  try {
    assert.throws(() => generatePassword(policy), /budget exceeded/i);
  } finally {
    Object.defineProperty(globalThis, "crypto", { value: originalCrypto, configurable: true });
  }

  // Cancellation and deadline abort
  assert.throws(() => generatePassword(policy, { isCancelled: () => true }), /cancelled/i);
  assert.throws(() => generatePassword(policy, { deadlineMs: Date.now() - 1 }), /deadline/i);
});
