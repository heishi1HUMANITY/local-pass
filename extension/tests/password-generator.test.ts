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

  // 128-word attempt exhaustion (every attempt is all '0', missing required uppercase)
  const allZeroCrypto = {
    getRandomValues(arr: Uint8Array): Uint8Array {
      arr.fill(0);
      return arr;
    },
  };
  Object.defineProperty(globalThis, "crypto", { value: allZeroCrypto, configurable: true });
  try {
    assert.throws(() => generatePassword(policy), /attempt budget exceeded/i);
  } finally {
    Object.defineProperty(globalThis, "crypto", { value: originalCrypto, configurable: true });
  }

  // Provider error (crypto.getRandomValues throws)
  const throwingCrypto = {
    getRandomValues(): Uint8Array {
      throw new Error("CSPRNG hardware fault");
    },
  };
  Object.defineProperty(globalThis, "crypto", { value: throwingCrypto, configurable: true });
  try {
    assert.throws(() => generatePassword(policy), /CSPRNG hardware fault/);
  } finally {
    Object.defineProperty(globalThis, "crypto", { value: originalCrypto, configurable: true });
  }
});

test("Issue #37 shared byte vectors (n=94) and exact 2^128 floor vectors", () => {
  const vectors: Array<[number, number | null]> = [
    [0, 0],
    [127, 33],
    [128, 34],
    [187, 93],
    [188, null],
    [255, null],
  ];
  for (const [byte, expected] of vectors) {
    assert.equal(mapByteToAlphabetIndex(byte, 94), expected);
  }

  // [16], (), 32 == 2^128
  const p16: PasswordPolicy = {
    length: 32,
    classes: {
      uppercase: { enabled: true, required: false },
      lowercase: { enabled: false, required: false },
      digits: { enabled: false, required: false },
      punctuation: { enabled: false, required: false },
    },
    excluded: [...PASSWORD_CLASS_CHARSETS.uppercase.slice(16)],
  };
  const r16 = validatePasswordPolicy(p16);
  assert.equal(r16.ok, true);
  if (r16.ok) {
    assert.equal(r16.spaceSize, 1n << 128n);
    assert.equal(r16.bitStrength, 128);
  }

  // [15, 1], (1,), 32 < 2^128
  const p15_1: PasswordPolicy = {
    length: 32,
    classes: {
      uppercase: { enabled: true, required: false },
      lowercase: { enabled: false, required: false },
      digits: { enabled: true, required: true },
      punctuation: { enabled: false, required: false },
    },
    excluded: [
      ...PASSWORD_CLASS_CHARSETS.uppercase.slice(15),
      ...PASSWORD_CLASS_CHARSETS.digits.slice(1),
    ],
  };
  const r15_1 = validatePasswordPolicy(p15_1);
  assert.equal(r15_1.ok, false);
  if (!r15_1.ok) {
    assert.equal(r15_1.errorCode, "INSUFFICIENT_STRENGTH");
    assert.equal(r15_1.bitStrength, 127);
  }

  // [26, 0, 10, 0], (), 32 == 36^32
  const p36: PasswordPolicy = {
    length: 32,
    classes: {
      uppercase: { enabled: true, required: false },
      lowercase: { enabled: false, required: false },
      digits: { enabled: true, required: false },
      punctuation: { enabled: false, required: false },
    },
    excluded: [],
  };
  assert.equal(countValidPasswords(p36), 36n ** 32n);

  // Default 4-required-class 157-bit policy
  const def = validatePasswordPolicy(createDefaultPasswordPolicy());
  assert.equal(def.ok, true);
  if (def.ok) {
    assert.equal(def.requiredClasses.length, 4);
    assert.equal(def.bitStrength, 157);
  }

  // Impossible minSatisfyingLength === null (1 char alphabet)
  assert.equal(
    minSatisfyingLength({
      classes: {
        uppercase: { enabled: false, required: false },
        lowercase: { enabled: false, required: false },
        digits: { enabled: true, required: true },
        punctuation: { enabled: false, required: false },
      },
      excluded: [...PASSWORD_CLASS_CHARSETS.digits.slice(1)],
    }),
    null
  );

  // Valid 16 and 128 length bounds
  assert.equal(validatePasswordPolicy({ ...createDefaultPasswordPolicy(), length: 16 }).ok, false); // 94^16 < 2^128 (104 bits)
  assert.equal(validatePasswordPolicy({ ...createDefaultPasswordPolicy(), length: 20 }).ok, true);
  assert.equal(validatePasswordPolicy({ ...createDefaultPasswordPolicy(), length: 128 }).ok, true);
});
