export const PASSWORD_CLASS_IDS = [
  "uppercase",
  "lowercase",
  "digits",
  "punctuation",
] as const;

export type PasswordClassId = (typeof PASSWORD_CLASS_IDS)[number];

export interface PasswordClassPolicy {
  enabled: boolean;
  required: boolean;
}

export type PasswordPolicyClasses = Record<PasswordClassId, PasswordClassPolicy>;

export interface PasswordPolicy {
  length: number;
  classes: PasswordPolicyClasses;
  excluded: string[];
}

export interface PasswordPolicyBase {
  classes: PasswordPolicyClasses;
  excluded: string[];
}

export const MIN_PASSWORD_LENGTH = 16;
export const MAX_PASSWORD_LENGTH = 128;
export const DEFAULT_PASSWORD_LENGTH = 24;
export const MIN_PASSWORD_STRENGTH_BITS = 128;
export const MIN_PASSWORD_SPACE = 1n << BigInt(MIN_PASSWORD_STRENGTH_BITS);
export const MAX_BYTE_DRAWS_PER_POSITION = 128;
export const MAX_WORD_ATTEMPTS = 128;

const UPPERCASE_CHARS: string[] = [];
const LOWERCASE_CHARS: string[] = [];
const DIGIT_CHARS: string[] = [];
const PUNCTUATION_CHARS: string[] = [];
const CANONICAL_ASCII_CHARS: string[] = [];

for (let code = 0x21; code <= 0x7e; code++) {
  const ch = String.fromCharCode(code);
  CANONICAL_ASCII_CHARS.push(ch);
  if (code >= 0x41 && code <= 0x5a) {
    UPPERCASE_CHARS.push(ch);
  } else if (code >= 0x61 && code <= 0x7a) {
    LOWERCASE_CHARS.push(ch);
  } else if (code >= 0x30 && code <= 0x39) {
    DIGIT_CHARS.push(ch);
  } else {
    // 0x21..0x2F, 0x3A..0x40, 0x5B..0x60, 0x7B..0x7E
    PUNCTUATION_CHARS.push(ch);
  }
}

export const CANONICAL_ASCII_94: readonly string[] = Object.freeze(CANONICAL_ASCII_CHARS);

export const PASSWORD_CLASS_CHARSETS: Readonly<Record<PasswordClassId, readonly string[]>> = Object.freeze({
  uppercase: Object.freeze(UPPERCASE_CHARS),
  lowercase: Object.freeze(LOWERCASE_CHARS),
  digits: Object.freeze(DIGIT_CHARS),
  punctuation: Object.freeze(PUNCTUATION_CHARS),
});

export function createDefaultPasswordPolicy(): PasswordPolicy {
  return {
    length: DEFAULT_PASSWORD_LENGTH,
    classes: {
      uppercase: { enabled: true, required: true },
      lowercase: { enabled: true, required: true },
      digits: { enabled: true, required: true },
      punctuation: { enabled: true, required: false },
    },
    excluded: [],
  };
}

export function isVisibleAsciiChar(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== 1) return false;
  const code = value.charCodeAt(0);
  return code >= 0x21 && code <= 0x7e;
}

export function classifyAsciiChar(ch: string): PasswordClassId | null {
  if (ch.length !== 1) return null;
  const code = ch.charCodeAt(0);
  if (code >= 0x41 && code <= 0x5a) return "uppercase";
  if (code >= 0x61 && code <= 0x7a) return "lowercase";
  if (code >= 0x30 && code <= 0x39) return "digits";
  if (code >= 0x21 && code <= 0x7e) return "punctuation";
  return null;
}

/**
 * Normalizes UI inputs into a deduplicated PasswordPolicy with only visible ASCII exclusions.
 */
export function buildSanitizedPolicy(input: {
  length: number;
  classes: PasswordPolicyClasses;
  excludedInput: string | readonly string[];
}): PasswordPolicy {
  const seen = new Set<string>();
  const rawList = typeof input.excludedInput === "string"
    ? Array.from(input.excludedInput)
    : input.excludedInput;
  for (const ch of rawList) {
    if (isVisibleAsciiChar(ch)) {
      seen.add(ch);
    }
  }
  const excluded = CANONICAL_ASCII_94.filter((ch) => seen.has(ch));
  return {
    length: input.length,
    classes: {
      uppercase: { enabled: Boolean(input.classes.uppercase?.enabled), required: Boolean(input.classes.uppercase?.required) },
      lowercase: { enabled: Boolean(input.classes.lowercase?.enabled), required: Boolean(input.classes.lowercase?.required) },
      digits: { enabled: Boolean(input.classes.digits?.enabled), required: Boolean(input.classes.digits?.required) },
      punctuation: { enabled: Boolean(input.classes.punctuation?.enabled), required: Boolean(input.classes.punctuation?.required) },
    },
    excluded,
  };
}

export type PolicyErrorCode =
  | "MALFORMED_POLICY"
  | "INVALID_LENGTH"
  | "INVALID_EXCLUSION"
  | "DUPLICATE_EXCLUSION"
  | "DISABLED_REQUIRED_CLASS"
  | "EMPTY_CLASS"
  | "EMPTY_ALPHABET"
  | "INSUFFICIENT_STRENGTH";

export interface ValidatedPasswordPolicy {
  ok: true;
  policy: PasswordPolicy;
  alphabet: readonly string[];
  requiredClasses: readonly PasswordClassId[];
  classSizes: Readonly<Record<PasswordClassId, number>>;
  spaceSize: bigint;
  bitStrength: number;
  minLengthFor128Bits: number | null;
}

export interface InvalidPasswordPolicy {
  ok: false;
  errorCode: PolicyErrorCode;
  error: string;
  alphabet: readonly string[];
  requiredClasses: readonly PasswordClassId[];
  spaceSize: bigint;
  bitStrength: number;
  minLengthFor128Bits: number | null;
}

export type PasswordPolicyValidationResult = ValidatedPasswordPolicy | InvalidPasswordPolicy;

function computeAllowedSet(
  classes: PasswordPolicyClasses,
  excludedSet: ReadonlySet<string>
): {
  alphabet: string[];
  requiredClasses: PasswordClassId[];
  classSizes: Record<PasswordClassId, number>;
} {
  const classSizes: Record<PasswordClassId, number> = {
    uppercase: 0,
    lowercase: 0,
    digits: 0,
    punctuation: 0,
  };
  const requiredClasses: PasswordClassId[] = [];
  const enabledClasses = new Set<PasswordClassId>();

  for (const id of PASSWORD_CLASS_IDS) {
    if (classes[id].enabled) {
      enabledClasses.add(id);
    }
    if (classes[id].required) {
      requiredClasses.push(id);
    }
  }

  const alphabet: string[] = [];
  for (const ch of CANONICAL_ASCII_94) {
    if (excludedSet.has(ch)) continue;
    const cls = classifyAsciiChar(ch);
    if (cls && enabledClasses.has(cls)) {
      alphabet.push(ch);
      classSizes[cls]++;
    }
  }

  return { alphabet, requiredClasses, classSizes };
}

function countFromCounts(
  length: number,
  alphabetSize: number,
  requiredSizes: readonly number[]
): bigint {
  if (length <= 0 || alphabetSize <= 0) return 0n;
  const k = requiredSizes.length;
  if (length < k) return 0n;
  const exp = BigInt(length);
  let total = 0n;
  const subsets = 1 << k;
  for (let mask = 0; mask < subsets; mask++) {
    let omitted = 0;
    let popcount = 0;
    for (let i = 0; i < k; i++) {
      if ((mask & (1 << i)) !== 0) {
        omitted += requiredSizes[i]!;
        popcount++;
      }
    }
    const remaining = alphabetSize - omitted;
    const term = remaining <= 0 ? 0n : BigInt(remaining) ** exp;
    if (popcount % 2 === 0) {
      total += term;
    } else {
      total -= term;
    }
  }
  return total < 0n ? 0n : total;
}

/**
 * Exact BigInt inclusion-exclusion count of valid passwords of `policy.length`
 * over the enabled non-excluded alphabet satisfying all required classes.
 */
export function countValidPasswords(policy: PasswordPolicy): bigint {
  if (!Number.isInteger(policy.length) || policy.length < 1) return 0n;
  const excludedSet = new Set(policy.excluded);
  const { alphabet, requiredClasses, classSizes } = computeAllowedSet(policy.classes, excludedSet);
  const requiredSizes = requiredClasses.map((id) => classSizes[id]);
  return countFromCounts(policy.length, alphabet.length, requiredSizes);
}

/**
 * Whole-bit floor of log2(n): floor(log2(n)) for n >= 1n, else 0.
 */
export function floorBitStrength(n: bigint): number {
  if (n <= 0n) return 0;
  return n.toString(2).length - 1;
}

/**
 * Smallest length in [16, 128] that reaches at least 2^128 valid passwords, or null if impossible.
 */
export function minSatisfyingLength(policyBase: PasswordPolicyBase): number | null {
  for (const id of PASSWORD_CLASS_IDS) {
    const cls = policyBase.classes[id];
    if (!cls.enabled && cls.required) return null;
  }
  const excludedSet = new Set(policyBase.excluded);
  const { alphabet, requiredClasses, classSizes } = computeAllowedSet(policyBase.classes, excludedSet);
  if (alphabet.length === 0) return null;
  for (const id of PASSWORD_CLASS_IDS) {
    if (policyBase.classes[id].enabled && classSizes[id] === 0) return null;
  }
  const requiredSizes = requiredClasses.map((id) => classSizes[id]);
  for (let len = MIN_PASSWORD_LENGTH; len <= MAX_PASSWORD_LENGTH; len++) {
    if (countFromCounts(len, alphabet.length, requiredSizes) >= MIN_PASSWORD_SPACE) {
      return len;
    }
  }
  return null;
}

function invalidPolicy(
  errorCode: PolicyErrorCode,
  error: string,
  extra?: Partial<Pick<InvalidPasswordPolicy, "alphabet" | "requiredClasses" | "spaceSize" | "bitStrength" | "minLengthFor128Bits">>
): InvalidPasswordPolicy {
  return {
    ok: false,
    errorCode,
    error,
    alphabet: extra?.alphabet ?? [],
    requiredClasses: extra?.requiredClasses ?? [],
    spaceSize: extra?.spaceSize ?? 0n,
    bitStrength: extra?.bitStrength ?? 0,
    minLengthFor128Bits: extra?.minLengthFor128Bits ?? null,
  };
}

export function validatePasswordPolicy(policy: unknown): PasswordPolicyValidationResult {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) {
    return invalidPolicy("MALFORMED_POLICY", "Password policy must be an object.");
  }
  const candidate = policy as Record<string, unknown>;
  const keys = Object.keys(candidate);
  if (keys.length > 3 || keys.some((k) => k !== "length" && k !== "classes" && k !== "excluded")) {
    return invalidPolicy("MALFORMED_POLICY", "Password policy contains unexpected fields.");
  }

  const length = candidate.length;
  if (typeof length !== "number" || !Number.isInteger(length) || length < MIN_PASSWORD_LENGTH || length > MAX_PASSWORD_LENGTH) {
    return invalidPolicy(
      "INVALID_LENGTH",
      `Password length must be an integer between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH}.`
    );
  }

  const rawClasses = candidate.classes;
  if (!rawClasses || typeof rawClasses !== "object" || Array.isArray(rawClasses)) {
    return invalidPolicy("MALFORMED_POLICY", "Password classes must be an object.");
  }
  const classRecord = rawClasses as Record<string, unknown>;
  const classKeys = Object.keys(classRecord);
  if (classKeys.length !== PASSWORD_CLASS_IDS.length || classKeys.some((k) => !PASSWORD_CLASS_IDS.includes(k as PasswordClassId))) {
    return invalidPolicy("MALFORMED_POLICY", "Password classes must specify uppercase, lowercase, digits, and punctuation.");
  }

  const normalizedClasses = {} as PasswordPolicyClasses;
  for (const id of PASSWORD_CLASS_IDS) {
    const entry = classRecord[id];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      return invalidPolicy("MALFORMED_POLICY", `Invalid policy configuration for ${id}.`);
    }
    const entryRec = entry as Record<string, unknown>;
    const entryKeys = Object.keys(entryRec);
    if (entryKeys.length > 2 || entryKeys.some((k) => k !== "enabled" && k !== "required") ||
        typeof entryRec.enabled !== "boolean" || typeof entryRec.required !== "boolean") {
      return invalidPolicy("MALFORMED_POLICY", `Class ${id} must have boolean enabled and required flags.`);
    }
    if (!entryRec.enabled && entryRec.required) {
      return invalidPolicy("DISABLED_REQUIRED_CLASS", `Required class "${id}" cannot be disabled.`);
    }
    normalizedClasses[id] = { enabled: entryRec.enabled, required: entryRec.required };
  }

  const rawExcluded = candidate.excluded;
  if (!Array.isArray(rawExcluded) || rawExcluded.length > CANONICAL_ASCII_94.length) {
    return invalidPolicy("INVALID_EXCLUSION", "Excluded characters must be an array of at most 94 visible ASCII characters.");
  }
  const excludedSet = new Set<string>();
  for (const item of rawExcluded) {
    if (!isVisibleAsciiChar(item)) {
      return invalidPolicy("INVALID_EXCLUSION", "Excluded characters must be single visible non-space ASCII characters (0x21-0x7E).");
    }
    if (excludedSet.has(item)) {
      return invalidPolicy("DUPLICATE_EXCLUSION", `Duplicate excluded character "${item}".`);
    }
    excludedSet.add(item);
  }
  const canonicalExcluded = CANONICAL_ASCII_94.filter((ch) => excludedSet.has(ch));

  const { alphabet, requiredClasses, classSizes } = computeAllowedSet(normalizedClasses, excludedSet);
  for (const id of PASSWORD_CLASS_IDS) {
    if (normalizedClasses[id].enabled && classSizes[id] === 0) {
      return invalidPolicy(
        "EMPTY_CLASS",
        `Enabled class "${id}" has no characters left after exclusions.`,
        { alphabet, requiredClasses }
      );
    }
  }

  if (alphabet.length === 0) {
    return invalidPolicy("EMPTY_ALPHABET", "At least one character class must be enabled.", { alphabet, requiredClasses });
  }

  const requiredSizes = requiredClasses.map((id) => classSizes[id]);
  const spaceSize = countFromCounts(length, alphabet.length, requiredSizes);
  const bitStrength = floorBitStrength(spaceSize);
  const minLen = minSatisfyingLength({ classes: normalizedClasses, excluded: canonicalExcluded });

  if (spaceSize < MIN_PASSWORD_SPACE) {
    const hint = minLen !== null
      ? ` Increase length to at least ${minLen} (or enable more characters).`
      : " Enable more characters because 128-bit strength cannot be reached within 128 characters.";
    return invalidPolicy(
      "INSUFFICIENT_STRENGTH",
      `Policy strength is ${bitStrength} bits (requires at least ${MIN_PASSWORD_STRENGTH_BITS} bits).${hint}`,
      { alphabet, requiredClasses, spaceSize, bitStrength, minLengthFor128Bits: minLen }
    );
  }

  return {
    ok: true,
    policy: {
      length,
      classes: normalizedClasses,
      excluded: canonicalExcluded,
    },
    alphabet,
    requiredClasses,
    classSizes,
    spaceSize,
    bitStrength,
    minLengthFor128Bits: minLen,
  };
}

/**
 * Pure unbiased rejection-sampling byte-to-index mapper.
 * Returns null when `byte` falls in the biased tail `>= 256 - (256 % alphabetSize)`.
 */
export function mapByteToAlphabetIndex(byte: number, alphabetSize: number): number | null {
  if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
    throw new RangeError("Byte must be an integer in 0..255.");
  }
  if (!Number.isInteger(alphabetSize) || alphabetSize < 1 || alphabetSize > 256) {
    throw new RangeError("Alphabet size must be an integer in 1..256.");
  }
  const limit = 256 - (256 % alphabetSize);
  return byte < limit ? byte % alphabetSize : null;
}

export interface GeneratePasswordOptions {
  deadlineMs?: number;
  isCancelled?: () => boolean;
}

/**
 * Generates a password using unbiased rejection sampling over `crypto.getRandomValues`.
 * Builds the full word before checking required classes; never patches characters.
 */
export function generatePassword(
  policy: PasswordPolicy,
  options: GeneratePasswordOptions = {}
): string {
  const validated = validatePasswordPolicy(policy);
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
    throw new Error("Cryptographic random source unavailable.");
  }

  const checkAbort = () => {
    if (options.isCancelled?.()) {
      throw new Error("Password generation cancelled.");
    }
    if (options.deadlineMs !== undefined && Date.now() >= options.deadlineMs) {
      throw new Error("Password generation deadline exceeded.");
    }
  };

  checkAbort();

  const { alphabet, requiredClasses } = validated;
  const alphabetSize = alphabet.length;
  const length = validated.policy.length;
  const requiredSet = new Set<PasswordClassId>(requiredClasses);

  // Temp buffers zeroized in finally.
  const randomPool = new Uint8Array(Math.max(length * 2, 64));
  const wordCodes = new Uint8Array(length);
  let poolIndex = randomPool.length;

  const nextRandomByte = (): number => {
    if (poolIndex >= randomPool.length) {
      cryptoObj.getRandomValues(randomPool);
      poolIndex = 0;
    }
    const byte = randomPool[poolIndex]!;
    randomPool[poolIndex] = 0;
    poolIndex++;
    return byte;
  };

  try {
    for (let attempt = 0; attempt < MAX_WORD_ATTEMPTS; attempt++) {
      checkAbort();
      const seenClasses = new Set<PasswordClassId>();

      for (let pos = 0; pos < length; pos++) {
        let mapped: number | null = null;
        for (let draw = 0; draw < MAX_BYTE_DRAWS_PER_POSITION; draw++) {
          checkAbort();
          const byte = nextRandomByte();
          mapped = mapByteToAlphabetIndex(byte, alphabetSize);
          if (mapped !== null) break;
        }
        if (mapped === null) {
          throw new Error("Random rejection-sampling budget exceeded.");
        }
        const ch = alphabet[mapped]!;
        wordCodes[pos] = ch.charCodeAt(0);
        const cls = classifyAsciiChar(ch);
        if (cls && requiredSet.has(cls)) {
          seenClasses.add(cls);
        }
      }

      if (seenClasses.size === requiredSet.size) {
        return String.fromCharCode(...wordCodes);
      }

      wordCodes.fill(0);
    }

    throw new Error("Password generation attempt budget exceeded.");
  } finally {
    randomPool.fill(0);
    wordCodes.fill(0);
  }
}
