import { getWasmBindings } from "./wasm-runtime.js";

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

export const CANONICAL_ASCII_94: readonly string[] = Object.freeze(
  Array.from({ length: 94 }, (_, i) => String.fromCharCode(0x21 + i))
);

export const PASSWORD_CLASS_CHARSETS: Readonly<Record<PasswordClassId, readonly string[]>> = Object.freeze({
  uppercase: Object.freeze(CANONICAL_ASCII_94.filter((c) => c >= "A" && c <= "Z")),
  lowercase: Object.freeze(CANONICAL_ASCII_94.filter((c) => c >= "a" && c <= "z")),
  digits: Object.freeze(CANONICAL_ASCII_94.filter((c) => c >= "0" && c <= "9")),
  punctuation: Object.freeze(
    CANONICAL_ASCII_94.filter(
      (c) => !((c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || (c >= "0" && c <= "9"))
    )
  ),
});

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

interface WasmPolicyValidationDto {
  ok: boolean;
  policy?: PasswordPolicy;
  errorCode?: PolicyErrorCode;
  error?: string;
  alphabet: string[];
  requiredClasses: PasswordClassId[];
  classSizes?: Record<PasswordClassId, number>;
  spaceSizeDecimal: string;
  bitStrength: number;
  minLengthFor128Bits: number | null;
}

function hasLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(++i);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function safeJsonStringify(value: unknown): string | null {
  try {
    let foundLone = false;
    const raw = JSON.stringify(value, (_key, v) => {
      if (typeof v === "string" && hasLoneSurrogate(v)) {
        foundLone = true;
      }
      return v;
    });
    return foundLone || typeof raw !== "string" ? null : raw;
  } catch {
    return null;
  }
}

export function createDefaultPasswordPolicy(): PasswordPolicy {
  return JSON.parse(getWasmBindings().default_password_policy_json()) as PasswordPolicy;
}

export function buildSanitizedPolicy(input: {
  length: number;
  classes: PasswordPolicyClasses;
  excludedInput: string | readonly string[];
}): PasswordPolicy {
  const payload = safeJsonStringify(input);
  if (!payload) {
    return createDefaultPasswordPolicy();
  }
  return JSON.parse(getWasmBindings().build_sanitized_policy_json(payload)) as PasswordPolicy;
}

export function countValidPasswords(policy: PasswordPolicy): bigint {
  const payload = safeJsonStringify(policy);
  if (!payload) return 0n;
  return BigInt(getWasmBindings().count_valid_passwords_decimal_json(payload));
}

export function floorBitStrength(n: bigint): number {
  if (n <= 0n) return 0;
  return n.toString(2).length - 1;
}

export function minSatisfyingLength(policyBase: PasswordPolicyBase): number | null {
  const payload = safeJsonStringify(policyBase);
  if (!payload) return null;
  const res = getWasmBindings().min_satisfying_length_json(payload);
  return typeof res === "number" ? res : null;
}

export function validatePasswordPolicy(policy: unknown): PasswordPolicyValidationResult {
  const payload = policy === undefined ? "null" : safeJsonStringify(policy);
  if (!payload) {
    return {
      ok: false,
      errorCode: "MALFORMED_POLICY",
      error: "Password policy must be an object.",
      alphabet: [],
      requiredClasses: [],
      spaceSize: 0n,
      bitStrength: 0,
      minLengthFor128Bits: null,
    };
  }
  const dto = JSON.parse(
    getWasmBindings().validate_password_policy_json(payload)
  ) as WasmPolicyValidationDto;
  const spaceSize = BigInt(dto.spaceSizeDecimal || "0");
  if (dto.ok && dto.policy && dto.classSizes) {
    return {
      ok: true,
      policy: dto.policy,
      alphabet: dto.alphabet,
      requiredClasses: dto.requiredClasses,
      classSizes: dto.classSizes,
      spaceSize,
      bitStrength: dto.bitStrength,
      minLengthFor128Bits: dto.minLengthFor128Bits,
    };
  }
  return {
    ok: false,
    errorCode: dto.errorCode ?? "MALFORMED_POLICY",
    error: dto.error ?? "Invalid password policy.",
    alphabet: dto.alphabet ?? [],
    requiredClasses: dto.requiredClasses ?? [],
    spaceSize,
    bitStrength: dto.bitStrength ?? 0,
    minLengthFor128Bits: dto.minLengthFor128Bits ?? null,
  };
}

export function mapByteToAlphabetIndex(byte: number, alphabetSize: number): number | null {
  if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
    throw new RangeError("Byte must be an integer in 0..255.");
  }
  if (!Number.isInteger(alphabetSize) || alphabetSize < 1 || alphabetSize > 256) {
    throw new RangeError("Alphabet size must be an integer in 1..256.");
  }
  const res = getWasmBindings().map_byte_to_alphabet_index(byte, alphabetSize);
  return typeof res === "number" ? res : null;
}

export interface GeneratePasswordOptions {
  deadlineMs?: number;
  isCancelled?: () => boolean;
}

export function generatePassword(
  policy: PasswordPolicy,
  options: GeneratePasswordOptions = {}
): string {
  const checkAbort = () => {
    if (options.isCancelled?.()) {
      throw new Error("Password generation cancelled.");
    }
    if (options.deadlineMs !== undefined && Date.now() >= options.deadlineMs) {
      throw new Error("Password generation deadline exceeded.");
    }
  };

  checkAbort();
  const payload = safeJsonStringify(policy);
  if (!payload) {
    throw new Error("Invalid password policy.");
  }
  const generated = getWasmBindings().generate_password_wasm(payload);
  checkAbort();
  return generated;
}
