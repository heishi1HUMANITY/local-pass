const FORBIDDEN_KEY_NORMALIZED = new Set([
  "password",
  "secret",
  "totpseed",
  "totpcode",
  "pairingtoken",
  "recoverykey",
  "vaultdata",
  "dek",
  "privatekey",
  "ciphertext",
  "plaintext",
  "token",
  "passphrase",
]);

const FORBIDDEN_KEY_TOKENS = [
  "password",
  "secret",
  "totpseed",
  "totpcode",
  "pairingtoken",
  "recoverykey",
  "vaultdata",
  "privatekey",
  "ciphertext",
  "plaintext",
  "passphrase",
];

const SYNTHETIC_HOST_SUFFIXES = [
  ".example",
  ".example.com",
  ".example.org",
  ".example.net",
  ".test",
  ".invalid",
  ".local",
];

const SYNTHETIC_EXACT_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

const LPBK_KEY_RE = /\bLPBK[-_A-Za-z0-9]{8,}\b/i;
const GROUPED_KEY_RE = /\b[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3,}\b/;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*\b/i;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/;
const PEM_RE = /-----BEGIN\s+[A-Z0-9 ]+-----/;
const BASE64_PADDED_RE = /(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{18,}={1,2}(?:$|[^A-Za-z0-9+/=])/;
const BASE64_SLASH_PLUS_RE = /^(?=.*[+/])[A-Za-z0-9+/]{24,}={0,2}$/;
const HEX_BLOB_RE = /^(?:0x)?[0-9a-fA-F]{32,}$/;
const URL_RE = /\bhttps?:\/\/([^\s/:?#]+)(?::\d+)?(?:[/?#][^\s]*)?/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;

function normalizeKey(key) {
  return key.replace(/[-_]/g, "").toLowerCase();
}

function isSyntheticHost(host) {
  const lower = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (SYNTHETIC_EXACT_HOSTS.has(lower)) return true;
  if (lower === "example" || lower === "test" || lower === "invalid") return true;
  return SYNTHETIC_HOST_SUFFIXES.some((suffix) => lower.endsWith(suffix));
}

function checkKey(key, loc, violations) {
  const norm = normalizeKey(key);
  if (FORBIDDEN_KEY_NORMALIZED.has(norm)) {
    violations.push({
      path: loc,
      rule: "FORBIDDEN_KEY",
      message: `Forbidden secret-bearing key "${key}".`,
    });
    return;
  }
  for (const tok of FORBIDDEN_KEY_TOKENS) {
    if (norm.includes(tok)) {
      violations.push({
        path: loc,
        rule: "FORBIDDEN_KEY",
        message: `Forbidden secret-bearing key "${key}" (matches "${tok}").`,
      });
      return;
    }
  }
}

function checkStringValue(value, loc, violations) {
  if (LPBK_KEY_RE.test(value) || GROUPED_KEY_RE.test(value)) {
    violations.push({
      path: loc,
      rule: "SECRET_PATTERN_RECOVERY_KEY",
      message: "Value resembles an LPBK or grouped recovery key.",
    });
  }
  if (BEARER_RE.test(value)) {
    violations.push({
      path: loc,
      rule: "SECRET_PATTERN_BEARER",
      message: "Value resembles a raw Bearer token.",
    });
  }
  if (JWT_RE.test(value)) {
    violations.push({
      path: loc,
      rule: "SECRET_PATTERN_JWT",
      message: "Value resembles a JWT token.",
    });
  }
  if (PEM_RE.test(value)) {
    violations.push({
      path: loc,
      rule: "SECRET_PATTERN_PEM",
      message: "Value contains a PEM key/certificate header.",
    });
  }
  if (
    BASE64_PADDED_RE.test(value) ||
    BASE64_SLASH_PLUS_RE.test(value.trim()) ||
    HEX_BLOB_RE.test(value.trim())
  ) {
    violations.push({
      path: loc,
      rule: "SECRET_PATTERN_BLOB",
      message: "Value resembles a raw base64 or hex cryptographic blob.",
    });
  }

  URL_RE.lastIndex = 0;
  let urlMatch;
  while ((urlMatch = URL_RE.exec(value)) !== null) {
    const host = urlMatch[1];
    if (!isSyntheticHost(host)) {
      violations.push({
        path: loc,
        rule: "NON_SYNTHETIC_URL",
        message: `Real non-synthetic URL host "${host}" is forbidden; use .example or .invalid.`,
      });
    }
  }

  EMAIL_RE.lastIndex = 0;
  let emailMatch;
  while ((emailMatch = EMAIL_RE.exec(value)) !== null) {
    const domain = emailMatch[1];
    if (!isSyntheticHost(domain)) {
      violations.push({
        path: loc,
        rule: "NON_SYNTHETIC_EMAIL",
        message: `Real non-synthetic email domain "${domain}" is forbidden; use @*.example or @*.invalid.`,
      });
    }
  }
}

function walk(node, loc, violations) {
  if (node === null || node === undefined) return;
  if (typeof node === "string") {
    checkStringValue(node, loc, violations);
    return;
  }
  if (Array.isArray(node)) {
    node.forEach((item, idx) => walk(item, `${loc}[${idx}]`, violations));
    return;
  }
  if (typeof node === "object") {
    for (const [key, val] of Object.entries(node)) {
      const childLoc = `${loc}.${key}`;
      checkKey(key, childLoc, violations);
      walk(val, childLoc, violations);
    }
  }
}

/**
 * Validate a trace or scenario object against strict secret-hygiene rules.
 * @param {unknown} data
 * @returns {{ ok: boolean, violations: Array<{ path: string, rule: string, message: string }> }}
 */
export function validateHygiene(data) {
  const violations = [];
  walk(data, "$", violations);
  return { ok: violations.length === 0, violations };
}
