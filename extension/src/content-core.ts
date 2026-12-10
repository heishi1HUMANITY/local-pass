import {
  MAX_USE_TTL_MS,
  type InjectCredentialsAck,
  type InjectCredentialsMessage,
} from "./shared/protocol.js";

export interface InputSetterContext {
  EventCtor: typeof Event;
  valueSetter?: (this: HTMLInputElement, v: string) => void;
}

export function isInputVisible(input: HTMLInputElement): boolean {
  const view = input.ownerDocument?.defaultView;
  for (let node: HTMLElement | null = input; node; node = node.parentElement) {
    if (node.hidden) return false;
    const style = view?.getComputedStyle(node);
    if (style && (style.display === "none" || style.visibility === "hidden" ||
        style.visibility === "collapse" || Number(style.opacity || "1") === 0)) {
      return false;
    }
  }
  if (typeof input.getBoundingClientRect === "function") {
    const { width, height } = input.getBoundingClientRect();
    return width >= 20 && height >= 10;
  }
  return true;
}

function isFillableInput(el: HTMLInputElement): boolean {
  if (el.disabled || el.readOnly || !isInputVisible(el)) return false;
  const type = (el.getAttribute("type") ?? el.type ?? "text").toLowerCase();
  if (
    type === "hidden" ||
    type === "submit" ||
    type === "button" ||
    type === "reset" ||
    type === "checkbox" ||
    type === "radio" ||
    type === "file" ||
    type === "image"
  ) {
    return false;
  }
  return true;
}

function isUsernameCandidate(el: HTMLInputElement): boolean {
  if (!isFillableInput(el)) return false;
  const type = (el.getAttribute("type") ?? el.type ?? "text").toLowerCase();
  if (type === "password" || type === "search" ||
      el.getAttribute("role")?.toLowerCase() === "searchbox" ||
      el.closest?.('header, [role="search"]')) return false;
  const autocomplete = (el.getAttribute("autocomplete") ?? "").toLowerCase();
  if (
    autocomplete === "username" ||
    autocomplete === "email" ||
    type === "email" ||
    type === "text" ||
    type === "tel"
  ) {
    return true;
  }
  return false;
}

/**
 * Finds all password input fields in the document.
 */
export function findPasswordInputs(doc: Document): HTMLInputElement[] {
  const inputs = Array.from(doc.querySelectorAll("input"));
  return inputs.filter((el): el is HTMLInputElement => {
    const type = (el.getAttribute("type") ?? el.type ?? "").toLowerCase();
    return type === "password" && isFillableInput(el);
  });
}

/**
 * Finds the best username/email input associated with a given password input.
 */
export function findAssociatedUsernameInput(
  passwordInput: HTMLInputElement
): HTMLInputElement | null {
  if (passwordInput.form) {
    return findUsernameInScope(Array.from(passwordInput.form.elements ?? passwordInput.form.querySelectorAll("input"))
      .filter((element): element is HTMLInputElement => element.tagName?.toLowerCase() === "input" || !element.tagName), passwordInput);
  }
  let node = passwordInput.parentElement;
  for (let depth = 0; node && depth < 4; depth++, node = node.parentElement) {
    const semantic = node.matches('[role="dialog"], [role="form"], main, section, article');
    if (!semantic && node.tagName !== "DIV") continue;
    const inputs = Array.from(node.querySelectorAll("input")).filter((input) => input.form === null);
    const candidate = findUsernameInScope(inputs, passwordInput);
    if (candidate || semantic) return candidate;
  }
  return null;
}

function findUsernameInScope(
  allInputs: HTMLInputElement[],
  passwordInput: HTMLInputElement
): HTMLInputElement | null {
  const pwIdx = allInputs.indexOf(passwordInput);
  if (pwIdx < 0) return null;

  // Prefer inputs appearing before the password field inside the same scope.
  const preceding = allInputs.slice(0, pwIdx);
  for (let i = preceding.length - 1; i >= 0; i--) {
    const candidate = preceding[i];
    if (!candidate) continue;
    const ac = (candidate.getAttribute("autocomplete") ?? "").toLowerCase();
    if ((ac === "username" || ac === "email") && isUsernameCandidate(candidate)) {
      return candidate;
    }
  }

  for (let i = preceding.length - 1; i >= 0; i--) {
    const candidate = preceding[i];
    if (candidate && isUsernameCandidate(candidate)) {
      return candidate;
    }
  }

  return null;
}

function findOtpInput(doc: Document): HTMLInputElement | null {
  const inputs = Array.from(doc.querySelectorAll("input")).filter((input) =>
    isFillableInput(input) && ["text", "tel", "number", "password"].includes(input.type)
  );
  const autocomplete = inputs.filter((input) =>
    input.getAttribute("autocomplete")?.toLowerCase().split(/\s+/).includes("one-time-code")
  );
  if (autocomplete.length === 1) return autocomplete[0] ?? null;
  const focused = inputs.find((input) => input === doc.activeElement);
  if (focused && focused.type !== "password") return focused;
  if (autocomplete.length > 1) return null;
  const candidates = inputs.filter((input) =>
    ["name", "id", "placeholder"].some((attr) => /otp|code|2fa|token/i.test(input.getAttribute(attr) ?? ""))
  );
  return candidates.length === 1 ? candidates[0] ?? null : null;
}

/**
 * Sets an input value using HTMLInputElement.prototype.value native setter and
 * fires `input` + `change` events so React, Vue, and vanilla listeners sync properly.
 */
export function setNativeInputValue(
  input: HTMLInputElement,
  value: string,
  ctx?: InputSetterContext
): void {
  const win = input.ownerDocument?.defaultView;
  const EventCtor = ctx?.EventCtor ?? win?.Event ?? Event;
  let nativeSetter = ctx?.valueSetter;
  if (!nativeSetter) {
    const proto =
      win?.HTMLInputElement?.prototype ??
      (typeof HTMLInputElement !== "undefined"
        ? HTMLInputElement.prototype
        : undefined);
    nativeSetter = proto
      ? Object.getOwnPropertyDescriptor(proto, "value")?.set
      : undefined;
  }

  if (nativeSetter) {
    nativeSetter.call(input, value);
  } else {
    input.value = value;
  }

  input.dispatchEvent(new EventCtor("input", { bubbles: true, composed: true }));
  input.dispatchEvent(new EventCtor("change", { bubbles: true, composed: true }));
}

export interface InjectParams {
  doc: Document;
  currentOrigin: string;
  message: InjectCredentialsMessage;
  preferredPasswordInput?: HTMLInputElement | null;
  strictTargetBinding?: boolean;
  now?: () => number;
  ctx?: InputSetterContext;
}

/**
 * Validates origin + TTL and injects username/secret directly into DOM inputs.
 * Clears temporary string properties on the message immediately after injection.
 */
export function injectCredentialsIntoDom(
  params: InjectParams
): InjectCredentialsAck {
  const now = params.now ?? (() => Date.now());
  const { message } = params;

  try {
    if (
      !params.currentOrigin ||
      params.currentOrigin === "null" ||
      params.currentOrigin !== message.expectedOrigin
    ) {
      return {
        ok: false,
        filledFields: 0,
        error: "Frame origin mismatch during credential injection.",
      };
    }

    const currentTime = now();
    if (
      typeof message.maxUseTtlMs !== "number" ||
      !Number.isInteger(message.maxUseTtlMs) ||
      message.maxUseTtlMs < 1 ||
      message.maxUseTtlMs > MAX_USE_TTL_MS ||
      typeof message.issuedAtMs !== "number" ||
      !(
        Number.isFinite(message.issuedAtMs) &&
        Number.isFinite(currentTime) &&
        currentTime >= message.issuedAtMs &&
        currentTime - message.issuedAtMs <= message.maxUseTtlMs
      )
    ) {
      return {
        ok: false,
        filledFields: 0,
        error: "Credential TTL expired before DOM injection.",
      };
    }

    if (params.strictTargetBinding === true && params.preferredPasswordInput == null) {
      return {
        ok: false,
        filledFields: 0,
        error: "Bound password input is no longer active.",
      };
    }

    if (message.action === "totp") {
      const input = findOtpInput(params.doc);
      if (!input || !/^\d{6}$/.test(message.secret)) {
        return { ok: false, filledFields: 0, error: "No unambiguous OTP input or valid code." };
      }
      setNativeInputValue(input, message.secret, params.ctx);
      return { ok: true, filledFields: 1 };
    }

    const passwordInputs = findPasswordInputs(params.doc);
    let targetPassword: HTMLInputElement | null = null;
    if (params.preferredPasswordInput != null) {
      const bound = params.preferredPasswordInput;
      const activeEl = params.doc.activeElement;
      const focusedOtherPassword =
        activeEl != null &&
        activeEl !== bound &&
        passwordInputs.includes(activeEl as HTMLInputElement);
      if (
        bound.isConnected === false ||
        !passwordInputs.includes(bound) ||
        focusedOtherPassword
      ) {
        return {
          ok: false,
          filledFields: 0,
          error: "Bound password input changed or is no longer fillable.",
        };
      }
      targetPassword = bound;
    } else if (passwordInputs.length === 1) {
      targetPassword = passwordInputs[0] ?? null;
    } else if (passwordInputs.length > 1) {
      return {
        ok: false,
        filledFields: 0,
        error: "Multiple password inputs found; click LocalPass on the target field.",
      };
    }

    if (!targetPassword) {
      return {
        ok: false,
        filledFields: 0,
        error: "No fillable password input found on this page.",
      };
    }

    let filledFields = 0;

    if (message.username) {
      const usernameInput = findAssociatedUsernameInput(targetPassword);
      if (usernameInput) {
        setNativeInputValue(usernameInput, message.username, params.ctx);
        filledFields += 1;
      }
    }

    setNativeInputValue(targetPassword, message.secret, params.ctx);
    filledFields += 1;

    return { ok: true, filledFields };
  } finally {
    message.secret = "";
    message.username = "";
  }
}

export interface PendingContentFillState {
  readonly token: string;
  readonly input: HTMLInputElement;
  invalidated: boolean;
}

export function prepareInlineFillTarget(
  doc: Document,
  input: HTMLInputElement,
  focusInput: (target: HTMLInputElement) => void
): boolean {
  if (doc.activeElement !== input) {
    focusInput(input);
  }
  const passwordInputs = findPasswordInputs(doc);
  if (input.isConnected === false || !passwordInputs.includes(input)) {
    return false;
  }
  const activeEl = doc.activeElement;
  if (
    activeEl != null &&
    activeEl !== input &&
    passwordInputs.includes(activeEl as HTMLInputElement)
  ) {
    return false;
  }
  return true;
}

export function resolveContentInjectOptions(params: {
  requestToken?: string;
  pendingFill: PendingContentFillState | null;
  activePasswordInput: HTMLInputElement | null;
}): {
  preferredPasswordInput: HTMLInputElement | null;
  strictTargetBinding: boolean;
  clearPendingFill: boolean;
} {
  if (typeof params.requestToken === "string") {
    const matched =
      params.pendingFill !== null &&
      params.pendingFill.token === params.requestToken &&
      !params.pendingFill.invalidated;
    return {
      preferredPasswordInput: matched ? params.pendingFill!.input : null,
      strictTargetBinding: true,
      clearPendingFill: params.pendingFill?.token === params.requestToken,
    };
  }
  return {
    preferredPasswordInput: params.activePasswordInput,
    strictTargetBinding: false,
    clearPendingFill: false,
  };
}
