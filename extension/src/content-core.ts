import { createNativeDomAccess, getDeepActiveElement, getFormInputs, getInputForm, isTrulyVisible, type DomAccessAdapter } from "./content/dom-safe.js";
import {
  sanitizeOriginTag,
  type ExtensionTransitionObserver,
} from "./shared/runtime-observer.js";
import {
  MAX_USE_TTL_MS,
  type InjectCredentialsAck,
  type InjectCredentialsMessage,
} from "./shared/protocol.js";

export interface InputSetterContext {
  EventCtor: typeof Event;
  valueSetter?: (this: HTMLInputElement, v: string) => void;
}

export type GestureProof = { target: HTMLInputElement; at: number } | null;

export function recordPasswordGesture(target: HTMLInputElement | null, trusted: boolean, now: number, dom: DomAccessAdapter | null): GestureProof {
  if (!trusted || !target || !dom || !Number.isFinite(now)) return null;
  try { return dom.type(target).toLowerCase() === "password" ? { target, at: now } : null; }
  catch { return null; }
}

export function matchesPasswordGesture(proof: GestureProof, target: HTMLInputElement, trusted: boolean, focused: boolean, now: number): boolean {
  if (!trusted || !focused || !proof || proof.target !== target || !Number.isFinite(now)) return false;
  const elapsed = now - proof.at;
  return Number.isFinite(elapsed) && elapsed >= 0 && elapsed <= 500;
}

function isFillableInput(el: HTMLInputElement, dom: DomAccessAdapter): boolean {
  try {
    return !dom.disabled(el) && !dom.readOnly(el) && isTrulyVisible(el, dom) &&
      !["hidden", "submit", "button", "reset", "checkbox", "radio", "file", "image"].includes(dom.type(el).toLowerCase());
  } catch { return false; }
}

function isUsernameCandidate(el: HTMLInputElement, dom: DomAccessAdapter): boolean {
  if (!isFillableInput(el, dom)) return false;
  const type = dom.type(el).toLowerCase();
  if (type === "password" || type === "search" ||
      dom.attribute(el, "role")?.toLowerCase() === "searchbox" ||
      dom.closest(el, 'header, [role="search"]')) return false;
  const autocomplete = (dom.attribute(el, "autocomplete") ?? "").toLowerCase();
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
export function findPasswordInputs(doc: Document, dom = createNativeDomAccess(doc)): HTMLInputElement[] {
  if (!dom) return [];
  const inputs = dom.queryInputs(doc);
  return inputs.filter((el): el is HTMLInputElement => {
    return isFillableInput(el, dom) && dom.type(el).toLowerCase() === "password";
  });
}

/**
 * Finds the best username/email input associated with a given password input.
 */
export function findAssociatedUsernameInput(
  passwordInput: HTMLInputElement,
  dom = createNativeDomAccess(passwordInput.ownerDocument)
): HTMLInputElement | null {
  if (!dom) return null;
  try {
    const form = getInputForm(passwordInput, dom);
    if (form) return findUsernameInScope([...getFormInputs(form, dom)], passwordInput, dom);
    let node = dom.parent(passwordInput);
    for (let depth = 0; node && depth < 4; depth++, node = dom.parent(node)) {
      if (!dom.isElement(node)) continue;
      const semantic = dom.matches(node, '[role="dialog"], [role="form"], main, section, article');
      if (!semantic && !dom.matches(node, "div")) continue;
      const inputs = dom.queryInputs(node).filter((input) => getInputForm(input, dom) === null);
      const candidate = findUsernameInScope(inputs, passwordInput, dom);
      if (candidate || semantic) return candidate;
    }
    return null;
  } catch { return null; }
}

function findUsernameInScope(
  allInputs: HTMLInputElement[],
  passwordInput: HTMLInputElement,
  dom: DomAccessAdapter
): HTMLInputElement | null {
  const pwIdx = allInputs.indexOf(passwordInput);
  if (pwIdx < 0) return null;

  // Prefer inputs appearing before the password field inside the same scope.
  const preceding = allInputs.slice(0, pwIdx);
  for (let i = preceding.length - 1; i >= 0; i--) {
    const candidate = preceding[i];
    if (!candidate) continue;
    const ac = (dom.attribute(candidate, "autocomplete") ?? "").toLowerCase();
    if ((ac === "username" || ac === "email") && isUsernameCandidate(candidate, dom)) {
      return candidate;
    }
  }

  for (let i = preceding.length - 1; i >= 0; i--) {
    const candidate = preceding[i];
    if (candidate && isUsernameCandidate(candidate, dom)) {
      return candidate;
    }
  }

  return null;
}

export function findOtpInput(doc: Document, dom: DomAccessAdapter): HTMLInputElement | null {
  const inputs = dom.queryInputs(doc).filter((input) =>
    isFillableInput(input, dom) && ["text", "tel", "number"].includes(dom.type(input).toLowerCase()) &&
    dom.attribute(input, "role")?.toLowerCase() !== "searchbox"
  );
  const autocomplete = inputs.filter((input) =>
    dom.attribute(input, "autocomplete")?.toLowerCase().split(/\s+/).includes("one-time-code")
  );
  if (autocomplete.length > 0) return autocomplete.length === 1 ? autocomplete[0] ?? null : null;
  const candidates = inputs.filter((input) => {
    const identity = ["name", "id", "placeholder"].map((attr) => dom.attribute(input, attr) ?? "").join(" ");
    const tokens = (dom.attribute(input, "autocomplete") ?? "").toLowerCase().trim();
    return !dom.closest(input, 'header, [role="search"]') &&
      !/postal|zip|promo|coupon|discount|country|referral|search/i.test(identity) &&
      (tokens === "" || tokens === "off" || tokens === "on") && /otp|code|2fa/i.test(identity);
  });
  return candidates.length === 1 ? candidates[0] ?? null : null;
}

/**
 * Sets an input value using HTMLInputElement.prototype.value native setter and
 * fires `input` + `change` events so React, Vue, and vanilla listeners sync properly.
 */
export function setNativeInputValue(input: HTMLInputElement, value: string, dom = createNativeDomAccess(input.ownerDocument)): void {
  if (!dom) throw new Error("Native DOM access unavailable.");
  dom.setValue(input, value);
  dom.dispatch(input, "input");
  dom.dispatch(input, "change");
}

export interface InjectParams {
  doc: Document;
  currentOrigin: string;
  message: InjectCredentialsMessage;
  preferredPasswordInput?: HTMLInputElement | null;
  strictTargetBinding?: boolean;
  now?: () => number;
  ctx?: InputSetterContext;
  dom?: DomAccessAdapter;
  onTransition?: ExtensionTransitionObserver;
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
  const originTag = sanitizeOriginTag(params.currentOrigin);

  try {
    if (
      !params.currentOrigin ||
      params.currentOrigin === "null" ||
      params.currentOrigin !== message.expectedOrigin
    ) {
      params.onTransition?.({ kind: "content_inject_rejected", reason: "frame", originTag });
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
      params.onTransition?.({ kind: "content_inject_rejected", reason: "ttl", originTag });
      return {
        ok: false,
        filledFields: 0,
        error: "Credential TTL expired before DOM injection.",
      };
    }

    if (params.strictTargetBinding === true && params.preferredPasswordInput == null) {
      params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
      return {
        ok: false,
        filledFields: 0,
        error: "Bound password input is no longer active.",
      };
    }

    const dom = params.dom ?? createNativeDomAccess(params.doc);
    if (!dom) {
      params.onTransition?.({ kind: "content_inject_rejected", reason: "dom", originTag });
      return { ok: false, filledFields: 0, error: "Native DOM access unavailable." };
    }
    if (message.action === "totp") {
      const input = findOtpInput(params.doc, dom);
      if (!input || !/^\d{6}$/.test(message.secret)) {
        params.onTransition?.({ kind: "content_inject_rejected", reason: "otp", originTag });
        return { ok: false, filledFields: 0, error: "No unambiguous OTP input or valid code." };
      }
      setNativeInputValue(input, message.secret, dom);
      params.onTransition?.({ kind: "content_inject_delivered", filledFields: 1, originTag });
      return { ok: true, filledFields: 1 };
    }

    const passwordInputs = findPasswordInputs(params.doc, dom);
    let targetPassword: HTMLInputElement | null = null;
    if (params.preferredPasswordInput != null) {
      const bound = params.preferredPasswordInput;
      const activeEl = getDeepActiveElement(params.doc, dom);
      const focusedOtherPassword =
        activeEl != null &&
        activeEl !== bound &&
        passwordInputs.includes(activeEl as HTMLInputElement);
      if (
        !dom.connected(bound) ||
        !passwordInputs.includes(bound) ||
        focusedOtherPassword
      ) {
        params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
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
      params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
      return {
        ok: false,
        filledFields: 0,
        error: "Multiple password inputs found; click LocalPass on the target field.",
      };
    }

    if (!targetPassword) {
      params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
      return {
        ok: false,
        filledFields: 0,
        error: "No fillable password input found on this page.",
      };
    }

    let filledFields = 0;

    if (message.username) {
      const usernameInput = findAssociatedUsernameInput(targetPassword, dom);
      if (usernameInput) {
        setNativeInputValue(usernameInput, message.username, dom);
        filledFields += 1;
      }
    }

    const currentPasswords = findPasswordInputs(params.doc, dom);
    const activeElement = getDeepActiveElement(params.doc, dom);
    if (!dom.connected(targetPassword) || !currentPasswords.includes(targetPassword) ||
        (activeElement != null && activeElement !== targetPassword &&
         currentPasswords.includes(activeElement as HTMLInputElement))) {
      params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
      return { ok: false, filledFields, error: "Password input changed before injection." };
    }
    setNativeInputValue(targetPassword, message.secret, dom);
    filledFields += 1;

    params.onTransition?.({ kind: "content_inject_delivered", filledFields, originTag });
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
  focusInput: (target: HTMLInputElement) => void,
  dom = createNativeDomAccess(doc)
): boolean {
  if (!dom) return false;
  if (getDeepActiveElement(doc, dom) !== input) {
    focusInput(input);
  }
  const passwordInputs = findPasswordInputs(doc, dom);
  if (!dom.connected(input) || !passwordInputs.includes(input)) {
    return false;
  }
  const activeEl = getDeepActiveElement(doc, dom);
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
