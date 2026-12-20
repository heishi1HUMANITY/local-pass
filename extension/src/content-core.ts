import { createNativeDomAccess, getDeepActiveElement, getFormInputs, getInputForm, isTrulyVisible, type DomAccessAdapter } from "./content/dom-safe.js";
import {
  sanitizeOriginTag,
  type ExtensionTransitionObserver,
} from "./shared/runtime-observer.js";
import {
  MAX_USE_TTL_MS,
  type FillAction,
  type InjectCredentialsAck,
  type InjectCredentialsMessage,
} from "./shared/protocol.js";

export const NON_FIELD_INPUT_TYPES = new Set([
  "checkbox",
  "radio",
  "button",
  "submit",
  "reset",
  "hidden",
  "file",
  "image",
]);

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
      !NON_FIELD_INPUT_TYPES.has(dom.type(el).toLowerCase());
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

export function findOtpCandidates(doc: Document, dom: DomAccessAdapter): HTMLInputElement[] {
  const inputs = dom.queryInputs(doc).filter((input) =>
    isFillableInput(input, dom) && ["text", "tel", "number"].includes(dom.type(input).toLowerCase()) &&
    dom.attribute(input, "role")?.toLowerCase() !== "searchbox"
  );
  const autocomplete = inputs.filter((input) =>
    dom.attribute(input, "autocomplete")?.toLowerCase().split(/\s+/).includes("one-time-code")
  );
  if (autocomplete.length > 0) return autocomplete;
  return inputs.filter((input) => {
    const identity = ["name", "id", "placeholder"].map((attr) => dom.attribute(input, attr) ?? "").join(" ");
    const tokens = (dom.attribute(input, "autocomplete") ?? "").toLowerCase().trim();
    return !dom.closest(input, 'header, [role="search"]') &&
      !/postal|zip|promo|coupon|discount|country|referral|search/i.test(identity) &&
      (tokens === "" || tokens === "off" || tokens === "on") && /otp|code|2fa/i.test(identity);
  });
}

export function findOtpInput(doc: Document, dom: DomAccessAdapter): HTMLInputElement | null {
  const candidates = findOtpCandidates(doc, dom);
  return candidates.length === 1 ? candidates[0] ?? null : null;
}

function isEligibleFocusField(el: Element, doc: Document, dom: DomAccessAdapter): boolean {
  try {
    const isInput = dom.matches(el, "input") || dom.queryInputs(doc).includes(el as HTMLInputElement);
    if (!isInput) return false;
    return !NON_FIELD_INPUT_TYPES.has(dom.type(el as HTMLInputElement).toLowerCase());
  } catch {
    return false;
  }
}

function safeGetDeepActiveElement(
  doc: Document,
  dom: DomAccessAdapter
): { ok: true; element: Element | null } | { ok: false } {
  try {
    return { ok: true, element: getDeepActiveElement(doc, dom) };
  } catch {
    return { ok: false };
  }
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
  preferredTargetInput?: HTMLInputElement | null;
  initialActiveElement?: Element | null;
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

    const strictBinding =
      params.strictTargetBinding ?? (typeof message.requestToken === "string");
    const boundTarget =
      params.preferredTargetInput !== undefined
        ? params.preferredTargetInput
        : (params.preferredPasswordInput ?? null);

    if (strictBinding && boundTarget == null) {
      params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
      return {
        ok: false,
        filledFields: 0,
        error:
          message.action === "totp"
            ? "Bound OTP input is no longer active."
            : "Bound password input is no longer active.",
      };
    }

    const dom = params.dom ?? createNativeDomAccess(params.doc);
    if (!dom) {
      params.onTransition?.({ kind: "content_inject_rejected", reason: "dom", originTag });
      return { ok: false, filledFields: 0, error: "Native DOM access unavailable." };
    }
    if (message.action === "totp") {
      if (!/^\d{6}$/.test(message.secret)) {
        params.onTransition?.({ kind: "content_inject_rejected", reason: "otp", originTag });
        return { ok: false, filledFields: 0, error: "No unambiguous OTP input or valid code." };
      }
      const liveOtp = findOtpInput(params.doc, dom);
      if (boundTarget != null) {
        const active = safeGetDeepActiveElement(params.doc, dom);
        if (!active.ok) {
          params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
          return {
            ok: false,
            filledFields: 0,
            error: "Unable to verify active focus target before OTP injection.",
          };
        }
        const focusedOtherField =
          active.element != null &&
          active.element !== boundTarget &&
          active.element !== params.initialActiveElement &&
          isEligibleFocusField(active.element, params.doc, dom);
        if (!dom.connected(boundTarget) || liveOtp !== boundTarget || focusedOtherField) {
          params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
          return {
            ok: false,
            filledFields: 0,
            error: "Bound OTP input changed or is no longer fillable.",
          };
        }
        setNativeInputValue(boundTarget, message.secret, dom);
        params.onTransition?.({ kind: "content_inject_delivered", filledFields: 1, originTag });
        return { ok: true, filledFields: 1 };
      }
      if (!liveOtp) {
        params.onTransition?.({ kind: "content_inject_rejected", reason: "otp", originTag });
        return { ok: false, filledFields: 0, error: "No unambiguous OTP input or valid code." };
      }
      setNativeInputValue(liveOtp, message.secret, dom);
      params.onTransition?.({ kind: "content_inject_delivered", filledFields: 1, originTag });
      return { ok: true, filledFields: 1 };
    }

    const passwordInputs = findPasswordInputs(params.doc, dom);
    let targetPassword: HTMLInputElement | null = null;
    if (boundTarget != null) {
      const bound = boundTarget;
      const active = safeGetDeepActiveElement(params.doc, dom);
      if (!active.ok) {
        params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
        return {
          ok: false,
          filledFields: 0,
          error: "Unable to verify active focus target before password injection.",
        };
      }
      const activeEl = active.element;
      const focusedOtherPassword =
        activeEl != null &&
        activeEl !== bound &&
        passwordInputs.includes(activeEl as HTMLInputElement);
      const focusedOtherField =
        params.initialActiveElement !== undefined &&
        activeEl != null &&
        activeEl !== bound &&
        activeEl !== params.initialActiveElement &&
        isEligibleFocusField(activeEl, params.doc, dom) &&
        activeEl !== findAssociatedUsernameInput(bound, dom);
      if (
        !dom.connected(bound) ||
        !passwordInputs.includes(bound) ||
        focusedOtherPassword ||
        focusedOtherField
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
    const activeAfterUsername = safeGetDeepActiveElement(params.doc, dom);
    if (!activeAfterUsername.ok) {
      params.onTransition?.({ kind: "content_inject_rejected", reason: "field", originTag });
      return { ok: false, filledFields, error: "Password input changed before injection." };
    }
    const activeElement = activeAfterUsername.element;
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
  readonly action: FillAction;
  readonly input: HTMLInputElement;
  readonly initialActiveElement?: Element | null;
  invalidated: boolean;
}

export type PreparePopupTargetResult =
  | {
      ok: true;
      input: HTMLInputElement;
      initialActiveElement: Element | null;
    }
  | {
      ok: false;
      errorCode: string;
      error: string;
    };

export function preparePopupFillTarget(params: {
  doc: Document;
  currentOrigin: string;
  expectedOrigin: string;
  action: FillAction;
  activePasswordInput?: HTMLInputElement | null;
  dom?: DomAccessAdapter | null;
}): PreparePopupTargetResult {
  if (
    !params.currentOrigin ||
    params.currentOrigin === "null" ||
    params.currentOrigin !== params.expectedOrigin
  ) {
    return {
      ok: false,
      errorCode: "ORIGIN_MISMATCH",
      error: "Frame origin mismatch while binding fill target.",
    };
  }

  const dom = params.dom !== undefined ? params.dom : createNativeDomAccess(params.doc);
  if (!dom) {
    return {
      ok: false,
      errorCode: "DOM_UNAVAILABLE",
      error: "Native DOM access unavailable.",
    };
  }

  const active = safeGetDeepActiveElement(params.doc, dom);
  if (!active.ok) {
    return {
      ok: false,
      errorCode: "TARGET_UNAVAILABLE",
      error: "Unable to verify active focus target.",
    };
  }

  if (params.action === "totp") {
    const otpCandidates = findOtpCandidates(params.doc, dom);
    if (otpCandidates.length === 0) {
      return {
        ok: false,
        errorCode: "NO_TARGET_FIELD",
        error: "No fillable OTP input found on this page.",
      };
    }
    if (otpCandidates.length > 1) {
      return {
        ok: false,
        errorCode: "AMBIGUOUS_TARGET",
        error: "Multiple OTP inputs found on this page.",
      };
    }
    const targetOtp = otpCandidates[0]!;
    if (!dom.connected(targetOtp)) {
      return {
        ok: false,
        errorCode: "NO_TARGET_FIELD",
        error: "No fillable OTP input found on this page.",
      };
    }
    return {
      ok: true,
      input: targetOtp,
      initialActiveElement: active.element,
    };
  }

  const passwordInputs = findPasswordInputs(params.doc, dom);
  const preferred = params.activePasswordInput ?? null;
  if (preferred != null) {
    const focusedOtherPassword =
      active.element != null &&
      active.element !== preferred &&
      passwordInputs.includes(active.element as HTMLInputElement);
    if (!dom.connected(preferred) || !passwordInputs.includes(preferred) || focusedOtherPassword) {
      return {
        ok: false,
        errorCode: "TARGET_CHANGED",
        error: "Bound password input changed or is no longer fillable.",
      };
    }
    return {
      ok: true,
      input: preferred,
      initialActiveElement: active.element,
    };
  }
  if (passwordInputs.length === 1) {
    return {
      ok: true,
      input: passwordInputs[0]!,
      initialActiveElement: active.element,
    };
  }
  if (passwordInputs.length > 1) {
    return {
      ok: false,
      errorCode: "AMBIGUOUS_TARGET",
      error: "Multiple password inputs found; click LocalPass on the target field.",
    };
  }
  return {
    ok: false,
    errorCode: "NO_TARGET_FIELD",
    error: "No fillable password input found on this page.",
  };
}

export function shouldInvalidatePendingFillOnFocus(
  pending: PendingContentFillState | null,
  target: Element | null,
  doc: Document,
  dom = createNativeDomAccess(doc)
): boolean {
  if (!pending || pending.invalidated || !target || target === pending.input || !dom) {
    return false;
  }
  if (!isEligibleFocusField(target, doc, dom)) {
    return false;
  }
  try {
    const targetType = dom.type(target as HTMLInputElement).toLowerCase();
    if (pending.action === "totp") {
      return true;
    }
    if (targetType === "password") {
      return true;
    }
    const associatedUser = findAssociatedUsernameInput(pending.input, dom);
    return target !== associatedUser;
  } catch {
    return true;
  }
}

export function isPendingFillTargetValid(
  doc: Document,
  pending: PendingContentFillState | null,
  dom = createNativeDomAccess(doc)
): boolean {
  if (!pending || pending.invalidated || !dom) {
    return false;
  }
  try {
    if (!dom.connected(pending.input)) {
      return false;
    }
    const active = safeGetDeepActiveElement(doc, dom);
    if (!active.ok) {
      return false;
    }
    const activeEl = active.element;
    if (pending.action === "totp") {
      if (findOtpInput(doc, dom) !== pending.input) {
        return false;
      }
      if (
        activeEl != null &&
        activeEl !== pending.input &&
        activeEl !== pending.initialActiveElement &&
        isEligibleFocusField(activeEl, doc, dom)
      ) {
        return false;
      }
      return true;
    }

    const passwordInputs = findPasswordInputs(doc, dom);
    if (!passwordInputs.includes(pending.input)) {
      return false;
    }
    if (
      activeEl != null &&
      activeEl !== pending.input &&
      passwordInputs.includes(activeEl as HTMLInputElement)
    ) {
      return false;
    }
    if (
      activeEl != null &&
      activeEl !== pending.input &&
      activeEl !== pending.initialActiveElement &&
      isEligibleFocusField(activeEl, doc, dom)
    ) {
      const associatedUser = findAssociatedUsernameInput(pending.input, dom);
      if (activeEl !== associatedUser) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

export function prepareInlineFillTarget(
  doc: Document,
  input: HTMLInputElement,
  focusInput: (target: HTMLInputElement) => void,
  dom = createNativeDomAccess(doc)
): boolean {
  if (!dom) return false;
  const before = safeGetDeepActiveElement(doc, dom);
  if (!before.ok) return false;
  if (before.element !== input) {
    focusInput(input);
  }
  const passwordInputs = findPasswordInputs(doc, dom);
  if (!dom.connected(input) || !passwordInputs.includes(input)) {
    return false;
  }
  const after = safeGetDeepActiveElement(doc, dom);
  if (!after.ok) return false;
  const activeEl = after.element;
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
  action?: FillAction;
  pendingFill: PendingContentFillState | null;
}): {
  preferredTargetInput: HTMLInputElement | null;
  preferredPasswordInput: HTMLInputElement | null;
  initialActiveElement?: Element | null;
  strictTargetBinding: true;
  clearPendingFill: boolean;
} {
  const hasToken = typeof params.requestToken === "string" && params.requestToken.length > 0;
  const tokenMatches =
    hasToken && params.pendingFill !== null && params.pendingFill.token === params.requestToken;
  const actionMatches =
    params.action === undefined || params.pendingFill?.action === params.action;
  const matched = tokenMatches && !params.pendingFill!.invalidated && actionMatches;
  const target = matched ? params.pendingFill!.input : null;
  return {
    preferredTargetInput: target,
    preferredPasswordInput: target,
    ...(matched ? { initialActiveElement: params.pendingFill!.initialActiveElement } : {}),
    strictTargetBinding: true as const,
    clearPendingFill: tokenMatches,
  };
}
