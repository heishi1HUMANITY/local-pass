import { createNativeDomAccess, getFormInputs, getInputForm, isTrulyVisible, type DomAccessAdapter } from "./content/dom-safe.js";
import { domHttpsOrigin, permitsGesture, resolveGenerationSubmission, resolveSaveSubmission } from "./content-save-policy.js";
import { scheduleDeadline, type TimerHandle } from "./shared/timers.js";
import {
  sanitizeOriginTag,
  type ExtensionTransitionObserver,
} from "./shared/runtime-observer.js";
import {
  utf8Length,
  type GenFillAck,
  type GenPlaceMessage,
  type GenPreflightMessage,
  type SaveArm,
  type SaveCandidate,
} from "./shared/save-protocol.js";

type FormFields = { form: HTMLFormElement; passwords: HTMLInputElement[]; account: HTMLInputElement | null };
type Armed = { dom: DomAccessAdapter; request: SaveArm; fields: FormFields; expired: boolean; used: boolean; generatedMode: boolean; timer: TimerHandle };
let armed: Armed | null = null;
let listenerDom: DomAccessAdapter | null = null;
let saveContentObserver: ExtensionTransitionObserver | null = null;
export function setSaveContentObserver(observer: ExtensionTransitionObserver | null): void {
  saveContentObserver = observer;
}
const consumedGenOperations = new Set<string>();
let gesture: { form: HTMLFormElement; submitter: HTMLElement | null; at: number } | null = null;
let indicator: HTMLDivElement | null = null;
function rememberGesture(value: NonNullable<typeof gesture>): void { gesture = value; }
function showIndicator(input: HTMLInputElement, text: string): void {
  indicator?.remove();
  indicator = document.createElement("div");
  const root = indicator.attachShadow({ mode: "closed" });
  const label = document.createElement("span");
  label.style.cssText = "display:block;background:#10203a;color:white;padding:4px 8px;border-radius:5px;font:12px system-ui";
  label.textContent = text;
  root.append(label);
  const rect = Element.prototype.getBoundingClientRect.call(input);
  indicator.style.cssText = `position:fixed;z-index:2147483647;left:${Math.max(0, rect.left)}px;top:${Math.max(0, rect.bottom)}px;pointer-events:none`;
  document.documentElement.append(indicator);
}

const attr = (element: Element, name: string): string | null => Element.prototype.getAttribute.call(element, name);
const inputRequired = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "required")?.get;
const inputMaxLength = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "maxLength")?.get;
const inputValidity = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "validity")?.get;
const validityValueMissing = typeof ValidityState !== "undefined"
  ? Object.getOwnPropertyDescriptor(ValidityState.prototype, "valueMissing")?.get
  : undefined;
const documentUrl = Object.getOwnPropertyDescriptor(Document.prototype, "URL")?.get;
const visibility = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState")?.get;
const baseUri = Object.getOwnPropertyDescriptor(Node.prototype, "baseURI")?.get;
const submitterGetter = Object.getOwnPropertyDescriptor(SubmitEvent.prototype, "submitter")?.get;
const formOf = (input: HTMLInputElement, dom: DomAccessAdapter): HTMLFormElement | null => getInputForm(input, dom);
const valueOf = (input: HTMLInputElement, dom: DomAccessAdapter): string => dom.value(input);
const typeOf = (input: HTMLInputElement, dom: DomAccessAdapter): string => dom.type(input).toLowerCase();
const autocomplete = (input: HTMLInputElement): string[] => (attr(input, "autocomplete") ?? "").toLowerCase().split(/\s+/u);
function visible(input: HTMLInputElement, dom: DomAccessAdapter): boolean {
  try { return !dom.disabled(input) && !dom.readOnly(input) && isTrulyVisible(input, dom); }
  catch { return false; }
}
function isRequiredAndEmpty(input: HTMLInputElement): boolean {
  if (!inputRequired || inputRequired.call(input) !== true) return false;
  const v = inputValidity ? inputValidity.call(input) as { valueMissing?: unknown } | undefined : undefined;
  if (!v || typeof v !== "object") return false;
  const missing = validityValueMissing ? validityValueMissing.call(v) : v.valueMissing;
  return missing === true;
}
function maxLengthOf(input: HTMLInputElement): number {
  if (inputMaxLength) {
    const val = inputMaxLength.call(input);
    if (typeof val === "number" && Number.isInteger(val)) return val;
  }
  const raw = attr(input, "maxlength");
  if (raw !== null && /^\d+$/u.test(raw.trim())) {
    return Number.parseInt(raw.trim(), 10);
  }
  return -1;
}
function fieldsFor(form: HTMLFormElement, dom: DomAccessAdapter): FormFields | null {
  const inputs = getFormInputs(form, dom);
  const ownShown = inputs.filter((input) => formOf(input, dom) === form && isTrulyVisible(input, dom));
  const passwordFields = ownShown.filter((input) => typeOf(input, dom) === "password");
  const passwords = passwordFields.filter((input) => {
    if (!visible(input, dom)) return false;
    const tokens = autocomplete(input);
    return tokens[tokens.length - 1] === "new-password" && !tokens.includes("current-password") && !tokens.includes("one-time-code");
  });
  if (passwords.length < 1 || passwords.length > 2 || passwordFields.some((input) =>
    !passwords.includes(input) && !autocomplete(input).includes("current-password"))) return null;
  const accounts = ownShown.filter((input) => ["text", "email"].includes(typeOf(input, dom)) &&
    (autocomplete(input).includes("username") || autocomplete(input).includes("email") || typeOf(input, dom) === "email"));
  if (accounts.length > 1) return null;
  return { form, passwords, account: accounts[0] ?? null };
}
function sameFields(a: FormFields, b: FormFields | null): boolean {
  return b !== null && a.form === b.form && a.account === b.account && a.passwords.length === b.passwords.length &&
    a.passwords.every((value, index) => b.passwords[index] === value);
}
function formFromSubmitter(element: HTMLElement, dom: DomAccessAdapter): HTMLFormElement | null {
  if (element instanceof HTMLButtonElement) return dom.buttonForm(element);
  if (element instanceof HTMLInputElement && ["submit", "image"].includes(typeOf(element, dom))) return formOf(element, dom);
  return null;
}
function showUnavailable(): void {
  if (document.getElementById("localpass-save-unavailable")) return;
  const host = document.createElement("div");
  host.id = "localpass-save-unavailable";
  host.style.cssText = "position:fixed;inset:0;z-index:2147483647;display:grid;place-items:center;background:#0008";
  const root = host.attachShadow({ mode: "closed" });
  const panel = document.createElement("div");
  panel.style.cssText = "background:white;color:#111;padding:24px;max-width:400px;font:16px system-ui;border-radius:8px";
  const text = document.createElement("p");
  text.textContent = "LocalPass did not save. Prepare again or choose Continue without saving, then submit again.";
  const prepare = document.createElement("button");
  prepare.textContent = "Prepare again";
  prepare.addEventListener("click", (event) => { if (event.isTrusted) host.remove(); });
  const proceed = document.createElement("button");
  proceed.textContent = "Continue without saving";
  proceed.addEventListener("click", (event) => {
    if (!event.isTrusted) return;
    armed?.timer.cancel(); armed = null; indicator?.remove(); indicator = null; host.remove();
  });
  panel.append(text, prepare, proceed); root.append(panel); document.documentElement.append(host);
}
function attribute(element: Element | null, name: string): string | null { return element ? attr(element, name) : null; }
function submissionDestination(event: SubmitEvent, form: HTMLFormElement, submitter: HTMLElement | null, generatedMode = false): string | null {
  const base = Document.prototype.querySelector.call(document, "base[target]");
  const attrs = {
    documentUrl: String(documentUrl?.call(document) ?? ""), baseUrl: String(baseUri?.call(document) ?? ""),
    formAction: attr(form, "action"), submitterAction: attribute(submitter, "formaction"),
    formMethod: attr(form, "method"), submitterMethod: attribute(submitter, "formmethod"),
    formTarget: attr(form, "target"), submitterTarget: attribute(submitter, "formtarget"),
    baseTarget: attribute(base, "target"),
  };
  return generatedMode
    ? resolveGenerationSubmission(attrs)
    : resolveSaveSubmission({ ...attrs, nativeDefaultPrevented: event.defaultPrevented });
}
function isSubmitCapableButton(button: HTMLButtonElement, dom: DomAccessAdapter): boolean {
  return dom.buttonType(button).toLowerCase() === "submit";
}
function formSupportsGenerationSubmission(form: HTMLFormElement, dom: DomAccessAdapter): boolean {
  const base = Document.prototype.querySelector.call(document, "base[target]");
  const docUrlStr = String(documentUrl?.call(document) ?? "");
  const baseUrlStr = String(baseUri?.call(document) ?? "");
  const formAction = attr(form, "action");
  const formMethod = attr(form, "method");
  const formTarget = attr(form, "target");
  const baseTarget = attribute(base, "target");
  if (!resolveGenerationSubmission({
    documentUrl: docUrlStr, baseUrl: baseUrlStr, formAction, submitterAction: null,
    formMethod, submitterMethod: null, formTarget, submitterTarget: null, baseTarget,
  })) {
    return false;
  }
  const controls = Array.from(Document.prototype.querySelectorAll.call(document, "input, button"));
  for (const el of controls) {
    if (el instanceof HTMLInputElement) {
      if (!["submit", "image"].includes(typeOf(el, dom)) || formOf(el, dom) !== form) continue;
    } else if (el instanceof HTMLButtonElement) {
      if (dom.buttonForm(el) !== form || !isSubmitCapableButton(el, dom)) continue;
    } else {
      continue;
    }
    if (!resolveGenerationSubmission({
      documentUrl: docUrlStr, baseUrl: baseUrlStr, formAction, submitterAction: attr(el, "formaction"),
      formMethod, submitterMethod: attr(el, "formmethod"), formTarget, submitterTarget: attr(el, "formtarget"), baseTarget,
    })) {
      return false;
    }
  }
  return true;
}
function abort(snapshot: Armed): void {
  snapshot.expired = true;
  snapshot.timer.cancel();
  showIndicator(snapshot.fields.passwords[0]!, "LocalPass did not save");
  void chrome.runtime.sendMessage({ type: "LOCALPASS_SAVE_ABORT", operationId: snapshot.request.operationId }).catch(() => undefined);
}
function currentCanonicalHttpsOrigin(): string | null {
  const rawUrl = String(documentUrl?.call(document) ?? window.location.href);
  return domHttpsOrigin(rawUrl);
}

function capture(event: SubmitEvent, snapshot: Armed, submitter: HTMLElement | null): void {
  if (armed !== snapshot || snapshot.used || snapshot.expired || Date.now() >= snapshot.request.expiresAt ||
      window.top !== window || visibility?.call(document) !== "visible" || !Document.prototype.hasFocus.call(document) ||
      currentCanonicalHttpsOrigin() !== snapshot.request.origin || !snapshot.dom.connected(snapshot.fields.form) ||
      !sameFields(snapshot.fields, fieldsFor(snapshot.fields.form, snapshot.dom))) return;
  const destination = submissionDestination(event, snapshot.fields.form, submitter, snapshot.generatedMode);
  if (!destination) {
    saveContentObserver?.({ kind: "content_save_captured", accepted: false, generatedMode: snapshot.generatedMode });
    abort(snapshot);
    return;
  }
  snapshot.used = true;
  snapshot.timer.cancel();
  showIndicator(snapshot.fields.passwords[0]!, "LocalPass: sending for phone review");
  const deadlineMs = Date.now() + 5000;
  const account = snapshot.fields.account ? valueOf(snapshot.fields.account, snapshot.dom) : snapshot.request.account;
  const accountLength = utf8Length(account);
  if (!account || accountLength === null || accountLength > 512 || Date.now() >= deadlineMs ||
      (snapshot.request.mode === "replace" && account !== snapshot.request.account) ||
      (snapshot.request.mode === "create" && !snapshot.fields.account) ||
      (snapshot.generatedMode && account !== snapshot.request.account)) {
    saveContentObserver?.({ kind: "content_save_captured", accepted: false, generatedMode: snapshot.generatedMode });
    abort(snapshot);
    return;
  }
  let password = valueOf(snapshot.fields.passwords[0]!, snapshot.dom);
  let confirmation = snapshot.fields.passwords[1] ? valueOf(snapshot.fields.passwords[1], snapshot.dom) : password;
  const size = utf8Length(password);
  if (size === null || size < 1 || size > 1024 || password !== confirmation || Date.now() >= deadlineMs) {
    password = "";
    confirmation = "";
    saveContentObserver?.({ kind: "content_save_captured", accepted: false, generatedMode: snapshot.generatedMode });
    abort(snapshot);
    return;
  }
  const message: SaveCandidate = { type: "LOCALPASS_SAVE_CANDIDATE", operationId: snapshot.request.operationId,
    username: account, password, destination, deadlineMs };
  let sent: Promise<unknown>;
  try { sent = chrome.runtime.sendMessage(message); } catch {
    message.password = ""; password = ""; confirmation = "";
    saveContentObserver?.({ kind: "content_save_captured", accepted: false, generatedMode: snapshot.generatedMode });
    abort(snapshot);
    return;
  }
  message.password = ""; password = ""; confirmation = "";
  saveContentObserver?.({ kind: "content_save_captured", accepted: true, generatedMode: snapshot.generatedMode });
  void sent.then((value: unknown) => {
    const reply = value as { ok?: boolean; data?: { status?: string } } | undefined;
    if (!reply?.ok) showIndicator(snapshot.fields.passwords[0]!, "LocalPass save status unknown");
    else if (reply.data?.status === "DONE") showIndicator(snapshot.fields.passwords[0]!, "LocalPass saved after phone approval");
    else showIndicator(snapshot.fields.passwords[0]!, "LocalPass: waiting for phone review");
  }).catch(() => showIndicator(snapshot.fields.passwords[0]!, "LocalPass save status unknown"));
}

const onSaveClick = (event: MouseEvent): void => {
  if (!listenerDom || !event.isTrusted || !(event.target instanceof Element)) return;
  const target = Element.prototype.closest.call(event.target, "button, input[type=submit], input[type=image]");
  if (!(target instanceof HTMLElement)) return;
  const form = formFromSubmitter(target, listenerDom);
  if (form) rememberGesture({ form, submitter: target, at: Date.now() });
};
const onSaveKeydown = (event: KeyboardEvent): void => {
  if (!listenerDom || !event.isTrusted || event.key !== "Enter" || !(event.target instanceof HTMLInputElement)) return;
  const form = formOf(event.target, listenerDom);
  if (form) rememberGesture({ form, submitter: null, at: Date.now() });
};
const onSaveSubmit = (event: SubmitEvent): void => {
  const snapshot = armed;
  const recent = gesture;
  gesture = null;
  if (!(event instanceof SubmitEvent) || !snapshot || snapshot.used || !recent || !submitterGetter) return;
  const submitter = (submitterGetter.call(event) ?? null) as HTMLElement | null;
  const allowed = permitsGesture({ trustedSubmit: event.isTrusted, active: navigator.userActivation.isActive,
      sameForm: event.target === snapshot.fields.form && recent.form === snapshot.fields.form,
      matchingSubmitter: (!recent.submitter || recent.submitter === submitter) &&
        (!submitter || formFromSubmitter(submitter, snapshot.dom) === snapshot.fields.form),
      gestureAt: recent.at, now: Date.now() });
  saveContentObserver?.({ kind: "content_save_gesture_evaluated", allowed });
  if (!allowed) return;
  if (snapshot.expired || Date.now() >= snapshot.request.expiresAt) {
    if (event.cancelable) { event.preventDefault(); showUnavailable(); }
    return;
  }
  capture(event, snapshot, submitter);
};

export function initSaveContentListeners(
  dom: DomAccessAdapter | null = createNativeDomAccess(document),
  onTransition?: ExtensionTransitionObserver
): () => void {
  if (!dom) return () => undefined;
  listenerDom = dom;
  if (onTransition) saveContentObserver = onTransition;
  document.addEventListener("click", onSaveClick, true);
  document.addEventListener("keydown", onSaveKeydown, true);
  document.addEventListener("submit", onSaveSubmit, false);
  return () => {
    document.removeEventListener("click", onSaveClick, true);
    document.removeEventListener("keydown", onSaveKeydown, true);
    document.removeEventListener("submit", onSaveSubmit, false);
    armed?.timer.cancel();
    armed = null;
    gesture = null;
    if (listenerDom === dom) listenerDom = null;
    if (onTransition && saveContentObserver === onTransition) saveContentObserver = null;
    indicator?.remove();
    indicator = null;
  };
}

function validateGenContextAndForm(request: {
  origin: string;
  mode: string;
  account: string;
  policyLength: number;
  expiresAt: number;
  fillDeadlineMs: number;
}, dom: DomAccessAdapter): { ok: true; fields: FormFields } | { ok: false; ack: GenFillAck } {
  const docOrigin = currentCanonicalHttpsOrigin();
  if (window.top !== window || visibility?.call(document) !== "visible" ||
      docOrigin !== request.origin ||
      !["create", "replace"].includes(request.mode) ||
      !Number.isInteger(request.policyLength) || request.policyLength < 16 || request.policyLength > 128 ||
      typeof request.expiresAt !== "number" || Date.now() >= request.expiresAt ||
      typeof request.fillDeadlineMs !== "number" || Date.now() >= request.fillDeadlineMs) {
    return {
      ok: false,
      ack: { ok: false, errorCode: "INVALID_CONTEXT", error: "Page context is not eligible for generation." },
    };
  }

  const forms = Array.from(Document.prototype.querySelectorAll.call(document, "form")) as HTMLFormElement[];
  const eligible = forms.map((form) => fieldsFor(form, dom)).filter((fields): fields is FormFields => {
    if (fields === null || !dom.connected(fields.form)) return false;
    if (request.mode === "create") {
      if (fields.account === null) return false;
      const raw = dom.value(fields.account);
      if (typeof raw !== "string" || raw !== request.account) return false;
    } else if (fields.account !== null) {
      const raw = dom.value(fields.account);
      if (typeof raw !== "string" || raw !== request.account) return false;
    }
    return formSupportsGenerationSubmission(fields.form, dom);
  });

  if (eligible.length !== 1) {
    return {
      ok: false,
      ack: { ok: false, errorCode: "NO_ELIGIBLE_FORM", error: "No single eligible HTTPS POST form with matching account was found." },
    };
  }
  const fields = eligible[0]!;
  if (!fields.passwords.every(isRequiredAndEmpty)) {
    return {
      ok: false,
      ack: { ok: false, errorCode: "NOT_REQUIRED_OR_NON_EMPTY", error: "Password fields must be required and empty before generation." },
    };
  }
  for (const pw of fields.passwords) {
    const ml = maxLengthOf(pw);
    if (ml >= 0 && ml < request.policyLength) {
      return {
        ok: false,
        ack: {
          ok: false,
          errorCode: "MAX_LENGTH_EXCEEDED",
          maxLength: ml,
          error: `Target password field maxLength (${ml}) is smaller than policy length (${request.policyLength}).`,
        },
      };
    }
  }
  return { ok: true, fields };
}

function isVisibleAsciiPassword(pw: string, expectedLength: number): boolean {
  if (pw.length !== expectedLength || pw.length < 16 || pw.length > 128) {
    return false;
  }
  for (let i = 0; i < pw.length; i++) {
    const code = pw.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) return false;
  }
  return true;
}

function handleGenPreflight(
  request: GenPreflightMessage,
  dom: DomAccessAdapter,
  observer: ExtensionTransitionObserver | null
): GenFillAck {
  if (typeof request.operationId !== "string" || !request.operationId || consumedGenOperations.has(request.operationId)) {
    const ack: GenFillAck = { ok: false, errorCode: "INVALID_CONTEXT", error: "Generation command already consumed or invalid." };
    observer?.({ kind: "content_gen_preflight", ok: false, errorCode: ack.errorCode });
    return ack;
  }
  const check = validateGenContextAndForm(request, dom);
  const ack = check.ok ? { ok: true } : check.ack;
  observer?.({ kind: "content_gen_preflight", ok: ack.ok, ...(ack.errorCode ? { errorCode: ack.errorCode } : {}) });
  return ack;
}

function handleGenPlace(
  request: GenPlaceMessage,
  dom: DomAccessAdapter,
  observer: ExtensionTransitionObserver | null
): GenFillAck {
  let pw = typeof request.password === "string" ? request.password : "";
  request.password = "";
  const emitPlace = (ack: GenFillAck): GenFillAck => {
    observer?.({
      kind: "content_gen_placed",
      ok: ack.ok,
      partiallyFilled: ack.partiallyFilled === true,
      ...(ack.errorCode ? { errorCode: ack.errorCode } : {}),
    });
    return ack;
  };
  try {
    if (typeof request.operationId !== "string" || !request.operationId || consumedGenOperations.has(request.operationId)) {
      return emitPlace({ ok: false, errorCode: "INVALID_CONTEXT", error: "Generation command already consumed or invalid." });
    }
    consumedGenOperations.add(request.operationId);

    const check = validateGenContextAndForm(request, dom);
    if (!check.ok) {
      return emitPlace(check.ack);
    }
    if (!isVisibleAsciiPassword(pw, request.policyLength)) {
      return emitPlace({ ok: false, errorCode: "GENERATION_FAILED", error: "Invalid generated password payload." });
    }

    const fields = check.fields;
    const target1 = fields.passwords[0]!;
    try {
      dom.setValue(target1, pw);
    } catch {
      return emitPlace({ ok: false, errorCode: "GENERATION_FAILED", error: "Failed to write password field." });
    }

    if (fields.passwords.length === 2) {
      const target2 = fields.passwords[1]!;
      let contextOk = false;
      try {
        const recheckOrigin = currentCanonicalHttpsOrigin();
        const recheckFields = fieldsFor(fields.form, dom);
        const accountOk = recheckFields !== null && sameFields(fields, recheckFields) &&
          (request.mode === "create"
            ? (recheckFields.account !== null && typeof dom.value(recheckFields.account) === "string" && valueOf(recheckFields.account, dom) === request.account)
            : (recheckFields.account === null || (typeof dom.value(recheckFields.account) === "string" && valueOf(recheckFields.account, dom) === request.account)));
        const ml2 = maxLengthOf(target2);
        contextOk = Date.now() < request.fillDeadlineMs && Date.now() < request.expiresAt &&
          window.top === window && visibility?.call(document) === "visible" &&
          recheckOrigin === request.origin &&
          dom.connected(fields.form) && dom.connected(target2) &&
          visible(target2, dom) && isRequiredAndEmpty(target2) &&
          (ml2 < 0 || ml2 >= request.policyLength) && accountOk &&
          formSupportsGenerationSubmission(fields.form, dom);
      } catch { contextOk = false; }

      if (!contextOk) {
        armed?.timer.cancel();
        armed = null;
        showIndicator(target1, "LocalPass partially filled. Clear password fields before retrying.");
        return emitPlace({
          ok: false,
          partiallyFilled: true,
          errorCode: "PARTIALLY_FILLED",
          error: "Confirmation field validation failed after first write. Clear password fields before retrying.",
        });
      }
      try {
        dom.setValue(target2, pw);
      } catch {
        armed?.timer.cancel();
        armed = null;
        showIndicator(target1, "LocalPass partially filled. Clear password fields before retrying.");
        return emitPlace({
          ok: false,
          partiallyFilled: true,
          errorCode: "PARTIALLY_FILLED",
          error: "Failed to write confirmation password field. Clear password fields before retrying.",
        });
      }
    }

    for (const field of fields.passwords) {
      dom.dispatch(field, "input");
      dom.dispatch(field, "change");
    }

    armed?.timer.cancel();
    const armRequest: SaveArm = {
      type: "LOCALPASS_SAVE_ARM",
      operationId: request.operationId,
      origin: request.origin,
      mode: request.mode,
      account: request.account,
      expiresAt: request.expiresAt,
    };
    const snapshot: Armed = {
      dom,
      request: armRequest,
      fields,
      expired: false,
      used: false,
      generatedMode: true,
      timer: scheduleDeadline(() => {
        if (armed === snapshot) {
          snapshot.expired = true;
          showIndicator(snapshot.fields.passwords[0]!, "LocalPass save unavailable");
        }
      }, request.expiresAt),
    };
    armed = snapshot;
    showIndicator(snapshot.fields.passwords[0]!, "LocalPass filled generated password. Submit to save.");
    return emitPlace({ ok: true });
  } finally {
    pw = "";
  }
}

export function handleSaveContentMessage(
  message: unknown,
  dom: DomAccessAdapter | null = createNativeDomAccess(document),
  onTransition?: ExtensionTransitionObserver
): { ok: boolean } | GenFillAck | null {
  const observer = onTransition ?? saveContentObserver;
  if (!message || typeof message !== "object") return null;
  const type = (message as { type?: unknown }).type;
  if (!dom) {
    if (type === "LOCALPASS_GEN_PLACE") (message as GenPlaceMessage).password = "";
    return typeof type === "string" && (type.startsWith("LOCALPASS_SAVE_") || type.startsWith("LOCALPASS_GEN_"))
      ? { ok: false } : null;
  }
  if (type === "LOCALPASS_SAVE_DISARM" || type === "LOCALPASS_GEN_DISARM") {
    const opId = (message as { operationId?: unknown }).operationId;
    if (type === "LOCALPASS_GEN_DISARM" && typeof opId === "string" && opId) {
      consumedGenOperations.add(opId);
    }
    if (armed && opId === armed.request.operationId) {
      armed.expired = true;
      armed.timer.cancel();
      showIndicator(armed.fields.passwords[0]!, "LocalPass save unavailable");
    }
    observer?.({ kind: "content_save_disarmed", isGeneration: type === "LOCALPASS_GEN_DISARM" });
    return { ok: true };
  }
  if (type === "LOCALPASS_GEN_PREFLIGHT") {
    return handleGenPreflight(message as GenPreflightMessage, dom, observer);
  }
  if (type === "LOCALPASS_GEN_PLACE") {
    return handleGenPlace(message as GenPlaceMessage, dom, observer);
  }
  if (type !== "LOCALPASS_SAVE_ARM") return null;
  const request = message as SaveArm;
  const originTag = sanitizeOriginTag(request.origin);
  if (window.top !== window || currentCanonicalHttpsOrigin() !== request.origin || !request.origin.startsWith("https://") ||
      typeof request.operationId !== "string" || !["create", "replace"].includes(request.mode) ||
      typeof request.expiresAt !== "number" || request.expiresAt <= Date.now()) {
    observer?.({ kind: "content_save_armed", accepted: false, mode: String(request.mode), originTag });
    return { ok: false };
  }
  const forms = Array.from(Document.prototype.querySelectorAll.call(document, "form")) as HTMLFormElement[];
  const candidates = forms.map((form) => fieldsFor(form, dom)).filter((fields): fields is FormFields => fields !== null &&
    (request.mode === "replace" || fields.account !== null));
  if (candidates.length !== 1) {
    observer?.({ kind: "content_save_armed", accepted: false, mode: request.mode, originTag });
    return { ok: false };
  }
  armed?.timer.cancel();
  const snapshot: Armed = { dom, request, fields: candidates[0]!, expired: false, used: false, generatedMode: false,
    timer: scheduleDeadline(() => {
      if (armed === snapshot) { snapshot.expired = true; showIndicator(snapshot.fields.passwords[0]!, "LocalPass save unavailable"); }
    }, request.expiresAt) };
  armed = snapshot;
  showIndicator(snapshot.fields.passwords[0]!, "LocalPass save ready");
  observer?.({ kind: "content_save_armed", accepted: true, mode: request.mode, originTag });
  return { ok: true };
}
