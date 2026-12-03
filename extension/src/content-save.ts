import { permitsGesture, resolveSaveSubmission } from "./content-save-policy.js";
import { scheduleDeadline, type TimerHandle } from "./shared/timers.js";
import { utf8Length, type SaveArm, type SaveCandidate } from "./shared/save-protocol.js";

type FormFields = { form: HTMLFormElement; passwords: HTMLInputElement[]; account: HTMLInputElement | null };
type Armed = { request: SaveArm; fields: FormFields; expired: boolean; used: boolean; timer: TimerHandle };
let armed: Armed | null = null;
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
const inputForm = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "form")?.get;
const buttonForm = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "form")?.get;
const inputValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.get;
const inputType = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "type")?.get;
const inputDisabled = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "disabled")?.get;
const inputReadOnly = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "readOnly")?.get;
const documentUrl = Object.getOwnPropertyDescriptor(Document.prototype, "URL")?.get;
const visibility = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState")?.get;
const baseUri = Object.getOwnPropertyDescriptor(Node.prototype, "baseURI")?.get;
const connected = Object.getOwnPropertyDescriptor(Node.prototype, "isConnected")?.get;
const submitterGetter = Object.getOwnPropertyDescriptor(SubmitEvent.prototype, "submitter")?.get;
const formOf = (input: HTMLInputElement): HTMLFormElement | null => inputForm?.call(input) as HTMLFormElement | null ?? null;
const valueOf = (input: HTMLInputElement): string => String(inputValue?.call(input) ?? "");
const typeOf = (input: HTMLInputElement): string => String(inputType?.call(input) ?? "").toLowerCase();
const autocomplete = (input: HTMLInputElement): string[] => (attr(input, "autocomplete") ?? "").toLowerCase().split(/\s+/u);
function visible(input: HTMLInputElement): boolean {
  if (!inputDisabled || !inputReadOnly || inputDisabled.call(input) || inputReadOnly.call(input) || typeOf(input) === "hidden") return false;
  const rect = Element.prototype.getBoundingClientRect.call(input);
  const style = window.getComputedStyle(input);
  return rect.width > 0 && rect.height > 0 && style.display !== "none" && style.visibility === "visible" && style.opacity !== "0";
}
function fieldsFor(form: HTMLFormElement): FormFields | null {
  if (!inputForm || !inputValue || !inputType) return null;
  const inputs = Array.from(Document.prototype.querySelectorAll.call(document, "input")) as HTMLInputElement[];
  const own = inputs.filter((input) => formOf(input) === form && visible(input));
  const passwordFields = own.filter((input) => typeOf(input) === "password");
  const passwords = passwordFields.filter((input) => {
    const tokens = autocomplete(input);
    return tokens[tokens.length - 1] === "new-password" && !tokens.includes("current-password") && !tokens.includes("one-time-code");
  });
  if (passwords.length < 1 || passwords.length > 2 || passwordFields.some((input) =>
    !passwords.includes(input) && !autocomplete(input).includes("current-password"))) return null;
  const accounts = own.filter((input) => ["text", "email"].includes(typeOf(input)) &&
    (autocomplete(input).includes("username") || autocomplete(input).includes("email") || typeOf(input) === "email"));
  if (accounts.length > 1) return null;
  return { form, passwords, account: accounts[0] ?? null };
}
function sameFields(a: FormFields, b: FormFields | null): boolean {
  return b !== null && a.form === b.form && a.account === b.account && a.passwords.length === b.passwords.length &&
    a.passwords.every((value, index) => b.passwords[index] === value);
}
function formFromSubmitter(element: HTMLElement): HTMLFormElement | null {
  if (element instanceof HTMLButtonElement) return buttonForm?.call(element) as HTMLFormElement | null ?? null;
  if (element instanceof HTMLInputElement && ["submit", "image"].includes(typeOf(element))) return formOf(element);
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
function submissionDestination(event: SubmitEvent, form: HTMLFormElement, submitter: HTMLElement | null): string | null {
  const base = Document.prototype.querySelector.call(document, "base[target]");
  return resolveSaveSubmission({
    documentUrl: String(documentUrl?.call(document) ?? ""), baseUrl: String(baseUri?.call(document) ?? ""),
    formAction: attr(form, "action"), submitterAction: attribute(submitter, "formaction"),
    formMethod: attr(form, "method"), submitterMethod: attribute(submitter, "formmethod"),
    formTarget: attr(form, "target"), submitterTarget: attribute(submitter, "formtarget"),
    baseTarget: attribute(base, "target"), nativeDefaultPrevented: event.defaultPrevented,
  });
}
function abort(snapshot: Armed): void {
  snapshot.expired = true;
  snapshot.timer.cancel();
  showIndicator(snapshot.fields.passwords[0]!, "LocalPass did not save");
  void chrome.runtime.sendMessage({ type: "LOCALPASS_SAVE_ABORT", operationId: snapshot.request.operationId }).catch(() => undefined);
}
function capture(event: SubmitEvent, snapshot: Armed, submitter: HTMLElement | null): void {
  if (armed !== snapshot || snapshot.used || snapshot.expired || Date.now() >= snapshot.request.expiresAt ||
      window.top !== window || visibility?.call(document) !== "visible" || !Document.prototype.hasFocus.call(document) ||
      window.location.origin !== snapshot.request.origin || !connected?.call(snapshot.fields.form) ||
      !sameFields(snapshot.fields, fieldsFor(snapshot.fields.form))) return;
  const destination = submissionDestination(event, snapshot.fields.form, submitter);
  if (!destination) { abort(snapshot); return; }
  snapshot.used = true;
  snapshot.timer.cancel();
  showIndicator(snapshot.fields.passwords[0]!, "LocalPass: sending for phone review");
  const deadlineMs = Date.now() + 5000;
  const account = snapshot.fields.account ? valueOf(snapshot.fields.account) : snapshot.request.account;
  const accountLength = utf8Length(account);
  if (!account || accountLength === null || accountLength > 512 || Date.now() >= deadlineMs || (snapshot.request.mode === "replace" && account !== snapshot.request.account) ||
      (snapshot.request.mode === "create" && !snapshot.fields.account)) { abort(snapshot); return; }
  let password = valueOf(snapshot.fields.passwords[0]!);
  let confirmation = snapshot.fields.passwords[1] ? valueOf(snapshot.fields.passwords[1]) : password;
  const size = utf8Length(password);
  if (size === null || size < 1 || size > 1024 || password !== confirmation || Date.now() >= deadlineMs) { password = ""; confirmation = ""; abort(snapshot); return; }
  const message: SaveCandidate = { type: "LOCALPASS_SAVE_CANDIDATE", operationId: snapshot.request.operationId,
    username: account, password, destination, deadlineMs };
  let sent: Promise<unknown>;
  try { sent = chrome.runtime.sendMessage(message); } catch {
    message.password = ""; password = ""; confirmation = ""; abort(snapshot); return;
  }
  message.password = ""; password = ""; confirmation = "";
  void sent.then((value: unknown) => {
    const reply = value as { ok?: boolean; data?: { status?: string } } | undefined;
    if (!reply?.ok) showIndicator(snapshot.fields.passwords[0]!, "LocalPass save status unknown");
    else if (reply.data?.status === "DONE") showIndicator(snapshot.fields.passwords[0]!, "LocalPass saved after phone approval");
    else showIndicator(snapshot.fields.passwords[0]!, "LocalPass: waiting for phone review");
  }).catch(() => showIndicator(snapshot.fields.passwords[0]!, "LocalPass save status unknown"));
}

document.addEventListener("click", (event) => {
  if (!event.isTrusted || !(event.target instanceof Element)) return;
  const target = Element.prototype.closest.call(event.target, "button, input[type=submit], input[type=image]");
  if (!(target instanceof HTMLElement)) return;
  const form = formFromSubmitter(target);
  if (form) rememberGesture({ form, submitter: target, at: Date.now() });
}, true);
document.addEventListener("keydown", (event) => {
  if (!event.isTrusted || event.key !== "Enter" || !(event.target instanceof HTMLInputElement)) return;
  const form = formOf(event.target);
  if (form) rememberGesture({ form, submitter: null, at: Date.now() });
}, true);
document.addEventListener("submit", (event) => {
  const snapshot = armed;
  const recent = gesture;
  gesture = null;
  if (!(event instanceof SubmitEvent) || !snapshot || snapshot.used || !recent || !submitterGetter) return;
  const submitter = (submitterGetter.call(event) ?? null) as HTMLElement | null;
  if (!permitsGesture({ trustedSubmit: event.isTrusted, active: navigator.userActivation.isActive,
      sameForm: event.target === snapshot.fields.form && recent.form === snapshot.fields.form,
      matchingSubmitter: (!recent.submitter || recent.submitter === submitter) &&
        (!submitter || formFromSubmitter(submitter) === snapshot.fields.form),
      gestureAt: recent.at, now: Date.now() })) return;
  if (snapshot.expired || Date.now() >= snapshot.request.expiresAt) {
    if (event.cancelable) { event.preventDefault(); showUnavailable(); }
    return;
  }
  capture(event, snapshot, submitter);
}, false);

export function handleSaveContentMessage(message: unknown): { ok: boolean } | null {
  if (!message || typeof message !== "object") return null;
  const type = (message as { type?: unknown }).type;
  if (type === "LOCALPASS_SAVE_DISARM") {
    if (armed && (message as { operationId?: unknown }).operationId === armed.request.operationId) {
      armed.expired = true;
      armed.timer.cancel();
      showIndicator(armed.fields.passwords[0]!, "LocalPass save unavailable");
    }
    return { ok: true };
  }
  if (type !== "LOCALPASS_SAVE_ARM") return null;
  const request = message as SaveArm;
  if (window.top !== window || window.location.origin !== request.origin || !request.origin.startsWith("https://") ||
      typeof request.operationId !== "string" || !["create", "replace"].includes(request.mode) ||
      typeof request.expiresAt !== "number" || request.expiresAt <= Date.now()) return { ok: false };
  const forms = Array.from(Document.prototype.querySelectorAll.call(document, "form")) as HTMLFormElement[];
  const candidates = forms.map(fieldsFor).filter((fields): fields is FormFields => fields !== null &&
    (request.mode === "replace" || fields.account !== null));
  if (candidates.length !== 1) return { ok: false };
  armed?.timer.cancel();
  const snapshot: Armed = { request, fields: candidates[0]!, expired: false, used: false,
    timer: scheduleDeadline(() => {
      if (armed === snapshot) { snapshot.expired = true; showIndicator(snapshot.fields.passwords[0]!, "LocalPass save unavailable"); }
    }, request.expiresAt) };
  armed = snapshot;
  showIndicator(snapshot.fields.passwords[0]!, "LocalPass save ready");
  return { ok: true };
}
