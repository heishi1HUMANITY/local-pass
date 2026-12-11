import type { DomAccessAdapter } from "../src/content/dom-safe.js";
import type { InputSetterContext } from "../src/content-core.js";

/** Adapter for the deliberately lightweight fixtures used by the Node harnesses. */
export function mockDom(doc: Document, ctx?: InputSetterContext): DomAccessAdapter {
  const anyDoc = doc as unknown as { activeElement?: Element | null; defaultView?: { getComputedStyle?: (node: Element) => Partial<CSSStyleDeclaration> } };
  const styleDefaults = { display: "block", visibility: "visible", opacity: "1", filter: "none", clipPath: "none",
    contentVisibility: "visible", position: "static", overflowX: "visible", overflowY: "visible", transform: "none",
    translate: "none", rotate: "none", scale: "none", perspective: "none", backdropFilter: "none", contain: "none", willChange: "auto" };
  return {
    connected: (node) => (node as Node & { isConnected?: boolean }).isConnected !== false,
    parent: (node) => (node as Node & { parentElement?: Node | null }).parentElement ?? node.parentNode ?? null,
    slot: () => null, host: () => null, isElement: (node): node is Element => node !== null,
    style: (element) => {
      const own = element as Element & { ownerDocument?: { defaultView?: { getComputedStyle?: (node: Element) => Partial<CSSStyleDeclaration> } }; _style?: Partial<CSSStyleDeclaration> };
      const computed = own.ownerDocument?.defaultView?.getComputedStyle ?? anyDoc.defaultView?.getComputedStyle;
      return { ...styleDefaults, ...(computed?.(element) ?? own._style ?? {}) } as CSSStyleDeclaration;
    },
    rect: (element) => {
      const r = element.getBoundingClientRect();
      const left = r.left ?? 0, top = r.top ?? 0;
      return { ...r, left, top, right: r.right ?? left + r.width, bottom: r.bottom ?? top + r.height } as DOMRect;
    },
    metrics: (element) => { const r = element.getBoundingClientRect(); return { width: r.width, height: r.height, left: 0, top: 0, offsetWidth: r.width, offsetHeight: r.height }; },
    hidden: (element) => (element as HTMLElement).hidden === true, inert: (element) => (element as HTMLElement).inert === true,
    viewport: () => ({ width: 2000, height: 2000 }),
    queryInputs: (scope) => Array.from(scope.querySelectorAll("input")),
    matches: (element, selector) => (selector === "div" && element.tagName === "DIV") || (element.matches?.(selector) ?? false),
    closest: (element, selector) => element.closest?.(selector) ?? null,
    form: (input) => input.form, buttonForm: (button) => button.form, buttonType: (button) => button.type,
    inputs: (form) => Array.from((form.elements ?? form.querySelectorAll("input")) as HTMLFormControlsCollection).filter((item): item is HTMLInputElement => !item.tagName || item.tagName.toLowerCase() === "input"),
    active: () => anyDoc.activeElement ?? null, shadow: () => null,
    type: (input) => input.type, disabled: (input) => input.disabled, readOnly: (input) => input.readOnly,
    attribute: (element, name) => element.getAttribute(name), value: (input) => input.value,
    setValue: (input, value) => { if (ctx?.valueSetter) ctx.valueSetter.call(input, value); else input.value = value; },
    dispatch: (input, type) => { const Ctor = ctx?.EventCtor ?? Event; input.dispatchEvent(new Ctor(type, { bubbles: true, composed: true })); },
  };
}
