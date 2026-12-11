/** Native DOM operations used by content scripts. Adapters can be supplied by tests. */
export interface DomAccessAdapter {
  connected(node: Node): boolean;
  parent(node: Node): Node | null;
  slot(element: Element): Node | null;
  host(root: Node): Node | null;
  isElement(node: Node): node is Element;
  style(element: Element): CSSStyleDeclaration;
  rect(element: Element): DOMRect;
  metrics(element: Element): { width: number; height: number; left: number; top: number; offsetWidth: number; offsetHeight: number };
  hidden(element: Element): boolean;
  inert(element: Element): boolean;
  viewport(): { width: number; height: number };
  queryInputs(scope: Document | Element): readonly HTMLInputElement[];
  matches(element: Element, selector: string): boolean;
  closest(element: Element, selector: string): Element | null;
  form(input: HTMLInputElement): HTMLFormElement | null;
  buttonForm(button: HTMLButtonElement): HTMLFormElement | null;
  buttonType(button: HTMLButtonElement): string;
  inputs(form: HTMLFormElement): readonly HTMLInputElement[];
  active(root: Document | ShadowRoot): Element | null;
  shadow(element: Element): ShadowRoot | null;
  type(input: HTMLInputElement): string;
  disabled(input: HTMLInputElement): boolean;
  readOnly(input: HTMLInputElement): boolean;
  attribute(element: Element, name: string): string | null;
  value(input: HTMLInputElement): string;
  setValue(input: HTMLInputElement, value: string): void;
  dispatch(input: HTMLInputElement, type: string): void;
}

const realmCache = new WeakMap<Window, DomAccessAdapter | null>();

export function createNativeDomAccess(doc: Document): DomAccessAdapter | null {
  const view = doc.defaultView as (Window & typeof globalThis) | null;
  if (!view) return null;
  if (realmCache.has(view)) return realmCache.get(view) ?? null;
  try {
    const getter = (prototype: object, name: string): ((this: unknown) => unknown) => {
      const get = Object.getOwnPropertyDescriptor(prototype, name)?.get;
      if (!get) throw new Error(`Missing DOM getter: ${name}`);
      return get;
    };
    const type = getter(view.HTMLInputElement.prototype, "type");
    const disabled = getter(view.HTMLInputElement.prototype, "disabled");
    const readOnly = getter(view.HTMLInputElement.prototype, "readOnly");
    const attribute = view.Element.prototype.getAttribute;
    const form = getter(view.HTMLInputElement.prototype, "form");
    const buttonForm = getter(view.HTMLButtonElement.prototype, "form");
    const buttonType = getter(view.HTMLButtonElement.prototype, "type");
    const elements = getter(view.HTMLFormElement.prototype, "elements");
    const value = Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, "value");
    if (!value?.get || !value.set) throw new Error("Missing input value descriptor");
    const connected = getter(view.Node.prototype, "isConnected");
    const parent = getter(view.Node.prototype, "parentNode");
    const slot = getter(view.Element.prototype, "assignedSlot");
    const host = getter(view.ShadowRoot.prototype, "host");
    const shadow = getter(view.Element.prototype, "shadowRoot");
    const docActive = getter(view.Document.prototype, "activeElement");
    const shadowActive = getter(view.ShadowRoot.prototype, "activeElement");
    const hidden = getter(view.HTMLElement.prototype, "hidden");
    const inert = getter(view.HTMLElement.prototype, "inert");
    const clientWidth = getter(view.Element.prototype, "clientWidth");
    const clientHeight = getter(view.Element.prototype, "clientHeight");
    const clientLeft = getter(view.Element.prototype, "clientLeft");
    const clientTop = getter(view.Element.prototype, "clientTop");
    const offsetWidth = getter(view.HTMLElement.prototype, "offsetWidth");
    const offsetHeight = getter(view.HTMLElement.prototype, "offsetHeight");
    const queryDocument = view.Document.prototype.querySelectorAll;
    const queryElement = view.Element.prototype.querySelectorAll;
    const matches = view.Element.prototype.matches;
    const closest = view.Element.prototype.closest;
    const rect = view.Element.prototype.getBoundingClientRect;
    const computed = view.getComputedStyle.bind(view);
    const dispatch = view.EventTarget.prototype.dispatchEvent;
    const EventCtor = view.Event;
    const adapter: DomAccessAdapter = {
      connected: (node) => connected.call(node) === true,
      parent: (node) => parent.call(node) as Node | null,
      slot: (element) => slot.call(element) as Node | null,
      host: (root) => root instanceof view.ShadowRoot ? host.call(root) as Node : null,
      isElement: (node): node is Element => node instanceof view.Element,
      style: (element) => computed(element),
      rect: (element) => rect.call(element),
      metrics: (element) => ({ width: Number(clientWidth.call(element)), height: Number(clientHeight.call(element)),
        left: Number(clientLeft.call(element)), top: Number(clientTop.call(element)),
        offsetWidth: element instanceof view.HTMLElement ? Number(offsetWidth.call(element)) : rect.call(element).width,
        offsetHeight: element instanceof view.HTMLElement ? Number(offsetHeight.call(element)) : rect.call(element).height }),
      hidden: (element) => element instanceof view.HTMLElement && Boolean(hidden.call(element)),
      inert: (element) => element instanceof view.HTMLElement && inert.call(element) === true,
      viewport: () => ({ width: view.innerWidth, height: view.innerHeight }),
      queryInputs: (scope) => Array.from(scope instanceof view.Document ? queryDocument.call(scope, "input") : queryElement.call(scope, "input"))
        .filter((element): element is HTMLInputElement => element instanceof view.HTMLInputElement),
      matches: (element, selector) => matches.call(element, selector),
      closest: (element, selector) => closest.call(element, selector),
      form: (input) => form.call(input) as HTMLFormElement | null,
      buttonForm: (button) => buttonForm.call(button) as HTMLFormElement | null,
      buttonType: (button) => buttonType.call(button) as string,
      inputs: (target) => Array.from(elements.call(target) as HTMLFormControlsCollection)
        .filter((element): element is HTMLInputElement => element instanceof view.HTMLInputElement),
      active: (root) => (root instanceof view.Document ? docActive.call(root) : shadowActive.call(root)) as Element | null,
      shadow: (element) => shadow.call(element) as ShadowRoot | null,
      type: (input) => type.call(input) as string,
      disabled: (input) => disabled.call(input) as boolean,
      readOnly: (input) => readOnly.call(input) as boolean,
      attribute: (element, name) => attribute.call(element, name),
      value: (input) => value.get!.call(input) as string,
      setValue: (input, next) => { value.set!.call(input, next); },
      dispatch: (input, type) => { dispatch.call(input, new EventCtor(type, { bubbles: true, composed: true })); },
    };
    realmCache.set(view, adapter);
    return adapter;
  } catch {
    realmCache.set(view, null);
    return null;
  }
}

export function getInputForm(input: HTMLInputElement, dom: DomAccessAdapter): HTMLFormElement | null {
  return dom.form(input);
}
export function getFormInputs(form: HTMLFormElement, dom: DomAccessAdapter): readonly HTMLInputElement[] {
  try { return dom.inputs(form); } catch { return []; }
}
export function getDeepActiveElement(doc: Document, dom: DomAccessAdapter): Element | null {
  try {
    let active = dom.active(doc);
    const seen = new Set<Element>();
    while (active) {
      if (seen.has(active)) throw new Error("Cyclic focus chain.");
      seen.add(active);
      const shadow = dom.shadow(active);
      if (!shadow) break;
      const next = dom.active(shadow);
      if (!next) break;
      active = next;
    }
    return active;
  } catch { throw new Error("Cannot determine active element."); }
}

function opacityFilter(filter: string): number | null {
  if (filter === "none") return 1;
  let total = 1;
  let rest = filter.trim();
  while (rest) {
    const match = /^opacity\(\s*(\d*\.?\d+)(%)?\s*\)\s*/i.exec(rest);
    if (!match || !match[1]) return null;
    const amount = Number(match[1]) / (match[2] ? 100 : 1);
    if (!Number.isFinite(amount) || amount < 0) return null;
    total *= Math.min(1, amount);
    rest = rest.slice(match[0].length);
  }
  return total;
}

function establishesContainingBlock(style: CSSStyleDeclaration, fixed: boolean): boolean {
  const change = style.willChange || "auto";
  return (!fixed && style.position !== "static") ||
    [style.transform, style.translate, style.rotate, style.scale, style.perspective,
      style.filter, style.backdropFilter].some((value) => value && value !== "none") ||
    /(?:layout|paint|strict|content)/.test(style.contain) ||
    Boolean(style.containerType && style.containerType !== "normal") ||
    Boolean(style.offsetPath && style.offsetPath !== "none") ||
    /(?:transform|perspective|filter|contain|translate|scale|rotate|offset-path)/.test(change);
}

export function isTrulyVisible(input: HTMLInputElement, dom: DomAccessAdapter): boolean {
  try {
    if (!dom.connected(input)) return false;
    const viewport = dom.viewport();
    if (!Number.isFinite(viewport.width) || !Number.isFinite(viewport.height) || viewport.width <= 0 || viewport.height <= 0) return false;
    const rect = dom.rect(input);
    let left = Math.max(0, rect.left), top = Math.max(0, rect.top);
    let right = Math.min(viewport.width, rect.right), bottom = Math.min(viewport.height, rect.bottom);
    if (![left, top, right, bottom, rect.width, rect.height].every(Number.isFinite)) return false;
    let opacity = 1;
    let positioning: "absolute" | "fixed" | null = null;
    let node: Node | null = input;
    const visited = new Set<Node>();
    let first = true;
    while (node) {
      if (visited.has(node)) return false;
      visited.add(node);
      if (dom.isElement(node)) {
        const style = dom.style(node);
        if (dom.hidden(node) || dom.inert(node) || style.display === "none" || style.contentVisibility === "hidden" ||
            style.clipPath !== "none" || (style.clip && style.clip !== "auto" && style.clip !== "none") ||
            (first && style.visibility !== "visible")) return false;
        const alpha = Number(style.opacity);
        const filter = opacityFilter(style.filter);
        if (!Number.isFinite(alpha) || alpha < 0 || filter === null) return false;
        opacity *= Math.min(1, alpha) * filter;
        if (opacity < 0.1) return false;
        const containing = positioning !== null && establishesContainingBlock(style, positioning === "fixed");
        if (containing) positioning = null;
        if (!first && positioning === null) {
          const clipX = /^(auto|scroll|hidden|clip)$/.test(style.overflowX);
          const clipY = /^(auto|scroll|hidden|clip)$/.test(style.overflowY);
          if (clipX || clipY) {
            if (style.transform !== "none" && !/^matrix\([^,]+,\s*0,\s*0,/.test(style.transform)) return false;
            const box = dom.rect(node), m = dom.metrics(node);
            if (![box.left, box.top, box.right, box.bottom, box.width, box.height, m.width, m.height,
              m.left, m.top, m.offsetWidth, m.offsetHeight].every(Number.isFinite) ||
              m.width <= 0 || m.height <= 0 || m.offsetWidth <= 0 || m.offsetHeight <= 0) return false;
            const sx = box.width / m.offsetWidth, sy = box.height / m.offsetHeight;
            const x = box.left + m.left * sx, y = box.top + m.top * sy;
            if (clipX) { left = Math.max(left, box.left, x); right = Math.min(right, box.right, x + m.width * sx); }
            if (clipY) { top = Math.max(top, box.top, y); bottom = Math.min(bottom, box.bottom, y + m.height * sy); }
          }
        }
        if (style.position === "absolute" || style.position === "fixed") positioning = style.position;
        first = false;
        node = dom.slot(node) ?? dom.parent(node);
      } else {
        node = dom.host(node) ?? dom.parent(node);
      }
    }
    return right - left >= 20 && bottom - top >= 10;
  } catch { return false; }
}
