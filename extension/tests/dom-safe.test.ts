import assert from "node:assert/strict";
import test from "node:test";
import { createNativeDomAccess, getFormInputs, getInputForm, isTrulyVisible, type DomAccessAdapter } from "../src/content/dom-safe.js";

function visibilityFixture() {
  const input = {} as HTMLInputElement;
  const ancestor = {} as Element;
  const nodes = new Set<Node>([input, ancestor]);
  const styles = new Map<Element, Partial<CSSStyleDeclaration>>();
  const defaults = { display: "block", visibility: "visible", opacity: "1", filter: "none", clipPath: "none",
    contentVisibility: "visible", position: "static", overflowX: "visible", overflowY: "visible", transform: "none",
    translate: "none", rotate: "none", scale: "none", perspective: "none", backdropFilter: "none", contain: "none", willChange: "auto" };
  let width = 100;
  const dom: DomAccessAdapter = {
    connected: () => true, parent: (node) => node === input ? ancestor : null, slot: () => null, host: () => null,
    isElement: (node): node is Element => nodes.has(node),
    style: (node) => ({ ...defaults, ...styles.get(node) }) as CSSStyleDeclaration,
    rect: () => ({ left: 0, top: 0, right: width, bottom: 40, width, height: 40 }) as DOMRect,
    metrics: () => ({ width: 100, height: 40, left: 0, top: 0, offsetWidth: 100, offsetHeight: 40 }),
    hidden: () => false, inert: () => false, viewport: () => ({ width: 500, height: 500 }),
    queryInputs: () => [], matches: () => false, closest: () => null,
    form: () => null, buttonForm: () => null, buttonType: () => "submit", inputs: () => [], active: () => null, shadow: () => null,
    type: () => "password", disabled: () => false, readOnly: () => false, attribute: () => null,
    value: () => "", setValue: () => undefined, dispatch: () => undefined,
  };
  return { input, ancestor, dom, styles, setWidth: (next: number) => { width = next; } };
}

test("visibility enforces viewport bounds and cumulative opacity", () => {
  const f = visibilityFixture();
  assert.equal(isTrulyVisible(f.input, f.dom), true);
  f.styles.set(f.ancestor, { opacity: "0.2", filter: "opacity(40%)" });
  assert.equal(isTrulyVisible(f.input, f.dom), false);
  f.styles.clear();
  f.setWidth(19);
  assert.equal(isTrulyVisible(f.input, f.dom), false);
});

test("visibility rejects malformed composed trees and permits visibility override", () => {
  const f = visibilityFixture();
  f.styles.set(f.ancestor, { visibility: "hidden" });
  assert.equal(isTrulyVisible(f.input, f.dom), true);
  f.dom.parent = () => f.input;
  assert.equal(isTrulyVisible(f.input, f.dom), false);
});

test("visibility is monotonic as the visible width shrinks", () => {
  let seed = 0x64;
  const random = (): number => {
    seed = (seed + 0x6d2b79f5) | 0;
    let value = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    value ^= value + Math.imul(value ^ (value >>> 7), 61 | value);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
  const f = visibilityFixture();
  for (let i = 0; i < 300; i++) {
    const wider = random() * 600;
    const narrower = random() * wider;
    f.setWidth(wider);
    const wideVisible = isTrulyVisible(f.input, f.dom);
    f.setWidth(narrower);
    const narrowVisible = isTrulyVisible(f.input, f.dom);
    assert.equal(narrowVisible && !wideVisible, false);
    assert.equal(narrowVisible, narrower >= 20);
  }
});

test("visibility rejects hidden painting and empty overflow clips", () => {
  const f = visibilityFixture();
  for (const style of [
    { opacity: "0.01" }, { filter: "opacity(1%)" }, { clipPath: "inset(100%)" },
    { contentVisibility: "hidden" }, { filter: "blur(1px)" },
  ]) {
    f.styles.set(f.ancestor, style);
    assert.equal(isTrulyVisible(f.input, f.dom), false);
  }
  f.styles.set(f.ancestor, { overflowX: "hidden" });
  f.dom.metrics = () => ({ width: 0, height: 40, left: 0, top: 0, offsetWidth: 100, offsetHeight: 40 });
  assert.equal(isTrulyVisible(f.input, f.dom), false);
});

test("visibility rejects disconnected and off-screen inputs", () => {
  const f = visibilityFixture();
  f.dom.connected = () => false;
  assert.equal(isTrulyVisible(f.input, f.dom), false);
  f.dom.connected = () => true;
  f.dom.rect = () => ({ left: -200, top: 0, right: -100, bottom: 40, width: 100, height: 40 }) as DOMRect;
  assert.equal(isTrulyVisible(f.input, f.dom), false);
});

test("native realm descriptors resist clobbering and enforce composed visibility", () => {
  class RealmEventTarget { dispatchEvent(_event: unknown): boolean { return true; } }
  class RealmNode extends RealmEventTarget {
    _parent: RealmNode | null = null;
    get parentNode(): RealmNode | null { return this._parent; }
    get isConnected(): boolean { return true; }
  }
  const baseStyle = { display: "block", visibility: "visible", opacity: "1", filter: "none", clipPath: "none", clip: "auto",
    contentVisibility: "visible", position: "static", overflowX: "visible", overflowY: "visible", transform: "none",
    translate: "none", rotate: "none", scale: "none", perspective: "none", backdropFilter: "none", contain: "none",
    containerType: "normal", offsetPath: "none", willChange: "auto" };
  class RealmElement extends RealmNode {
    _style = { ...baseStyle }; _clientWidth = 100; _clientHeight = 30;
    get assignedSlot(): null { return null; }
    get shadowRoot(): null { return null; }
    get clientWidth(): number { return this._clientWidth; }
    get clientHeight(): number { return this._clientHeight; }
    get clientLeft(): number { return 0; }
    get clientTop(): number { return 0; }
    getBoundingClientRect() { return { left: 0, top: 0, right: 100, bottom: 30, width: 100, height: 30 }; }
    getAttribute(): null { return null; }
    querySelectorAll(): RealmElement[] { return []; }
    matches(): boolean { return false; }
    closest(): null { return null; }
  }
  class RealmHTMLElement extends RealmElement {
    _hidden: boolean | string = false;
    get hidden(): boolean | string { return this._hidden; }
    get inert(): boolean { return false; }
    get offsetWidth(): number { if (!(this instanceof RealmHTMLElement)) throw new TypeError("Illegal invocation"); return 100; }
    get offsetHeight(): number { if (!(this instanceof RealmHTMLElement)) throw new TypeError("Illegal invocation"); return 30; }
  }
  class RealmInput extends RealmHTMLElement {
    _form: RealmForm | null = null; _value = "";
    get form(): RealmForm | null { return this._form; }
    get type(): string { return "password"; }
    get disabled(): boolean { return false; }
    get readOnly(): boolean { return false; }
    get value(): string { return this._value; }
    set value(value: string) { this._value = value; }
  }
  class RealmForm extends RealmHTMLElement { _controls: RealmInput[] = []; get elements(): RealmInput[] { return this._controls; } }
  class RealmButton extends RealmHTMLElement { get form(): null { return null; } get type(): string { return "submit"; } }
  class RealmSvg extends RealmElement {}
  class RealmShadow extends RealmNode { get host(): null { return null; } get activeElement(): null { return null; } }
  class RealmDocument extends RealmNode {
    defaultView: unknown;
    get activeElement(): null { return null; }
    querySelectorAll(): RealmElement[] { return []; }
  }
  const doc = new RealmDocument();
  const view = { Node: RealmNode, Element: RealmElement, HTMLElement: RealmHTMLElement, HTMLInputElement: RealmInput,
    HTMLFormElement: RealmForm, HTMLButtonElement: RealmButton, ShadowRoot: RealmShadow, Document: RealmDocument,
    EventTarget: RealmEventTarget, Event: class { constructor(_type: string, _init: unknown) {} },
    getComputedStyle: (element: RealmElement) => element._style, innerWidth: 500, innerHeight: 500 };
  doc.defaultView = view;
  const dom = createNativeDomAccess(doc as unknown as Document);
  assert.ok(dom);
  assert.equal(createNativeDomAccess(doc as unknown as Document), dom);
  const form = new RealmForm(), input = new RealmInput(), svg = new RealmSvg();
  form._controls = [input]; input._form = form; input._parent = svg; svg._parent = form;
  Object.defineProperty(form, "elements", { value: "clobbered" });
  Object.defineProperty(form, "isConnected", { value: false });
  Object.defineProperty(input, "value", { set: () => { throw new Error("clobbered setter"); } });
  assert.equal(getInputForm(input as unknown as HTMLInputElement, dom), form as unknown as HTMLFormElement);
  assert.deepEqual(getFormInputs(form as unknown as HTMLFormElement, dom), [input]);
  assert.equal(dom.connected(form as unknown as Node), true);
  dom.setValue(input as unknown as HTMLInputElement, "value");
  assert.equal(dom.value(input as unknown as HTMLInputElement), "value");
  assert.equal(dom.metrics(svg as unknown as Element).offsetWidth, 100);
  assert.equal(isTrulyVisible(input as unknown as HTMLInputElement, dom), true);
  form._hidden = "until-found";
  assert.equal(isTrulyVisible(input as unknown as HTMLInputElement, dom), false);
  form._hidden = false;
  input._style.clip = "rect(0px, 0px, 0px, 0px)";
  assert.equal(isTrulyVisible(input as unknown as HTMLInputElement, dom), false);
  input._style.clip = "auto";
  input._style.position = "fixed";
  svg._style.containerType = "inline-size";
  svg._style.overflowX = "hidden";
  svg._clientWidth = 0;
  assert.equal(isTrulyVisible(input as unknown as HTMLInputElement, dom), false);
});

test("fixed-position containing block creators apply overflow clipping", () => {
  const f = visibilityFixture();
  f.styles.set(f.input, { position: "fixed" });
  f.dom.metrics = () => ({ width: 0, height: 40, left: 0, top: 0, offsetWidth: 100, offsetHeight: 40 });
  for (const creator of [
    { containerType: "inline-size" }, { offsetPath: "path('M 0 0')" },
    { willChange: "translate" }, { willChange: "scale" }, { willChange: "rotate" }, { willChange: "offset-path" },
  ]) {
    f.styles.set(f.ancestor, { overflowX: "hidden", ...creator });
    assert.equal(isTrulyVisible(f.input, f.dom), false);
  }
});
