import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import {
  createConfirmModalController,
  createPickerModalController,
  handleDialogTabKey,
  isBackdropClick,
  restoreFocus,
} from "../src/popup/modal-dialog.js";

class FakeElement {
  tagName: string;
  id = "";
  className = "";
  textContent: string | null = "";
  type = "";
  disabled = false;
  isConnected = true;
  tabIndex = 0;
  children: FakeElement[] = [];
  attrs = new Map<string, string>();
  hiddenAncestor = false;
  rect = { left: 16, top: 80, right: 352, bottom: 320, width: 336, height: 240 };
  private listeners = new Map<string, Set<(ev: unknown) => void>>();
  private doc: FakeDocument;

  constructor(tagName: string, doc: FakeDocument) {
    this.tagName = tagName.toUpperCase();
    this.doc = doc;
  }

  addEventListener(type: string, fn: (ev: unknown) => void): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(fn);
  }

  removeEventListener(type: string, fn: (ev: unknown) => void): void {
    this.listeners.get(type)?.delete(fn);
  }

  dispatch(type: string, event: Record<string, unknown> = {}): { defaultPrevented: boolean } {
    let defaultPrevented = false;
    const ev = {
      target: this,
      isTrusted: true,
      preventDefault: () => {
        defaultPrevented = true;
      },
      ...event,
    };
    for (const fn of Array.from(this.listeners.get(type) ?? [])) {
      fn(ev);
    }
    return { defaultPrevented };
  }

  appendChild(child: FakeElement): FakeElement {
    this.children.push(child);
    return child;
  }

  replaceChildren(...nodes: FakeElement[]): void {
    this.children = [...nodes];
  }

  focus(): void {
    this.doc.activeElement = this;
  }

  closest(selector: string): FakeElement | null {
    if (selector === ".hidden" && (this.hiddenAncestor || this.className.split(/\s+/).includes("hidden"))) {
      return this;
    }
    return null;
  }

  getBoundingClientRect(): DOMRect {
    return this.rect as DOMRect;
  }

  hasAttribute(name: string): boolean {
    return this.attrs.has(name);
  }

  setAttribute(name: string, value: string): void {
    this.attrs.set(name, value);
    if (name === "tabindex") {
      this.tabIndex = Number.parseInt(value, 10);
    }
  }
}

class FakeDialogElement extends FakeElement {
  open = false;
  showModalCalls = 0;
  closeCalls = 0;

  showModal(): void {
    if (this.open) {
      throw new Error("InvalidStateError: dialog is already open");
    }
    this.open = true;
    this.showModalCalls += 1;
  }

  close(): void {
    if (!this.open) return;
    this.open = false;
    this.closeCalls += 1;
    this.dispatch("close");
  }
}

class FakeDocument {
  activeElement: FakeElement | null = null;
  byId = new Map<string, FakeElement>();
  activePane: FakeElement | null = null;

  createElement(tag: string): FakeElement {
    return new FakeElement(tag, this);
  }

  getElementById(id: string): FakeElement | null {
    return this.byId.get(id) ?? null;
  }

  querySelector(selector: string): FakeElement | null {
    if (selector === ".tab-pane:not(.hidden)") {
      return this.activePane;
    }
    return null;
  }
}

function installFakeHtmlElementGlobal(): () => void {
  const prev = (globalThis as { HTMLElement?: unknown }).HTMLElement;
  (globalThis as { HTMLElement?: unknown }).HTMLElement = FakeElement;
  return () => {
    (globalThis as { HTMLElement?: unknown }).HTMLElement = prev;
  };
}

test("isBackdropClick only returns true for clicks outside dialog rect targeting dialog", () => {
  const doc = new FakeDocument();
  const dialog = new FakeDialogElement("dialog", doc);
  const child = new FakeElement("div", doc);

  assert.equal(isBackdropClick(dialog, { target: child as unknown as EventTarget, clientX: 5, clientY: 5 }), false);
  assert.equal(isBackdropClick(dialog, { target: dialog as unknown as EventTarget, clientX: 100, clientY: 120 }), false);
  assert.equal(isBackdropClick(dialog, { target: dialog as unknown as EventTarget, clientX: 5, clientY: 120 }), true);
  assert.equal(isBackdropClick(dialog, { target: dialog as unknown as EventTarget, clientX: 360, clientY: 120 }), true);
  assert.equal(isBackdropClick(dialog, { target: dialog as unknown as EventTarget, clientX: 100, clientY: 10 }), true);
  assert.equal(isBackdropClick(dialog, { target: dialog as unknown as EventTarget, clientX: 100, clientY: 350 }), true);
});

test("picker modal opens via showModal, focuses first option, resolves selection, and restores focus", async () => {
  const restoreGlobal = installFakeHtmlElementGlobal();
  try {
    const doc = new FakeDocument();
    const trigger = new FakeElement("button", doc);
    trigger.focus();

    const dialog = new FakeDialogElement("dialog", doc);
    const titleEl = new FakeElement("h3", doc);
    const optionsEl = new FakeElement("div", doc);
    const cancelBtn = new FakeElement("button", doc);
    const closeXBtn = new FakeElement("button", doc);

    const openPicker = createPickerModalController(
      {
        dialog: dialog as unknown as HTMLDialogElement,
        titleEl: titleEl as unknown as HTMLElement,
        optionsEl: optionsEl as unknown as HTMLElement,
        cancelBtn: cancelBtn as unknown as HTMLButtonElement,
        closeXBtn: closeXBtn as unknown as HTMLButtonElement,
      },
      doc as unknown as Document
    );

    const promise = openPicker(
      "Phone",
      [
        { value: "", label: "Most recent phone" },
        { value: "phone-1", label: "Pixel 9" },
      ],
      "phone-1",
      "Cancel"
    );

    assert.equal(dialog.open, true);
    assert.equal(dialog.showModalCalls, 1);
    assert.equal(titleEl.textContent, "Phone");
    assert.equal(optionsEl.children.length, 2);
    assert.equal(doc.activeElement, optionsEl.children[0]);

    // Selecting empty string ("Most recent phone") resolves "" (not null)
    optionsEl.children[0]?.dispatch("click");
    const result = await promise;
    assert.equal(result, "");
    assert.equal(dialog.open, false);
    assert.equal(doc.activeElement, trigger);
  } finally {
    restoreGlobal();
  }
});

test("picker modal handles Escape cancel event and backdrop click without mutating state", async () => {
  const restoreGlobal = installFakeHtmlElementGlobal();
  try {
    const doc = new FakeDocument();
    const trigger = new FakeElement("button", doc);
    trigger.focus();

    const dialog = new FakeDialogElement("dialog", doc);
    const titleEl = new FakeElement("h3", doc);
    const optionsEl = new FakeElement("div", doc);
    const cancelBtn = new FakeElement("button", doc);
    const closeXBtn = new FakeElement("button", doc);

    const openPicker = createPickerModalController(
      {
        dialog: dialog as unknown as HTMLDialogElement,
        titleEl: titleEl as unknown as HTMLElement,
        optionsEl: optionsEl as unknown as HTMLElement,
        cancelBtn: cancelBtn as unknown as HTMLButtonElement,
        closeXBtn: closeXBtn as unknown as HTMLButtonElement,
      },
      doc as unknown as Document
    );

    // Escape via native cancel event
    const p1 = openPicker("Phone", [{ value: "p1", label: "Pixel" }], "", "Cancel");
    const cancelRes = dialog.dispatch("cancel");
    assert.equal(cancelRes.defaultPrevented, true);
    assert.equal(await p1, null);
    assert.equal(dialog.open, false);
    assert.equal(doc.activeElement, trigger);

    // Backdrop click outside dialog rect
    const p2 = openPicker("Phone", [{ value: "p1", label: "Pixel" }], "", "Cancel");
    dialog.dispatch("click", { target: dialog, clientX: 2, clientY: 2 });
    assert.equal(await p2, null);
    assert.equal(dialog.open, false);
    assert.equal(doc.activeElement, trigger);
  } finally {
    restoreGlobal();
  }
});

test("confirm modal focuses Cancel, enforces isTrusted on OK, handles Escape, and restores focus safely", async () => {
  const restoreGlobal = installFakeHtmlElementGlobal();
  try {
    const doc = new FakeDocument();
    const devicesHeading = new FakeElement("h2", doc);
    devicesHeading.id = "devices-heading";
    devicesHeading.tabIndex = -1;
    doc.byId.set("devices-heading", devicesHeading);

    const removeBtn = new FakeElement("button", doc);
    removeBtn.focus();

    const dialog = new FakeDialogElement("dialog", doc);
    const titleEl = new FakeElement("h3", doc);
    const descEl = new FakeElement("p", doc);
    const targetEl = new FakeElement("div", doc);
    const cancelBtn = new FakeElement("button", doc);
    const okBtn = new FakeElement("button", doc);

    const openConfirm = createConfirmModalController(
      {
        dialog: dialog as unknown as HTMLDialogElement,
        titleEl: titleEl as unknown as HTMLElement,
        descEl: descEl as unknown as HTMLElement,
        targetEl: targetEl as unknown as HTMLElement,
        cancelBtn: cancelBtn as unknown as HTMLButtonElement,
        okBtn: okBtn as unknown as HTMLButtonElement,
      },
      doc as unknown as Document
    );

    // Escape cancels and returns focus to trigger
    const pCancel = openConfirm("Remove device?", "Desc", "Pixel 9", "Remove", "Cancel");
    assert.equal(dialog.open, true);
    assert.equal(doc.activeElement, cancelBtn);
    dialog.dispatch("cancel");
    assert.equal(await pCancel, false);
    assert.equal(dialog.open, false);
    assert.equal(doc.activeElement, removeBtn);

    // Untrusted OK click is ignored; trusted OK click resolves true
    const pConfirm = openConfirm("Remove device?", "Desc", "Pixel 9", "Remove", "Cancel");
    okBtn.dispatch("click", { isTrusted: false });
    assert.equal(dialog.open, true);
    okBtn.dispatch("click", { isTrusted: true });
    assert.equal(await pConfirm, true);
    assert.equal(dialog.open, false);

    // After removeBtn is detached from DOM, restoreFocus falls back to #devices-heading
    removeBtn.isConnected = false;
    restoreFocus(removeBtn as unknown as HTMLElement, doc as unknown as Document);
    assert.equal(doc.activeElement, devicesHeading);
  } finally {
    restoreGlobal();
  }
});

test("handleDialogTabKey wraps Tab and Shift+Tab strictly within dialog focusables", () => {
  const doc = new FakeDocument();
  const first = new FakeElement("button", doc);
  const last = new FakeElement("button", doc);
  const dialog = {
    querySelectorAll: () => [first, last],
  };

  last.focus();
  let prevented = false;
  handleDialogTabKey(
    dialog as unknown as HTMLElement,
    { key: "Tab", shiftKey: false, preventDefault: () => { prevented = true; } },
    doc as unknown as Document
  );
  assert.equal(prevented, true);
  assert.equal(doc.activeElement, first);

  prevented = false;
  handleDialogTabKey(
    dialog as unknown as HTMLElement,
    { key: "Tab", shiftKey: true, preventDefault: () => { prevented = true; } },
    doc as unknown as Document
  );
  assert.equal(prevented, true);
  assert.equal(doc.activeElement, last);
});

test("popup.html and popup.css define native dialog elements with aria-labelledby and ::backdrop", () => {
  const html = readFileSync(path.resolve("src/popup/popup.html"), "utf8");
  const css = readFileSync(path.resolve("src/popup/popup.css"), "utf8");

  assert.match(html, /<dialog[^>]*id="picker-modal"[^>]*aria-labelledby="picker-title"/);
  assert.match(html, /<dialog[^>]*id="confirm-modal"[^>]*aria-labelledby="confirm-title"/);
  assert.match(html, /id="devices-heading"[^>]*tabindex="-1"/);
  assert.match(css, /dialog\.modal-dialog::backdrop/);
});
