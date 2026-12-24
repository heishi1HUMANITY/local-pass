export interface PickerOption {
  value: string;
  label: string;
}

export interface PickerModalElements {
  dialog: HTMLDialogElement;
  titleEl: HTMLElement;
  optionsEl: HTMLElement;
  cancelBtn: HTMLButtonElement;
  closeXBtn: HTMLButtonElement;
}

export interface ConfirmModalElements {
  dialog: HTMLDialogElement;
  titleEl: HTMLElement;
  descEl: HTMLElement;
  targetEl: HTMLElement;
  cancelBtn: HTMLButtonElement;
  okBtn: HTMLButtonElement;
}

export function isBackdropClick(
  dialog: Pick<HTMLDialogElement, "getBoundingClientRect">,
  event: Pick<MouseEvent, "target" | "clientX" | "clientY">
): boolean {
  if ((event.target as unknown) !== dialog) return false;
  const rect = dialog.getBoundingClientRect();
  return (
    event.clientX < rect.left ||
    event.clientX > rect.right ||
    event.clientY < rect.top ||
    event.clientY > rect.bottom
  );
}

function isFocusableTrigger(el: HTMLElement | null): el is HTMLElement {
  if (!el || !el.isConnected) return false;
  if ("disabled" in el && Boolean((el as HTMLButtonElement).disabled)) return false;
  if (typeof el.closest === "function" && el.closest(".hidden") !== null) return false;
  return true;
}

export function restoreFocus(
  trigger: HTMLElement | null,
  doc: Pick<Document, "getElementById" | "querySelector"> = document
): void {
  if (isFocusableTrigger(trigger)) {
    trigger.focus();
    return;
  }

  const devicesHeading = doc.getElementById("devices-heading");
  if (devicesHeading && isFocusableTrigger(devicesHeading)) {
    devicesHeading.focus();
    return;
  }

  const activePane = doc.querySelector<HTMLElement>(".tab-pane:not(.hidden)");
  if (activePane) {
    if (activePane.tabIndex < 0 && !activePane.hasAttribute("tabindex")) {
      activePane.setAttribute("tabindex", "-1");
    }
    activePane.focus();
  }
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function handleDialogTabKey(
  dialog: Pick<HTMLElement, "querySelectorAll">,
  event: Pick<KeyboardEvent, "key" | "shiftKey" | "preventDefault">,
  doc: Pick<Document, "activeElement"> = document
): void {
  if (event.key !== "Tab") return;
  const focusables = Array.from(dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => el.isConnected && (typeof el.closest !== "function" || el.closest(".hidden") === null)
  );
  if (focusables.length === 0) return;

  const first = focusables[0]!;
  const last = focusables[focusables.length - 1]!;
  const active = doc.activeElement as HTMLElement | null;

  if (event.shiftKey) {
    if (!active || active === first || !focusables.includes(active)) {
      event.preventDefault();
      last.focus();
    }
  } else if (!active || active === last || !focusables.includes(active)) {
    event.preventDefault();
    first.focus();
  }
}

export function createPickerModalController(
  els: PickerModalElements,
  doc: Document = document
): (
  title: string,
  options: PickerOption[],
  currentValue: string,
  cancelLabel: string
) => Promise<string | null> {
  let cancelActive: (() => void) | null = null;

  return (title, options, currentValue, cancelLabel) => {
    if (cancelActive) {
      cancelActive();
    }

    const trigger = doc.activeElement instanceof HTMLElement ? doc.activeElement : null;

    els.titleEl.textContent = title;
    els.cancelBtn.textContent = cancelLabel;
    els.optionsEl.replaceChildren();

    return new Promise<string | null>((resolve) => {
      let settled = false;

      const settle = (value: string | null) => {
        if (settled) return;
        settled = true;
        cancelActive = null;

        els.cancelBtn.removeEventListener("click", onCancelClick);
        els.closeXBtn.removeEventListener("click", onCancelClick);
        els.dialog.removeEventListener("click", onDialogClick);
        els.dialog.removeEventListener("keydown", onDialogKeydown);
        els.dialog.removeEventListener("cancel", onDialogCancel);
        els.dialog.removeEventListener("close", onDialogClose);

        if (els.dialog.open) {
          els.dialog.close();
        }
        restoreFocus(trigger, doc);
        resolve(value);
      };

      const onCancelClick = () => settle(null);
      const onDialogClick = (ev: MouseEvent) => {
        if (isBackdropClick(els.dialog, ev)) {
          settle(null);
        }
      };
      const onDialogKeydown = (ev: KeyboardEvent) => {
        handleDialogTabKey(els.dialog, ev, doc);
      };
      const onDialogCancel = (ev: Event) => {
        ev.preventDefault();
        settle(null);
      };
      const onDialogClose = () => settle(null);

      cancelActive = () => settle(null);

      let firstOptionBtn: HTMLButtonElement | null = null;
      for (const opt of options) {
        const btn = doc.createElement("button");
        btn.type = "button";
        const active = opt.value === currentValue;
        btn.className = active ? "modal-option-btn active" : "modal-option-btn";

        const labelSpan = doc.createElement("span");
        labelSpan.textContent = opt.label;
        btn.appendChild(labelSpan);

        if (active) {
          const check = doc.createElement("span");
          check.className = "modal-option-check";
          check.textContent = "✓";
          btn.appendChild(check);
        }

        btn.addEventListener("click", () => settle(opt.value));
        els.optionsEl.appendChild(btn);
        if (!firstOptionBtn) {
          firstOptionBtn = btn;
        }
      }

      els.cancelBtn.addEventListener("click", onCancelClick);
      els.closeXBtn.addEventListener("click", onCancelClick);
      els.dialog.addEventListener("click", onDialogClick);
      els.dialog.addEventListener("keydown", onDialogKeydown);
      els.dialog.addEventListener("cancel", onDialogCancel);
      els.dialog.addEventListener("close", onDialogClose);

      if (els.dialog.open) {
        els.dialog.close();
      }
      els.dialog.showModal();
      (firstOptionBtn ?? els.cancelBtn).focus();
    });
  };
}

export function createConfirmModalController(
  els: ConfirmModalElements,
  doc: Document = document
): (
  title: string,
  desc: string,
  targetText: string,
  okLabel: string,
  cancelLabel: string
) => Promise<boolean> {
  let cancelActive: (() => void) | null = null;

  return (title, desc, targetText, okLabel, cancelLabel) => {
    if (cancelActive) {
      cancelActive();
    }

    const trigger = doc.activeElement instanceof HTMLElement ? doc.activeElement : null;

    els.titleEl.textContent = title;
    els.descEl.textContent = desc;
    els.targetEl.textContent = targetText;
    els.cancelBtn.textContent = cancelLabel;
    els.okBtn.textContent = okLabel;

    return new Promise<boolean>((resolve) => {
      let settled = false;

      const settle = (confirmed: boolean) => {
        if (settled) return;
        settled = true;
        cancelActive = null;

        els.cancelBtn.removeEventListener("click", onCancelClick);
        els.okBtn.removeEventListener("click", onOkClick);
        els.dialog.removeEventListener("click", onDialogClick);
        els.dialog.removeEventListener("keydown", onDialogKeydown);
        els.dialog.removeEventListener("cancel", onDialogCancel);
        els.dialog.removeEventListener("close", onDialogClose);

        if (els.dialog.open) {
          els.dialog.close();
        }
        restoreFocus(trigger, doc);
        resolve(confirmed);
      };

      const onCancelClick = () => settle(false);
      const onOkClick = (ev: MouseEvent) => {
        if (!ev.isTrusted) return;
        settle(true);
      };
      const onDialogClick = (ev: MouseEvent) => {
        if (isBackdropClick(els.dialog, ev)) {
          settle(false);
        }
      };
      const onDialogKeydown = (ev: KeyboardEvent) => {
        handleDialogTabKey(els.dialog, ev, doc);
      };
      const onDialogCancel = (ev: Event) => {
        ev.preventDefault();
        settle(false);
      };
      const onDialogClose = () => settle(false);

      cancelActive = () => settle(false);

      els.cancelBtn.addEventListener("click", onCancelClick);
      els.okBtn.addEventListener("click", onOkClick);
      els.dialog.addEventListener("click", onDialogClick);
      els.dialog.addEventListener("keydown", onDialogKeydown);
      els.dialog.addEventListener("cancel", onDialogCancel);
      els.dialog.addEventListener("close", onDialogClose);

      if (els.dialog.open) {
        els.dialog.close();
      }
      els.dialog.showModal();
      els.cancelBtn.focus();
    });
  };
}
