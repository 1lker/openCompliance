import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";

type FieldKind = "text" | "choice";

export type DialogField = {
  element: Element;
  kind: FieldKind;
  multiChoice?: boolean;
  readValue: () => string;
};

const IGNORED_INPUT_TYPES = new Set(["hidden", "submit", "reset", "button", "image", "checkbox", "radio"]);
const IGNORED_ANCESTOR_SELECTOR = '[role="listbox"], [role="menu"], [popover], [aria-hidden="true"], [hidden], [inert]';
const INTERACTIVE_TARGET_SELECTOR =
  'input, textarea, select, button, label, [role="combobox"], [role="checkbox"], [role="radio"], [role="switch"], [contenteditable="true"]';
const NON_EDIT_KEYS = new Set([
  "Escape",
  "Tab",
  "Shift",
  "Control",
  "Alt",
  "Meta",
  "CapsLock",
  "NumLock",
  "ScrollLock",
  "F1",
  "F2",
  "F3",
  "F4",
  "F5",
  "F6",
  "F7",
  "F8",
  "F9",
  "F10",
  "F11",
  "F12",
]);

function isInsideIgnoredSubtree(element: Element, root: Element): boolean {
  let current: Element | null = element;
  while (current && current !== root) {
    if (current.matches(IGNORED_ANCESTOR_SELECTOR)) return true;
    current = current.parentElement;
  }
  return false;
}

function readNativeInputValue(input: HTMLInputElement): string {
  if (input.type === "checkbox" || input.type === "radio") {
    return input.checked ? "1" : "0";
  }
  if (input.type === "file") {
    return input.files && input.files.length > 0
      ? Array.from(input.files, (file) => file.name).join("\0")
      : input.value;
  }
  return input.value;
}

function readDefaultFieldValue(element: Element, fallback: () => string): string {
  if (element instanceof HTMLInputElement) {
    if (element.type === "checkbox" || element.type === "radio") {
      return element.defaultChecked ? "1" : "0";
    }
    if (element.type === "file") return "";
    return element.defaultValue;
  }
  if (element instanceof HTMLTextAreaElement) {
    return element.defaultValue;
  }
  if (element instanceof HTMLSelectElement) {
    return Array.from(element.options)
      .filter((option) => option.defaultSelected)
      .map((option) => option.value)
      .join("\0");
  }
  return fallback();
}

function readComboboxValue(element: Element): string {
  if (element instanceof HTMLInputElement) return element.value;
  const dataValue = element.getAttribute("data-value");
  if (dataValue !== null) return dataValue;
  return (element.textContent ?? "").trim();
}

function readRadioGroupValue(group: Element): string {
  const items = Array.from(group.querySelectorAll('input[type="radio"], [role="radio"]'));
  return items
    .map((item, index) => {
      const checked = item instanceof HTMLInputElement
        ? item.checked
        : item.getAttribute("aria-checked") === "true";
      return `${index}:${checked ? "1" : "0"}`;
    })
    .join(",");
}

function readCheckboxValue(element: Element): string {
  if (element instanceof HTMLInputElement) return element.checked ? "1" : "0";
  return element.getAttribute("aria-checked") === "true" ? "1" : "0";
}

function isChoiceCombobox(element: Element): boolean {
  return element.getAttribute("role") === "combobox" && element.getAttribute("aria-haspopup") !== "dialog";
}

/**
 * Collects the logical form fields inside a `FormDialog` body, classifying text/date/number inputs
 * separately from choice widgets so single-choice dialogs stay exempt from dirty-close prompts.
 */
export function collectDialogFields(root: Element): DialogField[] {
  const fields: DialogField[] = [];
  const claimed = new Set<Element>();
  const radioGroupsByName = new Map<string, HTMLInputElement[]>();

  // 1. Radio groups (`RadioList`, `SegmentedControl`).
  for (const group of root.querySelectorAll('[role="radiogroup"]')) {
    if (isInsideIgnoredSubtree(group, root)) continue;
    claimed.add(group);
    for (const item of group.querySelectorAll('input[type="radio"], [role="radio"]')) {
      claimed.add(item);
    }
    fields.push({
      element: group,
      kind: "choice",
      readValue: () => readRadioGroupValue(group),
    });
  }

  // 2. Comboboxes (`Selector`, `MultiSelector`, `PersonPicker` / `Typeahead`).
  for (const combobox of root.querySelectorAll('[role="combobox"]')) {
    if (claimed.has(combobox) || isInsideIgnoredSubtree(combobox, root)) continue;
    if (!isChoiceCombobox(combobox)) continue;
    claimed.add(combobox);
    fields.push({
      element: combobox,
      kind: "choice",
      multiChoice: combobox.getAttribute("aria-multiselectable") === "true",
      readValue: () => readComboboxValue(combobox),
    });
  }

  // 3. Textareas and text/date/number/file inputs (`TextArea`, `TextInput`, `NumberInput`, `DateField`).
  for (const node of root.querySelectorAll("textarea, input")) {
    if (claimed.has(node) || isInsideIgnoredSubtree(node, root)) continue;
    if (node instanceof HTMLTextAreaElement) {
      claimed.add(node);
      fields.push({
        element: node,
        kind: "text",
        readValue: () => node.value,
      });
      continue;
    }
    if (node instanceof HTMLInputElement) {
      if (node.type === "checkbox") {
        claimed.add(node);
        fields.push({
          element: node,
          kind: "choice",
          readValue: () => readNativeInputValue(node),
        });
        continue;
      }
      if (node.type === "radio") {
        claimed.add(node);
        const key = node.name ? `name:${node.name}` : `anon:${fields.length}:${radioGroupsByName.size}`;
        const list = radioGroupsByName.get(key) ?? [];
        list.push(node);
        radioGroupsByName.set(key, list);
        continue;
      }
      if (IGNORED_INPUT_TYPES.has(node.type)) continue;
      claimed.add(node);
      fields.push({
        element: node,
        kind: "text",
        readValue: () => readNativeInputValue(node),
      });
    }
  }

  for (const radios of radioGroupsByName.values()) {
    const anchor = radios[0];
    if (!anchor) continue;
    fields.push({
      element: anchor,
      kind: "choice",
      readValue: () => radios.map((radio, index) => `${index}:${radio.checked ? "1" : "0"}`).join(","),
    });
  }

  // 4. Native `<select>` elements.
  for (const select of root.querySelectorAll("select")) {
    if (claimed.has(select) || isInsideIgnoredSubtree(select, root)) continue;
    claimed.add(select);
    fields.push({
      element: select,
      kind: "choice",
      multiChoice: select.multiple,
      readValue: () => Array.from(select.options)
        .filter((option) => option.selected)
        .map((option) => option.value)
        .join("\0"),
    });
  }

  // 5. Custom ARIA checkboxes and switches not backed by an already-collected `<input type="checkbox">`.
  for (const control of root.querySelectorAll('[role="checkbox"], [role="switch"]')) {
    if (claimed.has(control) || isInsideIgnoredSubtree(control, root)) continue;
    if (control.querySelector('input[type="checkbox"]')) continue;
    claimed.add(control);
    fields.push({
      element: control,
      kind: "choice",
      readValue: () => readCheckboxValue(control),
    });
  }

  return fields;
}

/**
 * Decision 15 (e): text dialogs, reason dialogs, and multi-field / multi-choice dialogs ask
 * "Discard changes?" on dirty close; zero-field and single-choice dialogs do not.
 */
export function shouldGuardFields(fields: readonly DialogField[]): boolean {
  if (fields.length === 0) return false;
  if (fields.some((field) => field.kind === "text" || field.multiChoice)) return true;
  return fields.length > 1;
}

function isEnabledInteractiveTarget(target: EventTarget | null, root: Element): boolean {
  if (!(target instanceof Element)) return false;
  const control = target.closest(INTERACTIVE_TARGET_SELECTOR);
  if (!control || !root.contains(control) || isInsideIgnoredSubtree(control, root)) return false;
  if (control instanceof HTMLLabelElement && control.control) {
    const associated = control.control;
    return !("disabled" in associated && Boolean(associated.disabled));
  }
  if ("disabled" in control && Boolean((control as HTMLInputElement).disabled)) return false;
  if (control.getAttribute("aria-disabled") === "true") return false;
  return true;
}

/**
 * Detects unsaved edits inside `FormDialog` automatically without requiring callers to pass `isDirty`,
 * while honoring an explicit `isDirty` override when provided. Baselines stay synced while the dialog
 * loads initial values asynchronously and lock once the user interacts.
 */
export function useDialogDirtyDetection({
  isOpen,
  isSubmitting,
  error,
  explicitIsDirty,
  bodyEl,
  children,
}: {
  isOpen: boolean;
  isSubmitting: boolean;
  error: string | undefined;
  explicitIsDirty: boolean | undefined;
  bodyEl: HTMLElement | null;
  children: ReactNode;
}): {
  isDirty: boolean;
  checkDirtyNow: () => boolean;
} {
  const [autoDirty, setAutoDirty] = useState(false);
  const baselinesRef = useRef<WeakMap<Element, string>>(new WeakMap());
  const baselineElementsRef = useRef<Set<Element>>(new Set());
  const initialGuardedRef = useRef(false);
  const interactionArmedRef = useRef(false);
  const wasSubmittingRef = useRef(isSubmitting);

  const resetTracking = useCallback(() => {
    baselinesRef.current = new WeakMap();
    baselineElementsRef.current = new Set();
    initialGuardedRef.current = false;
    interactionArmedRef.current = false;
    setAutoDirty(false);
  }, []);

  const refreshBaselines = useCallback((root: Element) => {
    const fields = collectDialogFields(root);
    const nextBaselines = new WeakMap<Element, string>();
    const nextElements = new Set<Element>();
    for (const field of fields) {
      nextBaselines.set(field.element, field.readValue());
      nextElements.add(field.element);
    }
    baselinesRef.current = nextBaselines;
    baselineElementsRef.current = nextElements;
    initialGuardedRef.current = shouldGuardFields(fields);
  }, []);

  const evaluateDirty = useCallback((root: Element): boolean => {
    const fields = collectDialogFields(root);
    const guarded = shouldGuardFields(fields) || initialGuardedRef.current;
    if (!guarded) return false;
    if (!interactionArmedRef.current) return false;

    for (const element of baselineElementsRef.current) {
      if (!element.isConnected) return true;
    }

    for (const field of fields) {
      const baseline = baselinesRef.current.get(field.element);
      if (baseline === undefined) {
        baselinesRef.current.set(field.element, readDefaultFieldValue(field.element, field.readValue));
      }
      const resolvedBaseline = baselinesRef.current.get(field.element);
      if (resolvedBaseline !== undefined && field.readValue() !== resolvedBaseline) {
        return true;
      }
    }
    return false;
  }, []);

  const checkDirtyNow = useCallback((): boolean => {
    if (explicitIsDirty !== undefined) return explicitIsDirty;
    if (!isOpen || !bodyEl) return false;
    return evaluateDirty(bodyEl);
  }, [explicitIsDirty, isOpen, bodyEl, evaluateDirty]);

  useLayoutEffect(() => {
    const wasSubmitting = wasSubmittingRef.current;
    wasSubmittingRef.current = isSubmitting;

    if (!isOpen || explicitIsDirty !== undefined) {
      resetTracking();
      return;
    }
    if (!bodyEl) return;

    // A dialog that stays open after a successful submit (e.g. an export dialog showing a receipt)
    // starts clean from its post-submit values, while a failed submit preserves unsaved edits.
    if (wasSubmitting && !isSubmitting) {
      const hasError = Boolean(error) || bodyEl.querySelector('[aria-invalid="true"], [role="alert"]') !== null;
      if (!hasError) {
        interactionArmedRef.current = false;
        refreshBaselines(bodyEl);
        setAutoDirty(false);
        return;
      }
    }

    if (!interactionArmedRef.current) {
      refreshBaselines(bodyEl);
      setAutoDirty(false);
      return;
    }

    const fields = collectDialogFields(bodyEl);
    for (const field of fields) {
      if (!baselinesRef.current.has(field.element)) {
        baselinesRef.current.set(field.element, field.readValue());
      }
    }
    setAutoDirty(evaluateDirty(bodyEl));
  }, [isOpen, isSubmitting, error, explicitIsDirty, bodyEl, children, resetTracking, refreshBaselines, evaluateDirty]);

  useEffect(() => {
    if (!isOpen || !bodyEl || explicitIsDirty !== undefined) return undefined;

    const armBeforeEdit = (event: Event) => {
      if (interactionArmedRef.current) return;
      if (event.type === "keydown" && event instanceof KeyboardEvent && NON_EDIT_KEYS.has(event.key)) {
        return;
      }
      if (!isEnabledInteractiveTarget(event.target, bodyEl)) return;
      refreshBaselines(bodyEl);
      interactionArmedRef.current = true;
    };

    const handleControlMutation = (event: Event) => {
      if (!(event.target instanceof Element) || !bodyEl.contains(event.target)) return;
      if (isInsideIgnoredSubtree(event.target, bodyEl)) return;
      if (!interactionArmedRef.current) {
        const fields = collectDialogFields(bodyEl);
        for (const field of fields) {
          if (!baselinesRef.current.has(field.element)) {
            baselinesRef.current.set(field.element, readDefaultFieldValue(field.element, field.readValue));
          }
          baselineElementsRef.current.add(field.element);
        }
        initialGuardedRef.current = shouldGuardFields(fields);
        interactionArmedRef.current = true;
      }
      setAutoDirty(evaluateDirty(bodyEl));
    };

    bodyEl.addEventListener("pointerdown", armBeforeEdit, true);
    bodyEl.addEventListener("keydown", armBeforeEdit, true);
    bodyEl.addEventListener("beforeinput", armBeforeEdit, true);
    bodyEl.addEventListener("input", handleControlMutation, true);
    bodyEl.addEventListener("change", handleControlMutation, true);

    return () => {
      bodyEl.removeEventListener("pointerdown", armBeforeEdit, true);
      bodyEl.removeEventListener("keydown", armBeforeEdit, true);
      bodyEl.removeEventListener("beforeinput", armBeforeEdit, true);
      bodyEl.removeEventListener("input", handleControlMutation, true);
      bodyEl.removeEventListener("change", handleControlMutation, true);
    };
  }, [isOpen, bodyEl, explicitIsDirty, refreshBaselines, evaluateDirty]);

  return {
    isDirty: explicitIsDirty ?? autoDirty,
    checkDirtyNow,
  };
}
