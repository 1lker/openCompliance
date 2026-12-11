import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";

type FieldKind = "text" | "choice";

export type DialogField = {
  element: Element;
  kind: FieldKind;
  multiChoice?: boolean;
  readValue: () => string;
};

type FieldSnapshot = {
  signature: string;
  value: string;
};

const IGNORED_INPUT_TYPES = new Set(["hidden", "submit", "reset", "button", "image", "checkbox", "radio"]);
const HIDDEN_ANCESTOR_SELECTOR = '[aria-hidden="true"], [hidden], [inert]';
const HIDDEN_OR_POPUP_ANCESTOR_SELECTOR =
  `[role="listbox"], [role="menu"], [popover], dialog, [role="dialog"], .astryx-bottom-sheet, ${HIDDEN_ANCESTOR_SELECTOR}`;
const NON_EDIT_ANCESTOR_SELECTOR = "nav, .astryx-pagination, .astryx-banner, .astryx-banner-frame";
const ASTRYX_SELECTOR_CONTAINER = ".astryx-multi-selector, .astryx-selector";
const ASTRYX_TYPEAHEAD_CONTAINER = ".astryx-typeahead";
const SELECTOR_TRIGGER_QUERY = 'button[role="combobox"], button[aria-haspopup]';
const TYPEAHEAD_INPUT_QUERY = 'input[role="combobox"]';
const GENERIC_COMBOBOX_QUERY = '[role="combobox"], button[aria-haspopup="listbox"], button[aria-haspopup="grid"]';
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

// Walks up from `element` and stops before `root`, so `FormDialog`'s own outer `<dialog>`
// stays the root while nested `<dialog>`, `[role="dialog"]`, and `.astryx-bottom-sheet` layers
// inside the dialog body are treated as popup subtrees.
function isInsideSubtree(element: Element, root: Element, selector: string): boolean {
  let current: Element | null = element;
  while (current && current !== root) {
    if (current.matches(selector)) return true;
    current = current.parentElement;
  }
  return false;
}

function isInsideHiddenOrPopup(element: Element, root: Element): boolean {
  return isInsideSubtree(element, root, HIDDEN_OR_POPUP_ANCESTOR_SELECTOR);
}

function isInsideNonEditRegion(element: Element, root: Element): boolean {
  return isInsideSubtree(element, root, NON_EDIT_ANCESTOR_SELECTOR);
}

function isIgnoredFieldSubtree(element: Element, root: Element): boolean {
  return isInsideHiddenOrPopup(element, root) || isInsideNonEditRegion(element, root);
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
  if (element.closest(ASTRYX_TYPEAHEAD_CONTAINER)) return fallback();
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

function findTypeaheadToken(container: Element): Element | null {
  for (const token of container.querySelectorAll(".astryx-token")) {
    if (!isIgnoredFieldSubtree(token, container)) return token;
  }
  return null;
}

function hasTypeaheadClearButton(container: Element): boolean {
  for (const button of container.querySelectorAll(".astryx-input-clear-button")) {
    if (!isIgnoredFieldSubtree(button, container)) return true;
  }
  return false;
}

/**
 * Reads the committed selection of an Astryx `Typeahead` (`PersonPicker`, etc.) rather than its
 * search query `<input>`. Selecting a value resets `input.value` to `""` and renders a sibling
 * `.astryx-token`; entering edit mode temporarily unmounts the token while keeping
 * `.astryx-input-clear-button` mounted for the still-committed selection.
 */
function readTypeaheadValue(
  container: Element,
  committedValues?: WeakMap<Element, string>,
): string {
  const token = findTypeaheadToken(container);
  if (token) {
    const value = `token:${(token.textContent ?? "").trim()}`;
    committedValues?.set(container, value);
    return value;
  }
  if (hasTypeaheadClearButton(container)) {
    const preserved = committedValues?.get(container);
    if (preserved !== undefined) return preserved;
  }
  committedValues?.delete(container);
  return "";
}

function readComboboxValue(element: Element): string {
  if (element instanceof HTMLInputElement) return element.value;
  const dataValue = element.getAttribute("data-value");
  if (dataValue !== null) return dataValue;
  return (element.textContent ?? "").trim();
}

function readSelectorValue(trigger: Element, container?: Element): string {
  if (container) {
    const hiddenInputs = container.querySelectorAll('input[type="hidden"]');
    if (hiddenInputs.length > 0) {
      return Array.from(hiddenInputs, (input) => (input as HTMLInputElement).value).join("\0");
    }
  }
  return readComboboxValue(trigger);
}

function isMultiSelectableTrigger(trigger: Element): boolean {
  if (trigger.getAttribute("aria-multiselectable") === "true") return true;
  if (trigger.closest(".astryx-multi-selector")) return true;
  const controls = trigger.getAttribute("aria-controls");
  if (!controls) return false;
  for (const id of controls.trim().split(/\s+/)) {
    if (!id) continue;
    if (trigger.ownerDocument.getElementById(id)?.getAttribute("aria-multiselectable") === "true") {
      return true;
    }
  }
  return false;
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

function readFieldLabel(element: Element): string {
  const ariaLabel = element.getAttribute("aria-label")?.trim();
  if (ariaLabel) return ariaLabel;

  const labelledBy = element.getAttribute("aria-labelledby");
  if (labelledBy) {
    const parts: string[] = [];
    for (const id of labelledBy.trim().split(/\s+/)) {
      if (!id) continue;
      const ref = element.ownerDocument.getElementById(id);
      // Skip value spans inside the trigger itself (e.g. searchable Astryx Selector triggers).
      if (!ref || element.contains(ref)) continue;
      const text = (ref.textContent ?? "").trim();
      if (text) parts.push(text);
    }
    if (parts.length > 0) return parts.join(" ");
  }

  if (
    element instanceof HTMLInputElement
    || element instanceof HTMLTextAreaElement
    || element instanceof HTMLSelectElement
  ) {
    const labels = element.labels;
    if (labels && labels.length > 0) {
      const text = Array.from(labels, (label) => (label.textContent ?? "").trim())
        .filter(Boolean)
        .join(" ");
      if (text) return text;
    }
    if (element.name) return element.name;
  }

  return "";
}

function fieldSignature(field: DialogField): string {
  const { element } = field;
  const tag = element.tagName.toLowerCase();
  const subtype = element.closest(ASTRYX_TYPEAHEAD_CONTAINER)
    ? "typeahead"
    : element instanceof HTMLInputElement
      ? element.type
      : element.closest(".astryx-multi-selector")
        ? "multi-selector"
        : element.closest(".astryx-selector")
          ? "selector"
          : element.getAttribute("role") ?? "";
  return `${field.kind}|${field.multiChoice ? "multi" : "single"}|${tag}:${subtype}|${readFieldLabel(element)}`;
}

function snapshotFields(fields: readonly DialogField[]): FieldSnapshot[] {
  return fields.map((field) => ({
    signature: fieldSignature(field),
    value: field.readValue(),
  }));
}

function snapshotsEqual(a: readonly FieldSnapshot[], b: readonly FieldSnapshot[]): boolean {
  if (a.length !== b.length) return false;
  for (let index = 0; index < a.length; index += 1) {
    if (a[index]!.signature !== b[index]!.signature || a[index]!.value !== b[index]!.value) {
      return false;
    }
  }
  return true;
}

/**
 * Checks whether the dialog body currently displays a validation or submission error.
 * Empty `[role="alert"]` live regions (such as Astryx `DateInput` / `NumberInput` announcers)
 * are ignored until they contain actual error text.
 */
function hasBodyError(root: Element): boolean {
  for (const invalid of root.querySelectorAll('[aria-invalid="true"]')) {
    if (!isInsideHiddenOrPopup(invalid, root)) return true;
  }
  for (const alert of root.querySelectorAll('[role="alert"]')) {
    if (isInsideHiddenOrPopup(alert, root)) continue;
    if ((alert.textContent ?? "").trim().length > 0) return true;
  }
  for (const status of root.querySelectorAll('.astryx-field-status[data-type="error"]')) {
    if (isInsideHiddenOrPopup(status, root)) continue;
    if ((status.textContent ?? "").trim().length > 0) return true;
  }
  return false;
}

function isControlEnabled(control: Element): boolean {
  if (control instanceof HTMLLabelElement && control.control) {
    const associated = control.control;
    return !("disabled" in associated && Boolean(associated.disabled));
  }
  if ("disabled" in control && Boolean((control as HTMLInputElement).disabled)) return false;
  if (control.getAttribute("aria-disabled") === "true") return false;
  return true;
}

/**
 * Collects the logical form fields inside a `FormDialog` body, classifying text/date/number inputs
 * separately from choice widgets so single-choice dialogs stay exempt from dirty-close prompts.
 */
export function collectDialogFields(
  root: Element,
  committedTypeaheadValues?: WeakMap<Element, string>,
): DialogField[] {
  const fields: DialogField[] = [];
  const claimed = new Set<Element>();
  const radioGroupsByName = new Map<string, HTMLInputElement[]>();

  // 1. Radio groups (`RadioList`, `SegmentedControl`).
  for (const group of root.querySelectorAll('[role="radiogroup"]')) {
    if (isIgnoredFieldSubtree(group, root)) continue;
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

  // 2. Astryx `MultiSelector` and `Selector` controls (with or without `hasSearch`, popover or bottom-sheet).
  for (const container of root.querySelectorAll(ASTRYX_SELECTOR_CONTAINER)) {
    if (claimed.has(container) || isIgnoredFieldSubtree(container, root)) continue;
    const trigger = container.querySelector(SELECTOR_TRIGGER_QUERY);
    if (!trigger || claimed.has(trigger) || isIgnoredFieldSubtree(trigger, root)) continue;
    claimed.add(container);
    claimed.add(trigger);
    const multiChoice = container.classList.contains("astryx-multi-selector") || isMultiSelectableTrigger(trigger);
    fields.push({
      element: trigger,
      kind: "choice",
      multiChoice,
      readValue: () => readSelectorValue(trigger, container),
    });
  }

  // 3. Astryx `Typeahead` controls (`PersonPicker`, `VendorCatalogPicker`), whose `<input role="combobox">`
  //    holds only the search query while the committed selection lives in `.astryx-token`.
  for (const container of root.querySelectorAll(ASTRYX_TYPEAHEAD_CONTAINER)) {
    if (claimed.has(container) || isIgnoredFieldSubtree(container, root)) continue;
    const input = container.querySelector(TYPEAHEAD_INPUT_QUERY);
    if (!input || claimed.has(input) || isIgnoredFieldSubtree(input, root)) continue;
    claimed.add(container);
    claimed.add(input);
    fields.push({
      element: input,
      kind: "choice",
      multiChoice: isMultiSelectableTrigger(input),
      readValue: () => readTypeaheadValue(container, committedTypeaheadValues),
    });
  }

  // 4. Remaining comboboxes and listbox/grid triggers (custom-trigger selectors).
  for (const control of root.querySelectorAll(GENERIC_COMBOBOX_QUERY)) {
    if (claimed.has(control) || isIgnoredFieldSubtree(control, root)) continue;
    if (control.getAttribute("role") === "combobox" && control.getAttribute("aria-haspopup") === "dialog") continue;
    claimed.add(control);
    fields.push({
      element: control,
      kind: "choice",
      multiChoice: isMultiSelectableTrigger(control),
      readValue: () => readComboboxValue(control),
    });
  }

  // 5. Textareas and text/date/number/file/checkbox/radio inputs (`TextArea`, `TextInput`, `NumberInput`, `DateField`).
  for (const node of root.querySelectorAll("textarea, input")) {
    if (claimed.has(node) || isIgnoredFieldSubtree(node, root)) continue;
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

  // 6. Native `<select>` elements.
  for (const select of root.querySelectorAll("select")) {
    if (claimed.has(select) || isIgnoredFieldSubtree(select, root)) continue;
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

  // 7. Custom ARIA checkboxes and switches not backed by an already-collected `<input type="checkbox">`.
  for (const control of root.querySelectorAll('[role="checkbox"], [role="switch"]')) {
    if (claimed.has(control) || isIgnoredFieldSubtree(control, root)) continue;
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

/**
 * Detects unsaved edits inside `FormDialog` automatically without requiring callers to pass `isDirty`,
 * while honoring an explicit `isDirty` override when provided. Baselines stay synced while the dialog
 * loads initial values asynchronously or pages without edits, and compare logical field snapshots so
 * remounted or reverted controls do not count as edits.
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
  const baselineSnapshotsRef = useRef<FieldSnapshot[]>([]);
  const baselineCapturedRef = useRef(false);
  const initialGuardedRef = useRef(false);
  const interactionArmedRef = useRef(false);
  const committedTypeaheadValuesRef = useRef(new WeakMap<Element, string>());
  const wasSubmittingRef = useRef(isSubmitting);

  const resetTracking = useCallback(() => {
    baselineSnapshotsRef.current = [];
    baselineCapturedRef.current = false;
    initialGuardedRef.current = false;
    interactionArmedRef.current = false;
    committedTypeaheadValuesRef.current = new WeakMap<Element, string>();
    setAutoDirty(false);
  }, []);

  const refreshBaselines = useCallback((root: Element) => {
    const fields = collectDialogFields(root, committedTypeaheadValuesRef.current);
    baselineSnapshotsRef.current = snapshotFields(fields);
    baselineCapturedRef.current = true;
    initialGuardedRef.current = shouldGuardFields(fields);
  }, []);

  const evaluateDirty = useCallback((root: Element): boolean => {
    const fields = collectDialogFields(root, committedTypeaheadValuesRef.current);
    const guarded = shouldGuardFields(fields) || initialGuardedRef.current;
    if (!guarded) return false;
    if (!interactionArmedRef.current || !baselineCapturedRef.current) return false;

    const current = snapshotFields(fields);
    return !snapshotsEqual(baselineSnapshotsRef.current, current);
  }, []);

  const checkDirtyNow = useCallback((): boolean => {
    if (!isOpen) return false;
    if (explicitIsDirty !== undefined) return explicitIsDirty;
    if (!bodyEl) return false;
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
      const hasError = Boolean(error) || hasBodyError(bodyEl);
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

    setAutoDirty(evaluateDirty(bodyEl));
  }, [isOpen, isSubmitting, error, explicitIsDirty, bodyEl, children, resetTracking, refreshBaselines, evaluateDirty]);

  useEffect(() => {
    if (!isOpen || !bodyEl || explicitIsDirty !== undefined) return undefined;

    const armBeforeEdit = (event: Event) => {
      if (event.type === "keydown" && event instanceof KeyboardEvent && NON_EDIT_KEYS.has(event.key)) {
        return;
      }
      if (!(event.target instanceof Element)) return;
      const option = event.type === "pointerdown" ? event.target.closest('[role="option"]') : null;
      if (
        option
        && bodyEl.contains(option)
        && !isInsideSubtree(option, bodyEl, HIDDEN_ANCESTOR_SELECTOR)
        && !isInsideNonEditRegion(option, bodyEl)
      ) {
        if (!isControlEnabled(option) || interactionArmedRef.current) return;
        refreshBaselines(bodyEl);
        interactionArmedRef.current = true;
        return;
      }
      const control = event.target.closest(INTERACTIVE_TARGET_SELECTOR);
      if (!control || !bodyEl.contains(control) || isInsideHiddenOrPopup(control, bodyEl)) return;
      if (!isControlEnabled(control)) return;

      const typeahead = control.closest(ASTRYX_TYPEAHEAD_CONTAINER);
      if (typeahead && bodyEl.contains(typeahead) && !isIgnoredFieldSubtree(typeahead, bodyEl)) {
        readTypeaheadValue(typeahead, committedTypeaheadValuesRef.current);
      }

      if (isInsideNonEditRegion(control, bodyEl)) {
        // Navigating pages or retrying a load while clean keeps baselines synced across
        // temporary skeletons and remounted fields without flagging the dialog dirty.
        if (interactionArmedRef.current && !evaluateDirty(bodyEl)) {
          interactionArmedRef.current = false;
        }
        return;
      }

      if (interactionArmedRef.current) return;
      refreshBaselines(bodyEl);
      interactionArmedRef.current = true;
    };

    const handleControlMutation = (event: Event) => {
      if (!(event.target instanceof Element) || !bodyEl.contains(event.target)) return;
      if (isIgnoredFieldSubtree(event.target, bodyEl)) return;
      if (!interactionArmedRef.current) {
        if (!baselineCapturedRef.current) {
          const fields = collectDialogFields(bodyEl, committedTypeaheadValuesRef.current);
          baselineSnapshotsRef.current = fields.map((field) => ({
            signature: fieldSignature(field),
            value: readDefaultFieldValue(field.element, field.readValue),
          }));
          baselineCapturedRef.current = true;
          initialGuardedRef.current = shouldGuardFields(fields);
        }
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
