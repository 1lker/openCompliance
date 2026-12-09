import { useId, useLayoutEffect } from "react";

/**
 * Marks a `<form>` whose dirty state is reported explicitly via `useTrackUnsavedChanges`
 * (such as `FormDrawer`), so the document-level form edit tracker does not duplicate or
 * disagree with its authoritative `isDirty` state.
 */
export const UNSAVED_MANAGED_ATTR = "data-oc-unsaved-managed";

export type UnsavedChangesSnapshot = {
  dirty: boolean;
  /** Distinct non-empty names of open drawers or forms that currently hold unsaved changes. */
  labels: string[];
};

type TrackedControl = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;

const IGNORED_INPUT_TYPES = new Set(["hidden", "submit", "reset", "button", "image"]);

const registered = new Map<string, string>();
const baselines = new WeakMap<TrackedControl, string>();
const touchedControls = new Set<TrackedControl>();
let listenersAttached = false;

function isTrackedControl(node: unknown): node is TrackedControl {
  if (node instanceof HTMLInputElement) return !IGNORED_INPUT_TYPES.has(node.type);
  return node instanceof HTMLTextAreaElement || node instanceof HTMLSelectElement;
}

function enclosingUnmanagedForm(control: TrackedControl): HTMLFormElement | null {
  const form = control.form ?? control.closest("form");
  if (!(form instanceof HTMLFormElement) || form.hasAttribute(UNSAVED_MANAGED_ATTR)) return null;
  return form;
}

function readControlValue(control: TrackedControl): string {
  if (control instanceof HTMLInputElement) {
    if (control.type === "checkbox" || control.type === "radio") {
      return control.checked ? "1" : "0";
    }
    if (control.type === "file") {
      return control.files && control.files.length > 0
        ? Array.from(control.files, (file) => file.name).join("\0")
        : control.value;
    }
    return control.value;
  }
  if (control instanceof HTMLSelectElement) {
    return Array.from(control.options)
      .filter((option) => option.selected)
      .map((option) => option.value)
      .join("\0");
  }
  return control.value;
}

function readDefaultControlValue(control: TrackedControl): string {
  if (control instanceof HTMLInputElement) {
    if (control.type === "checkbox" || control.type === "radio") {
      return control.defaultChecked ? "1" : "0";
    }
    if (control.type === "file") return "";
    return control.defaultValue;
  }
  if (control instanceof HTMLSelectElement) {
    return Array.from(control.options)
      .filter((option) => option.defaultSelected)
      .map((option) => option.value)
      .join("\0");
  }
  return control.defaultValue;
}

function captureBaseline(control: TrackedControl, form: HTMLFormElement, useDefault: boolean) {
  if (control instanceof HTMLInputElement && control.type === "radio" && control.name) {
    for (const item of Array.from(form.elements)) {
      if (item instanceof HTMLInputElement && item.type === "radio" && item.name === control.name && !baselines.has(item)) {
        baselines.set(item, useDefault ? readDefaultControlValue(item) : readControlValue(item));
      }
    }
    return;
  }
  if (!baselines.has(control)) {
    baselines.set(control, useDefault ? readDefaultControlValue(control) : readControlValue(control));
  }
}

function syncTouchedControl(control: TrackedControl) {
  // React unmounts forms without a native `reset`, so controls that left the document are dropped on the next edit.
  for (const touched of touchedControls) {
    if (!touched.isConnected) touchedControls.delete(touched);
  }
  const baseline = baselines.get(control);
  if (baseline !== undefined && readControlValue(control) !== baseline) {
    touchedControls.add(control);
  } else {
    touchedControls.delete(control);
  }
}

function controlFromTarget(target: EventTarget | null): TrackedControl | null {
  if (isTrackedControl(target)) return target;
  if (target instanceof Element) {
    const label = target.closest("label");
    if (label instanceof HTMLLabelElement && isTrackedControl(label.control)) {
      return label.control;
    }
  }
  return null;
}

function handlePreEdit(event: Event) {
  const control = controlFromTarget(event.target);
  if (!control || control.disabled) return;
  const form = enclosingUnmanagedForm(control);
  if (!form) return;
  captureBaseline(control, form, false);
}

function handleEdit(event: Event) {
  if (!isTrackedControl(event.target) || event.target.disabled) return;
  const control = event.target;
  const form = enclosingUnmanagedForm(control);
  if (!form) return;
  captureBaseline(control, form, true);
  if (control instanceof HTMLInputElement && control.type === "radio" && control.name) {
    for (const item of Array.from(form.elements)) {
      if (item instanceof HTMLInputElement && item.type === "radio" && item.name === control.name) {
        syncTouchedControl(item);
      }
    }
    return;
  }
  syncTouchedControl(control);
}

function handleReset(event: Event) {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  for (const control of Array.from(touchedControls)) {
    if (!control.isConnected || (control.form ?? control.closest("form")) === form) {
      touchedControls.delete(control);
      baselines.delete(control);
    }
  }
}

function ensureFormListeners() {
  if (listenersAttached || typeof document === "undefined") return;
  listenersAttached = true;
  document.addEventListener("focusin", handlePreEdit, true);
  document.addEventListener("pointerdown", handlePreEdit, true);
  document.addEventListener("keydown", handlePreEdit, true);
  document.addEventListener("input", handleEdit, true);
  document.addEventListener("change", handleEdit, true);
  document.addEventListener("reset", handleReset, true);
}

function labelledByText(element: Element): string {
  const ids = element.getAttribute("aria-labelledby")?.trim();
  if (!ids || typeof document === "undefined") return "";
  return ids
    .split(/\s+/)
    .map((id) => document.getElementById(id)?.textContent?.trim() ?? "")
    .filter(Boolean)
    .join(" ");
}

function extractFormLabel(form: HTMLFormElement): string {
  const direct = form.getAttribute("aria-label")?.trim() || labelledByText(form);
  if (direct) return direct;
  const dialog = form.closest("dialog[open]");
  if (dialog) {
    const dialogLabel = dialog.getAttribute("aria-label")?.trim() || labelledByText(dialog);
    if (dialogLabel) return dialogLabel;
    const heading = dialog.querySelector("h1, h2, h3")?.textContent?.trim();
    if (heading) return heading;
  }
  return "";
}

/** Registers an active unsaved-changes source until the returned cleanup runs. */
export function registerUnsavedChanges(id: string, label?: string): () => void {
  registered.set(id, label?.trim() ?? "");
  return () => {
    registered.delete(id);
  };
}

/** Tracks an open drawer or form's dirty state while `isDirty` holds, releasing synchronously on clean or unmount. */
export function useTrackUnsavedChanges(isDirty: boolean, label?: string): void {
  const id = useId();
  useLayoutEffect(() => {
    if (!isDirty) return;
    return registerUnsavedChanges(id, label);
  }, [id, isDirty, label]);
}

/**
 * Inspects registered dirty drawers/forms and any open unmanaged `<form>` controls in the document
 * to determine whether a full page reload would discard unsaved user input.
 */
export function getUnsavedChanges(): UnsavedChangesSnapshot {
  ensureFormListeners();
  let dirty = false;
  const seen = new Set<string>();
  const labels: string[] = [];
  const addLabel = (label: string) => {
    const trimmed = label.trim();
    if (!trimmed || seen.has(trimmed)) return;
    seen.add(trimmed);
    labels.push(trimmed);
  };

  for (const label of registered.values()) {
    dirty = true;
    addLabel(label);
  }

  if (typeof document !== "undefined") {
    for (const control of Array.from(touchedControls)) {
      if (!control.isConnected) {
        touchedControls.delete(control);
        continue;
      }
      if (control.disabled) continue;
      const form = enclosingUnmanagedForm(control);
      if (!form || !form.isConnected) {
        touchedControls.delete(control);
        continue;
      }
      if (form.closest("dialog:not([open]), [hidden]")) continue;
      const baseline = baselines.get(control);
      if (baseline === undefined || readControlValue(control) === baseline) {
        touchedControls.delete(control);
        continue;
      }
      dirty = true;
      addLabel(extractFormLabel(form));
    }
  }

  return { dirty, labels };
}

if (typeof document !== "undefined") {
  ensureFormListeners();
}
