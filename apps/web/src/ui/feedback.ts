import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Spinner } from "@astryxdesign/core/Spinner";
import { useToast } from "@astryxdesign/core/Toast";
import { createElement, useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { afterClickHandled } from "./layout/NavigationLink";
import { raiseToastViewport } from "./overlay/OverlayPresence";

export interface DoneOptions {
  /** Reverses the action through an existing API call. Offer it only where the server undoes the action cleanly. */
  undo?: () => void;
  /** Where the changed record is, when the screen does not already show it. Ignored when `undo` is given. */
  href?: string;
}

export interface FailedOptions {
  /** Runs the same action again with the input the person already gave. */
  retry?: () => void;
  /** Loads the record again, when it changed since it was opened and the same action cannot succeed. Ignored when `retry` is given. */
  reload?: () => void;
}

/** A form check that one field owns. Its message shows under that field, never as text elsewhere in the form. */
export interface FieldProblem<Field extends string> {
  field: Field;
  message: string;
}

/** A map of every field check that failed on a form, keyed by field name. */
export type FieldProblems<Field extends string> = Partial<Record<Field, string>>;

/** Either one field problem (legacy callers) or a multi-field problem map. */
export type FormFieldProblems<Field extends string> = FieldProblem<Field> | FieldProblems<Field> | null | undefined;

function isSingleProblem<Field extends string>(
  value: FormFieldProblems<Field>,
): value is FieldProblem<Field> {
  if (!value || typeof value !== "object") return false;
  const keys = Object.keys(value);
  return keys.length === 2
    && Object.hasOwn(value, "field")
    && Object.hasOwn(value, "message")
    && typeof (value as Record<string, unknown>).field === "string"
    && typeof (value as Record<string, unknown>).message === "string";
}

/** True when at least one field has a validation message. */
export function hasFieldProblems<Field extends string>(problems: FormFieldProblems<Field>): boolean {
  if (!problems) return false;
  if (isSingleProblem(problems)) return problems.message.length > 0;
  return Object.values(problems).some((message) => typeof message === "string" && message.length > 0);
}

/** Returns `problems` with every listed field cleared, keeping the same reference when none had a message. */
export function clearFieldProblem<Field extends string>(
  problems: FieldProblems<Field>,
  ...fields: NoInfer<Field>[]
): FieldProblems<Field> {
  if (!fields.some((field) => problems[field] !== undefined)) return problems;
  const next = { ...problems };
  for (const field of fields) delete next[field];
  return next;
}

/** The `status` a field passes to its input: the problem's message when the problem belongs to this field. */
export function fieldStatus<Field extends string>(problem: FormFieldProblems<Field>, field: Field) {
  if (!problem) return undefined;
  if (isSingleProblem(problem)) {
    return problem.field === field ? { type: "error" as const, message: problem.message } : undefined;
  }
  const message = problem[field];
  return message ? { type: "error" as const, message } : undefined;
}

/**
 * The text fields a person has left. A form shows a field's check once the person has left the field or tried to
 * submit (DESIGN.md pattern 2), never before: put `leave(field)` on the field's `onBlur`.
 */
export function useLeftFields<Field extends string>() {
  const [left, setLeft] = useState<ReadonlySet<Field>>(() => new Set());
  const leave = useCallback((field: Field) => {
    setLeft((current) => (current.has(field) ? current : new Set(current).add(field)));
  }, []);
  return { left, leave };
}

/**
 * The server error a form shows in its error Banner: the last answer to a submit, until the person edits the
 * form or a field check shows. Put `edited` on the form's `onChange` and call `submitted` when a submit
 * passes the field checks, so the next answer shows.
 */
export function useServerError(error: string, problem: FormFieldProblems<string>) {
  const [edited, setEdited] = useState(false);
  return {
    shown: !hasFieldProblems(problem) && !edited ? error : "",
    edited: () => setEdited(true),
    submitted: () => setEdited(false),
  };
}

/** PREVIEW (shadcn catalog 07): what a progress toast turns into once its work settles. */
export interface ProgressOutcome<T> {
  /** The done message, past tense (`Leavers exported as CSV`), or one built from the result. */
  done: string | ((value: T) => string);
  /** The failed message (`Could not export leavers`), or one built from the failure. */
  failed: string | ((failure: unknown) => string);
  /** Offered on the failed toast. */
  retry?: () => void;
  /** Return true for a failure the screen handles itself (a 401 or 403); the progress toast then just closes. */
  handled?: (failure: unknown) => boolean;
}

type ToastMark = "done" | "failed" | "progress";

/** PREVIEW (catalog 07): a toast's message with its mark in front: a check, a cross, or a spinner while the work runs. */
function toastBody(mark: ToastMark, message: string): ReactNode {
  const glyph = mark === "progress"
    ? createElement(Spinner, { size: "sm", shade: "inherit", "aria-hidden": true })
    : createElement(Icon, { icon: mark === "done" ? "success" : "error", size: "sm", color: "inherit" });
  return createElement(
    "span",
    { className: "oc-toast-body", "data-mark": mark },
    createElement("span", { className: "oc-toast-mark", "aria-hidden": true }, glyph),
    createElement("span", null, message),
  );
}

export interface ActionToast {
  /** An action succeeded: a few words in the past tense naming the object, such as `Control saved`. */
  done: (message: string, options?: DoneOptions) => void;
  /**
   * An in-place action failed with no form open to show it. The toast stays until it is dismissed, a form
   * opens (`clearFailures`) or the screen that raised it unmounts.
   */
  failed: (message: string, options?: FailedOptions) => void;
  /** Closes every lasting error toast. A screen calls it when it opens a form, so no toast covers the form. */
  clearFailures: () => void;
  /**
   * PREVIEW (catalog 07). Work that takes a moment and leaves nothing visible on the page until it ends (an export, a
   * download): a toast with a spinner names it while it runs (`Exporting leavers…`) and becomes the done or failed
   * toast in place when it settles. Returns the work's own promise.
   */
  progress: <T>(message: string, work: Promise<T>, outcome: ProgressOutcome<T>) => Promise<T>;
}

/** Dismiss functions of the error toasts on screen, by toast ID. Error toasts never hide on their own. */
const failures = new Map<string, () => void>();

/** Dismiss functions of every toast on screen, by toast ID. */
const shown = new Map<string, () => void>();

/**
 * Closes every toast on screen. A form drawer calls it as it opens: a toast sits in the corner where the
 * drawer's pinned footer is, so it would cover Cancel and the primary action.
 */
export function clearToasts() {
  const open = [...shown.values()];
  shown.clear();
  failures.clear();
  requestAnimationFrame(() => {
    for (const dismiss of open) dismiss();
  });
}

/**
 * The one way a screen reports the outcome of an action: a toast from the viewport that LayerProvider
 * mounts in App.tsx, announced through its live region. Duration and placement are Astryx defaults.
 * One message shows one toast: a repeat replaces the card in place and its newest Undo or Retry wins.
 * A toast that runs this screen's code (Retry, Undo) or stays until dismissed closes when the screen unmounts.
 * Screens call this hook, never useToast; lint refuses useToast outside src/ui.
 */
export function useActionToast(): ActionToast {
  const showToast = useToast();
  const held = useRef(new Map<string, () => void>());
  useEffect(() => {
    const own = held.current;
    return () => {
      for (const [id, dismiss] of own) {
        dismiss();
        if (failures.get(id) === dismiss) failures.delete(id);
      }
      own.clear();
    };
  }, []);
  return useMemo(() => {
    function action(label: string, run: () => void, dismiss: { current: () => void }) {
      return createElement(Button, {
        label,
        variant: "ghost",
        onClick: () => {
          dismiss.current();
          run();
        },
      });
    }
    function showDone(message: string, options: DoneOptions = {}, uniqueID = `done:${message}`) {
      const dismiss = { current: () => {} };
      const endContent = options.undo
        ? action("Undo", options.undo, dismiss)
        : options.href
          ? createElement(Button, {
              label: "View",
              variant: "ghost",
              href: options.href,
              onClick: (event: MouseEvent) => {
                afterClickHandled(event, () => dismiss.current());
              },
            })
          : undefined;
      const hide = showToast({
        body: toastBody("done", message),
        endContent,
        uniqueID,
        onHide: () => {
          if (shown.get(uniqueID) === hide) shown.delete(uniqueID);
        },
      });
      dismiss.current = hide;
      shown.set(uniqueID, hide);
      if (options.undo) held.current.set(uniqueID, hide);
      else held.current.delete(uniqueID);
      requestAnimationFrame(raiseToastViewport);
    }
    function showFailed(message: string, options: FailedOptions = {}, uniqueID = `failed:${message}`) {
      const dismiss = { current: () => {} };
      const endContent = options.retry
        ? action("Retry", options.retry, dismiss)
        : options.reload
          ? action("Reload", options.reload, dismiss)
          : undefined;
      const hide = showToast({
        body: toastBody("failed", message),
        type: "error",
        endContent,
        uniqueID,
        onHide: () => {
          if (shown.get(uniqueID) === hide) shown.delete(uniqueID);
          if (failures.get(uniqueID) === hide) failures.delete(uniqueID);
        },
      });
      dismiss.current = hide;
      shown.set(uniqueID, hide);
      held.current.set(uniqueID, hide);
      failures.set(uniqueID, hide);
      requestAnimationFrame(raiseToastViewport);
    }
    return {
      done: (message, options) => showDone(message, options),
      failed: (message, options) => showFailed(message, options),
      progress(message, work, outcome) {
        const uniqueID = `progress:${message}`;
        const hide = showToast({
          body: toastBody("progress", message),
          isAutoHide: false,
          uniqueID,
          onHide: () => {
            if (shown.get(uniqueID) === hide) shown.delete(uniqueID);
          },
        });
        shown.set(uniqueID, hide);
        held.current.set(uniqueID, hide);
        requestAnimationFrame(raiseToastViewport);
        work.then(
          (value) => {
            const text = typeof outcome.done === "function" ? outcome.done(value) : outcome.done;
            // The same uniqueID replaces the card in place, so the spinner turns into the check without a second toast.
            showDone(text, {}, uniqueID);
          },
          (failure: unknown) => {
            if (outcome.handled?.(failure)) {
              hide();
              return;
            }
            const text = typeof outcome.failed === "function" ? outcome.failed(failure) : outcome.failed;
            showFailed(text, outcome.retry ? { retry: outcome.retry } : {}, uniqueID);
          },
        );
        return work;
      },
      clearFailures() {
        const open = [...failures.values()];
        failures.clear();
        // The viewport moves into a modal as it opens, and a toast that starts leaving during that move never
        // finishes leaving. The toasts leave on the next frame, once the form is open.
        requestAnimationFrame(() => {
          for (const dismiss of open) dismiss();
        });
      },
    };
  }, [showToast]);
}
