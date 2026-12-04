import { Button } from "@astryxdesign/core/Button";
import { useToast } from "@astryxdesign/core/Toast";
import { createElement, useMemo } from "react";

export interface DoneOptions {
  /** Reverses the action through an existing API call. Offer it only where the server undoes the action cleanly. */
  undo?: () => void;
  /** Where the changed record is, when the screen does not already show it. Ignored when `undo` is given. */
  href?: string;
}

export interface FailedOptions {
  /** Runs the same action again with the input the person already gave. */
  retry?: () => void;
}

/** A form check that one field owns. Its message shows under that field, never as text elsewhere in the form. */
export interface FieldProblem<Field extends string> {
  field: Field;
  message: string;
}

/** The `status` a field passes to its input: the problem's message when the problem belongs to this field. */
export function fieldStatus<Field extends string>(problem: FieldProblem<Field> | null, field: Field) {
  return problem?.field === field ? { type: "error" as const, message: problem.message } : undefined;
}

export interface ActionToast {
  /** An action succeeded: a few words in the past tense naming the object, such as `Control saved`. */
  done: (message: string, options?: DoneOptions) => void;
  /** An in-place action failed with no form open to show it. The toast stays until it is dismissed. */
  failed: (message: string, options?: FailedOptions) => void;
}

/**
 * The one way a screen reports the outcome of an action: a toast from the viewport that LayerProvider
 * mounts in App.tsx, announced through its live region. Duration and placement are Astryx defaults.
 * Screens call this hook, never useToast; lint refuses useToast outside src/ui.
 */
export function useActionToast(): ActionToast {
  const showToast = useToast();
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
    return {
      done(message, options = {}) {
        const dismiss = { current: () => {} };
        const endContent = options.undo
          ? action("Undo", options.undo, dismiss)
          : options.href
            ? createElement(Button, { label: "View", variant: "ghost", href: options.href })
            : undefined;
        dismiss.current = showToast({ body: message, endContent });
      },
      failed(message, options = {}) {
        const dismiss = { current: () => {} };
        const endContent = options.retry ? action("Retry", options.retry, dismiss) : undefined;
        dismiss.current = showToast({ body: message, type: "error", endContent });
      },
    };
  }, [showToast]);
}
