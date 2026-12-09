import { Button } from "@astryxdesign/core/Button";
import { useToast } from "@astryxdesign/core/Toast";
import { createElement, useEffect, useMemo, useRef, useState } from "react";

const CLOSING_MODAL_SELECTOR =
  'dialog[aria-modal="true"][open][data-oc-dialog-closing="true"], dialog[aria-modal="true"][open][data-oc-drawer-closing="true"]';

/**
 * Astryx's `LayerProvider` teleports `ToastViewport` into an open modal `<dialog>`. If a toast is
 * raised on the same render a modal drawer or dialog begins its exit transition, wait for the closing
 * modal `<dialog>` to finish exiting and return `ToastViewport` to the page root so the toast enters
 * smoothly on screen instead of disappearing with the closing modal.
 */
function afterClosingModals(run: () => void): () => void {
  if (typeof document === "undefined") {
    run();
    return () => {};
  }
  const openModal = document.querySelector<HTMLDialogElement>('dialog[aria-modal="true"][open]');
  if (!openModal) {
    run();
    return () => {};
  }

  let cancelled = false;
  let fired = false;
  let frame = 0;
  let watched: HTMLDialogElement[] = [];

  const cleanup = () => {
    window.cancelAnimationFrame(frame);
    for (const dialog of watched) {
      dialog.removeEventListener("close", waitForClose);
    }
    watched = [];
  };

  const fire = () => {
    if (cancelled || fired) return;
    fired = true;
    cleanup();
    run();
  };

  const waitForClose = () => {
    if (cancelled || fired) return;
    const stillOpen = watched.some((dialog) => dialog.isConnected && dialog.open);
    if (stillOpen) {
      frame = window.requestAnimationFrame(waitForClose);
      return;
    }
    cleanup();
    // Let Astryx's LayerProvider restore ToastViewport to the document root on the next frame.
    frame = window.requestAnimationFrame(fire);
  };

  // Defer one frame so a synchronous `setOpen(false); toast.done(...)` pair commits its closing attribute first.
  frame = window.requestAnimationFrame(() => {
    if (cancelled || fired) return;
    const closing = Array.from(document.querySelectorAll<HTMLDialogElement>(CLOSING_MODAL_SELECTOR));
    if (closing.length === 0) {
      fire();
      return;
    }
    watched = closing;
    for (const dialog of watched) {
      dialog.addEventListener("close", waitForClose, { once: true });
    }
    waitForClose();
  });

  return () => {
    cancelled = true;
    cleanup();
  };
}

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

/**
 * The server error a form shows in its error Banner: the last answer to a submit, until the person edits the
 * form or a field check shows. Put `edited` on the form's `onChange` and call `submitted` when a submit
 * passes the field checks, so the next answer shows.
 */
export function useServerError(error: string, problem: FieldProblem<string> | null) {
  const [edited, setEdited] = useState(false);
  return {
    shown: !problem && !edited ? error : "",
    edited: () => setEdited(true),
    submitted: () => setEdited(false),
  };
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
    return {
      done(message, options = {}) {
        const uniqueID = `done:${message}`;
        const dismiss = { current: () => {} };
        const endContent = options.undo
          ? action("Undo", options.undo, dismiss)
          : options.href
            ? createElement(Button, { label: "View", variant: "ghost", href: options.href })
            : undefined;
        let hideToast: (() => void) | null = null;
        let cancelPending = () => {};
        const controller = () => {
          cancelPending();
          hideToast?.();
          if (shown.get(uniqueID) === controller) shown.delete(uniqueID);
        };
        dismiss.current = controller;
        shown.set(uniqueID, controller);
        if (options.undo) held.current.set(uniqueID, controller);
        else held.current.delete(uniqueID);
        cancelPending = afterClosingModals(() => {
          if (shown.get(uniqueID) !== controller) return;
          hideToast = showToast({
            body: message,
            endContent,
            uniqueID,
            onHide: () => {
              if (shown.get(uniqueID) === controller) shown.delete(uniqueID);
            },
          });
        });
      },
      failed(message, options = {}) {
        const uniqueID = `failed:${message}`;
        const dismiss = { current: () => {} };
        const endContent = options.retry ? action("Retry", options.retry, dismiss) : undefined;
        let hideToast: (() => void) | null = null;
        let cancelPending = () => {};
        const controller = () => {
          cancelPending();
          hideToast?.();
          if (shown.get(uniqueID) === controller) shown.delete(uniqueID);
          if (failures.get(uniqueID) === controller) failures.delete(uniqueID);
        };
        dismiss.current = controller;
        shown.set(uniqueID, controller);
        held.current.set(uniqueID, controller);
        failures.set(uniqueID, controller);
        cancelPending = afterClosingModals(() => {
          if (shown.get(uniqueID) !== controller) return;
          hideToast = showToast({
            body: message,
            type: "error",
            endContent,
            uniqueID,
            onHide: () => {
              if (shown.get(uniqueID) === controller) shown.delete(uniqueID);
              if (failures.get(uniqueID) === controller) failures.delete(uniqueID);
            },
          });
        });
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
