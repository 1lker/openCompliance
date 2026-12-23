import { useBlocker } from "@tanstack/react-router";
import { useCallback, useRef, useState, type ReactNode } from "react";
import { useTrackUnsavedChanges } from "../../shared/unsavedChanges";
import { DiscardChangesDialog } from "./Dialogs";

/**
 * Guards text typed into a panel that is no `FormDrawer`, such as a reply under a thread. While `isDirty` holds, leaving
 * the page or running a guarded action asks to discard the text first. Render `dialog`, and pass what the panel's own
 * Close or Back does through `guard`.
 */
export function useUnsavedText(isDirty: boolean, subject: string): { guard: (action: () => void) => void; dialog: ReactNode } {
  useTrackUnsavedChanges(isDirty, subject);
  const dirty = useRef(isDirty);
  dirty.current = isDirty;
  const discarded = useRef(false);
  if (!isDirty) discarded.current = false;
  const [waiting, setWaiting] = useState<{ action: () => void }>();
  const holds = useCallback(() => dirty.current && !discarded.current, []);
  const blocker = useBlocker({
    shouldBlockFn: holds,
    enableBeforeUnload: holds,
    disabled: !isDirty,
    withResolver: true,
  });

  function guard(action: () => void) {
    if (holds()) setWaiting({ action });
    else action();
  }

  return {
    guard,
    dialog: (
      <DiscardChangesDialog
        isOpen={waiting !== undefined || blocker.status === "blocked"}
        subject={subject}
        onKeepEditing={() => {
          setWaiting(undefined);
          if (blocker.status === "blocked") blocker.reset();
        }}
        onDiscard={() => {
          discarded.current = true;
          setWaiting(undefined);
          if (blocker.status === "blocked") blocker.proceed();
          else waiting?.action();
        }}
      />
    ),
  };
}
