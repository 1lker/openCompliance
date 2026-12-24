import { Banner } from "@astryxdesign/core/Banner";
import { useBlocker, type ShouldBlockFn } from "@tanstack/react-router";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useTrackUnsavedChanges } from "../../shared/unsavedChanges";
import { DiscardChangesDialog } from "./Dialogs";
import { isSessionLocked } from "./formAuthGuard";
import { SessionLock } from "./SessionLock";
import { useRefusedSave } from "./useRefusedSave";

type UnsavedTextOptions = {
  /** True while the text is being saved. */
  isSaving?: boolean;
  /** Whether a move to this address keeps the text on the page, such as another tab of the same settings. */
  isKept?: (move: Pick<Parameters<ShouldBlockFn>[0], "current" | "next">) => boolean;
};

/**
 * Guards text typed outside a form drawer or dialog, such as a comment or a reply under a thread. While `isDirty`
 * holds, leaving the page or running a guarded action asks to discard the text first, and an ended session hides the
 * page and keeps the text for the same member (`useRefusedSave`). Render `dialog` beside the field, and pass what the
 * panel's own Close or Back does through `guard`.
 */
export function useUnsavedText(isDirty: boolean, subject: string, { isSaving = false, isKept }: UnsavedTextOptions = {}): {
  guard: (action: () => void) => void;
  dialog: ReactNode;
} {
  const { t } = useTranslation("shell-home");
  useTrackUnsavedChanges(isDirty, subject);
  const dirty = useRef(isDirty);
  dirty.current = isDirty;
  const discarded = useRef(false);
  if (!isDirty) discarded.current = false;
  const [waiting, setWaiting] = useState<{ action: () => void }>();
  const holds = useCallback(() => dirty.current && !discarded.current, []);
  const rootRef = useRef<HTMLElement>(null);
  const refused = useRefusedSave({
    isOpen: isDirty || isSaving,
    isDirty: holds,
    // Text beside a record has no press of a form's primary to start its save: it is told of one as it runs.
    isSubmitting: false,
    isSecondarySubmitting: isSaving,
    rootRef,
  });
  const blocker = useBlocker({
    shouldBlockFn: (move) => holds() && !isKept?.(move),
    enableBeforeUnload: holds,
    disabled: !isDirty,
    withResolver: true,
  });
  // While the page is hidden for an ended session, Back only holds it: the question would open above the lock.
  useEffect(() => {
    if (blocker.status === "blocked" && isSessionLocked()) blocker.reset();
  }, [blocker]);
  // The save that was running when the person left went through: there is nothing left to ask about.
  useEffect(() => {
    if (blocker.status === "blocked" && !isDirty) blocker.proceed();
  }, [blocker, isDirty]);

  function guard(action: () => void) {
    if (holds()) setWaiting({ action });
    else action();
  }

  return {
    guard,
    dialog: (
      <>
        {refused.isDenied && (
          <Banner status="error" role="alert" collapsible={false} title={t("refusedSave.denied")} description={t("refusedSave.checkRole")} />
        )}
        <DiscardChangesDialog
          isOpen={waiting !== undefined || (blocker.status === "blocked" && !isSessionLocked())}
          subject={subject}
          onKeepEditing={() => {
            setWaiting(undefined);
            if (blocker.status === "blocked") blocker.reset();
          }}
          onDiscard={() => {
            discarded.current = true;
            refused.dismiss();
            setWaiting(undefined);
            if (blocker.status === "blocked") blocker.proceed();
            else waiting?.action();
          }}
        />
        {refused.isSessionEnded && <SessionLock onDiscard={() => { discarded.current = true; refused.abandon(); }} />}
      </>
    ),
  };
}
