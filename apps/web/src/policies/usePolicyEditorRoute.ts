import { useEffect, useRef } from "react";
import { getUnsavedChanges } from "../shared/unsavedChanges";
import { requestOpenFormDrawerClose } from "../ui/overlay/FormDrawer";

/**
 * Keeps the policy editor and its address in step. The address is what opens the editor: the screen's buttons
 * navigate to it, and so do a link, a reload, Back and Forward.
 *
 * - The address names an editor and none is open: open it, or drop the name when this policy cannot be edited that way.
 * - The editor closed by itself (saved or cancelled): drop its name from the address.
 * - Back left the editor's address: close the editor. With unsaved text, or while it saves, the address comes back and
 *   the editor asks before discarding, as its Cancel does.
 */
export function usePolicyEditorRoute<Editor extends string>({
  wanted, open, ready, busy, allowed, start, cancel, navigate,
}: {
  /** The editor the address names. */
  wanted: Editor | undefined;
  /** The editor that is open. */
  open: Editor | undefined;
  /** The record is loaded and an editor may open now. */
  ready: boolean;
  /** A save is under way. */
  busy: boolean;
  allowed: (editor: Editor) => boolean;
  start: (editor: Editor) => void;
  cancel: () => void;
  /**
   * Puts `editor` in the address as a new history entry, or drops it. Dropping steps back (`unwind`) when the editor's
   * entry was added on this screen, so Back does not meet the same record twice, and replaces the entry when the
   * screen opened on it (a link or a reload).
   */
  navigate: (editor: Editor | undefined, unwind: boolean) => void;
}) {
  const previous = useRef(open);
  /** The name being dropped, until the address no longer carries it. */
  const dropping = useRef<Editor | undefined>(undefined);
  /** The address has named an editor ever since the screen opened: there may be no entry of ours to step back to. */
  const openedOnEditor = useRef(wanted !== undefined);
  const latest = useRef({ allowed, start, cancel, navigate });
  latest.current = { allowed, start, cancel, navigate };

  useEffect(() => {
    const was = previous.current;
    previous.current = open;
    if (!wanted) {
      dropping.current = undefined;
      openedOnEditor.current = false;
    }
    if (wanted && !open) {
      if (dropping.current === wanted) return;
      if (was !== undefined) {
        dropping.current = wanted;
        latest.current.navigate(undefined, !openedOnEditor.current);
      } else if (ready) {
        if (latest.current.allowed(wanted)) latest.current.start(wanted);
        else {
          dropping.current = wanted;
          latest.current.navigate(undefined, false);
        }
      }
    } else if (!wanted && open) {
      if (busy) latest.current.navigate(open, false);
      else if (getUnsavedChanges().dirty && requestOpenFormDrawerClose()) latest.current.navigate(open, false);
      else latest.current.cancel();
    }
  }, [wanted, open, ready, busy]);
}
