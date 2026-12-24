import { useFocusTrap } from "@astryxdesign/core/hooks";
import { useLayoutEffect, type RefObject } from "react";

/**
 * Keeps Tab and Shift+Tab inside a side panel while it lies over the page, with Astryx's focus trap: a control
 * behind the panel would take focus unseen. A press with the pointer still reaches the page beside the panel.
 * It renders inside the `Drawer`, so the trap starts before the drawer moves focus in, and it holds the panel
 * only while it covers the page, so a change of width never moves focus.
 */
export function CoveringPanelFocusTrap({ isActive, isCovering, dialogRef }: {
  isActive: boolean;
  isCovering: boolean;
  dialogRef: RefObject<HTMLDialogElement | null>;
}): null {
  const { containerRef } = useFocusTrap<HTMLDialogElement>({ isActive });
  useLayoutEffect(() => {
    containerRef.current = isCovering ? dialogRef.current : null;
  });
  return null;
}
