import { Button } from "@astryxdesign/core/Button";
import { useRef, useState } from "react";
import { getUnsavedChanges } from "../shared/unsavedChanges";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";

function reloadWarningDescription(labels: readonly string[]): string {
  const [single] = labels;
  if (labels.length === 1 && single) {
    return `Reloading this page will discard what you entered in ${single}.`;
  }
  return "Reloading this page will discard your unsaved changes.";
}

/**
 * Retry button for a screen whose code failed to load. Reloads the page at the same address
 * right away when no open drawer or form holds unsaved changes; otherwise confirms through the
 * shared `ConfirmDialog` so the member can stay without losing input.
 */
export function GuardedReloadButton({
  label = "Retry",
  onReload = () => window.location.reload(),
}: {
  label?: string;
  onReload?: () => void;
}) {
  const [pendingLabels, setPendingLabels] = useState<string[] | null>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  function handleClick() {
    const { dirty, labels } = getUnsavedChanges();
    if (!dirty) {
      onReload();
      return;
    }
    setPendingLabels(labels);
  }

  return (
    <>
      <Button ref={triggerRef} label={label} onClick={handleClick} />
      <OverlayPresence value={pendingLabels}>
        {(labels) => (
          <ConfirmDialog
            isOpen
            onClose={() => setPendingLabels(null)}
            title="Reload and discard changes?"
            description={reloadWarningDescription(labels)}
            actionLabel="Reload page"
            actionVariant="destructive"
            cancelLabel="Keep editing"
            returnFocusFallbackRef={triggerRef}
            onConfirm={() => {
              setPendingLabels(null);
              onReload();
            }}
          />
        )}
      </OverlayPresence>
    </>
  );
}
